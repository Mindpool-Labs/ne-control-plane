//! Live control-plane serving and graceful shutdown.

use std::{future::Future, sync::Arc, time::Duration};

use anyhow::{Context as _, Result, anyhow};
use axum::{Extension, Router, http::StatusCode};
use cp_api::{AppState, auth::AuthMode, replay::NonceStore};
use cp_kms::{KmsBackend, TransitKmsBackend};
use cp_postgres::PostgresNonceStore;
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder as AutoBuilder,
    service::TowerToHyperService,
};
use rustls::ServerConfig;
use tokio::{
    net::TcpListener,
    sync::watch,
    task::JoinSet,
    time::{sleep, timeout},
};
use tower::{ServiceBuilder, limit::ConcurrencyLimitLayer};
use tower_http::timeout::TimeoutLayer;

use crate::{
    Readiness, ServeConfig, build_server_tls, probe_router,
    tls::{certificate_principal, install_ring_provider},
};

const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Start the production API and the separate aggregate probe listener.
///
/// This path verifies the existing schema and never runs migrations. It also
/// verifies both dependencies before either listener starts accepting traffic.
///
/// # Errors
///
/// Returns a sanitized error when a required dependency, TLS configuration, or
/// listener is unavailable.
pub async fn serve(config: ServeConfig) -> Result<()> {
    install_ring_provider()?;
    let database_url = config.database_url()?;
    let store = PostgresNonceStore::connect(&database_url)
        .await
        .map_err(|_| anyhow!("PostgreSQL was unavailable"))?;
    store
        .schema_is_current()
        .await
        .map_err(|_| anyhow!("PostgreSQL schema was not current"))?;

    let transit = Arc::new(
        TransitKmsBackend::new(config.transit_config()?)
            .map_err(|_| anyhow!("Transit configuration was invalid"))?,
    );
    transit
        .readiness_check()
        .await
        .map_err(|_| anyhow!("Transit readiness check failed"))?;
    store
        .ping()
        .await
        .map_err(|_| anyhow!("PostgreSQL was unavailable"))?;

    let kms: Arc<dyn KmsBackend> = transit.clone();
    let nonces: Arc<dyn NonceStore> = Arc::new(store.clone());
    let app = cp_api::router(AppState::new(
        kms,
        nonces,
        AuthMode::MutualTls,
        Arc::new(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| {
                    i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
                })
        }),
    ));
    let app = ServiceBuilder::new()
        .layer(ConcurrencyLimitLayer::new(config.concurrency_limit))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            config.request_timeout,
        ))
        .service(app);
    let app = Router::new().fallback_service(app);

    let tls = build_server_tls(
        config.tls_certificate_file(),
        config.tls_key_file(),
        config.runner_ca_file(),
    )?;
    let api_listener = TcpListener::bind(config.api_bind)
        .await
        .map_err(|_| anyhow!("API listener was unavailable"))?;
    let probe_listener = TcpListener::bind(config.probe_bind)
        .await
        .map_err(|_| anyhow!("probe listener was unavailable"))?;

    let readiness = Readiness::default();
    readiness.set_postgres_ready(true);
    readiness.set_transit_ready(true);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let api = tokio::spawn(serve_mtls(
        api_listener,
        tls,
        app,
        wait_for_shutdown(shutdown_rx.clone()),
        config.shutdown_drain_timeout,
    ));
    let probes = tokio::spawn(serve_probes(
        probe_listener,
        readiness.clone(),
        wait_for_shutdown(shutdown_rx.clone()),
    ));
    let checker = tokio::spawn(readiness_checker(
        readiness,
        store,
        transit,
        config.readiness_interval,
        shutdown_rx,
    ));

    tokio::signal::ctrl_c()
        .await
        .context("shutdown signal was unavailable")?;
    let _ = shutdown_tx.send(true);

    api.await.context("API serving task failed")??;
    probes.await.context("probe serving task failed")??;
    checker.await.context("readiness task failed")?;
    Ok(())
}

/// Serve one mTLS-protected API listener until shutdown and drain connections.
///
/// Accepted connections receive a bounded handshake. Only a validated leaf
/// certificate reaches an HTTP handler, where its SHA-256 principal is added
/// as an Axum extension.
///
/// # Errors
///
/// Returns a sanitized error if accepting a new connection fails.
pub async fn serve_mtls<F>(
    listener: TcpListener,
    tls: Arc<ServerConfig>,
    app: Router,
    shutdown: F,
    drain_timeout: Duration,
) -> Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let acceptor = tokio_rustls::TlsAcceptor::from(tls);
    let mut connections = JoinSet::new();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            biased;
            () = &mut shutdown => break,
            accepted = listener.accept() => {
                let (stream, _) = accepted.map_err(|_| anyhow!("API listener failed"))?;
                let acceptor = acceptor.clone();
                let app = app.clone();
                connections.spawn(async move {
                    serve_connection(acceptor, stream, app).await;
                });
            }
        }
    }

    if timeout(drain_timeout, drain_connections(&mut connections))
        .await
        .is_err()
    {
        connections.abort_all();
        drain_connections(&mut connections).await;
    }
    Ok(())
}

async fn serve_connection(
    acceptor: tokio_rustls::TlsAcceptor,
    stream: tokio::net::TcpStream,
    app: Router,
) {
    let Ok(Ok(stream)) = timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await else {
        return;
    };
    let Some(certificate) = stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certificates| certificates.first())
    else {
        return;
    };
    let principal = certificate_principal(certificate);
    let service = TowerToHyperService::new(app.layer(Extension(principal)));
    let builder = AutoBuilder::new(TokioExecutor::new());
    let _ = builder
        .serve_connection(TokioIo::new(stream), service)
        .await;
}

async fn drain_connections(connections: &mut JoinSet<()>) {
    while connections.join_next().await.is_some() {}
}

/// Serve the plaintext, local aggregate probe listener until shutdown.
///
/// The supplied router reads only cached aggregate readiness, so a probe
/// request cannot trigger a PostgreSQL or Transit call.
///
/// # Errors
///
/// Returns a sanitized error if the probe listener fails.
pub async fn serve_probes<F>(listener: TcpListener, readiness: Readiness, shutdown: F) -> Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    axum::serve(listener, probe_router(readiness))
        .with_graceful_shutdown(shutdown)
        .await
        .map_err(|_| anyhow!("probe listener failed"))
}

async fn readiness_checker(
    readiness: Readiness,
    store: PostgresNonceStore,
    transit: Arc<TransitKmsBackend>,
    interval: Duration,
    shutdown: watch::Receiver<bool>,
) {
    loop {
        readiness.set_postgres_ready(store.ping().await.is_ok());
        readiness.set_transit_ready(transit.readiness_check().await.is_ok());
        tokio::select! {
            () = sleep(interval) => {},
            () = wait_for_shutdown(shutdown.clone()) => break,
        }
    }
}

async fn wait_for_shutdown(mut shutdown: watch::Receiver<bool>) {
    if !*shutdown.borrow() {
        let _ = shutdown.changed().await;
    }
}
