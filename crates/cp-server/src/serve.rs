//! Live control-plane serving and graceful shutdown.

use std::{future::Future, sync::Arc, time::Duration};

use anyhow::{Context as _, Result, anyhow};
use axum::{
    Extension, Router,
    extract::{Request, State},
    http::StatusCode,
    middleware::{Next, from_fn_with_state},
    response::{IntoResponse, Response},
};
use cp_api::{
    AppState, RouterMode,
    auth::AuthMode,
    authorization::InMemoryDevelopmentAuthorizer,
    replay::{InMemoryNonceStore, NonceStore},
};
use cp_kms::{KmsBackend, SoftwareKmsBackend, TransitKmsBackend};
use cp_postgres::{PostgresAuthorizationStore, PostgresFleetStore, PostgresNonceStore};
use cp_runner_svc::{FleetPollStore, FleetService, MaintenanceLimits};
use hyper::server::conn::http1::Builder as Http1Builder;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    server::graceful::{GracefulShutdown, Watcher},
    service::TowerToHyperService,
};
use rand::RngCore as _;
use rustls::ServerConfig;
use sqlx::postgres::PgPoolOptions;
use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
    task::JoinSet,
    time::{Instant, MissedTickBehavior, interval_at, sleep, timeout},
};
use zeroize::Zeroizing;

use crate::{
    Component, ComponentReadiness, FleetMetrics, Readiness, ServeConfig, build_server_tls,
    probe_router, probe_router_with_metrics,
    tls::{certificate_principal, install_ring_provider},
};

const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(60);
const MAINTENANCE_STATEMENT_TIMEOUT: Duration = Duration::from_secs(5);
const MAINTENANCE_BATCHES: u8 = 4;
const MAINTENANCE_LIMITS: MaintenanceLimits = MaintenanceLimits {
    receipt_rows: 10_000,
    other_rows: 1_000,
};

type ServeTask = tokio::task::JoinHandle<Result<()>>;

/// Start the production API and the separate aggregate probe listener.
///
/// This path verifies PostgreSQL, schema, and TLS before either listener
/// starts accepting traffic. Transit is constructed at startup but its remote
/// readiness is tracked asynchronously so fleet availability stays isolated.
///
/// # Errors
///
/// Returns a sanitized error when a required dependency, TLS configuration, or
/// listener is unavailable.
pub async fn serve(config: ServeConfig) -> Result<()> {
    if config.is_development() {
        return serve_development(config).await;
    }
    install_ring_provider()?;
    let database_url = config.database_url()?;
    let pool = postgres_pool_options(config.database_acquire_timeout, config.database_pool_max)
        .connect(&database_url)
        .await
        .map_err(initial_pool_connect_error)?;
    let store = PostgresNonceStore::new(pool.clone());
    let authorizer = PostgresAuthorizationStore::new(pool.clone());
    store
        .schema_is_current()
        .await
        .map_err(|_| anyhow!("PostgreSQL schema was not current"))?;

    let transit = Arc::new(
        TransitKmsBackend::new(config.transit_config()?)
            .map_err(|_| anyhow!("Transit configuration was invalid"))?,
    );
    store
        .ping()
        .await
        .map_err(|_| anyhow!("PostgreSQL was unavailable"))?;

    let fleet_store_settings = config
        .fleet_settings
        .to_store_settings()
        .validate()
        .map_err(|_| anyhow!("fleet settings were invalid"))?;
    let fleet_store = Arc::new(PostgresFleetStore::new(pool, fleet_store_settings));
    let fleet_service = Arc::new(FleetService::new(fleet_store.clone()));
    let metrics = Arc::new(FleetMetrics::default());
    metrics.set_postgres_available(true);
    let kms: Arc<dyn KmsBackend> = transit.clone();
    let nonces: Arc<dyn NonceStore> = Arc::new(store.clone());
    let app = production_router(AppState::with_authorizer_and_fleet(
        kms,
        nonces,
        AuthMode::MutualTls,
        Arc::new(authorizer),
        fleet_service,
        Arc::new(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| {
                    i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
                })
        }),
    ));
    let app = apply_request_limits_with_fleet_metrics(
        app,
        config.concurrency_limit,
        config.request_timeout,
        metrics.clone(),
    );

    let tls = build_server_tls(
        config.tls_certificate_file()?,
        config.tls_key_file()?,
        config.runner_ca_file()?,
    )?;
    let api_listener = TcpListener::bind(config.api_bind)
        .await
        .map_err(|_| anyhow!("API listener was unavailable"))?;
    let probe_listener = TcpListener::bind(config.probe_bind)
        .await
        .map_err(|_| anyhow!("probe listener was unavailable"))?;

    let readiness = Readiness::default();
    // Transit must never delay the fleet listener. The background checker owns
    // its first remote call and publishes the result after listeners start.
    readiness.publish_components(ComponentReadiness::all().with(Component::Transit, false));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let (api, probes, checker) = spawn_serve_tasks(
        serve_mtls(
            api_listener,
            tls,
            app,
            wait_for_shutdown(shutdown_rx.clone()),
            config.shutdown_drain_timeout,
            config.connection_limit,
            config.request_timeout,
        ),
        serve_probes_with_metrics(
            probe_listener,
            readiness.clone(),
            metrics.clone(),
            wait_for_shutdown(shutdown_rx.clone()),
        ),
        async move {
            tokio::join!(
                readiness_checker(
                    readiness,
                    store,
                    transit,
                    config.readiness_interval,
                    shutdown_rx.clone(),
                ),
                maintenance_loop(fleet_store, metrics, shutdown_rx),
            );
            Ok(())
        },
    );

    supervise(shutdown_signal(), shutdown_tx, api, probes, checker).await
}

fn spawn_serve_tasks<Api, Probes, Checker>(
    api: Api,
    probes: Probes,
    checker: Checker,
) -> (ServeTask, ServeTask, ServeTask)
where
    Api: Future<Output = Result<()>> + Send + 'static,
    Probes: Future<Output = Result<()>> + Send + 'static,
    Checker: Future<Output = Result<()>> + Send + 'static,
{
    (
        tokio::spawn(api),
        tokio::spawn(probes),
        tokio::spawn(checker),
    )
}

/// Build the production API routes from fully assembled state.
///
/// Keeping this tiny composition boundary lets listener tests exercise the
/// same router and its single injected KMS dependency without a live database
/// or Transit endpoint.
pub fn production_router(state: AppState) -> Router {
    cp_api::router(state)
}

/// Start explicit loopback-only development mode with entirely ephemeral
/// authorization, replay, and software-KMS state.
async fn serve_development(config: ServeConfig) -> Result<()> {
    let app = development_router(&config)?;
    let app = apply_request_limits(app, config.concurrency_limit, config.request_timeout);
    let api_listener = TcpListener::bind(config.api_bind)
        .await
        .map_err(|_| anyhow!("API listener was unavailable"))?;
    let probe_listener = TcpListener::bind(config.probe_bind)
        .await
        .map_err(|_| anyhow!("probe listener was unavailable"))?;
    let readiness = Readiness::default();
    readiness.publish(true, true);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let api_shutdown = shutdown_rx.clone();
    let api = tokio::spawn(async move {
        axum::serve(api_listener, app)
            .with_graceful_shutdown(wait_for_shutdown(api_shutdown))
            .await
            .map_err(|_| anyhow!("API listener failed"))
    });
    let probes = tokio::spawn(serve_probes(
        probe_listener,
        readiness,
        wait_for_shutdown(shutdown_rx.clone()),
    ));
    let checker = tokio::spawn(async move {
        wait_for_shutdown(shutdown_rx).await;
        Ok(())
    });
    supervise(shutdown_signal(), shutdown_tx, api, probes, checker).await
}

/// Build a fresh ephemeral development router.
///
/// Constructing this twice deliberately creates independent key, nonce, and
/// authorization state; a restart cannot retain a development seal.
pub fn development_router(config: &ServeConfig) -> Result<Router> {
    let mode = if config.development_v1_migration() {
        RouterMode::DevelopmentMigration
    } else {
        RouterMode::Production
    };
    Ok(cp_api::router_with_mode(development_state(config)?, mode))
}

/// Build fresh development API state without retaining any prior process state.
///
/// This is separate from router construction so the restart boundary remains
/// directly testable without a network listener.
pub fn development_state(config: &ServeConfig) -> Result<AppState> {
    if !config.is_development() {
        return Err(anyhow!(
            "development state requires development configuration"
        ));
    }
    let mut key = Zeroizing::new([0_u8; 32]);
    rand::rngs::OsRng.fill_bytes(&mut *key);
    Ok(AppState::with_authorizer(
        Arc::new(SoftwareKmsBackend::new(key)),
        Arc::new(InMemoryNonceStore::new()),
        AuthMode::DevelopmentBearer(config.development_bearer_token()?),
        Arc::new(InMemoryDevelopmentAuthorizer::new()),
        Arc::new(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| {
                    i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
                })
        }),
    ))
}

fn postgres_pool_options(acquire_timeout: Duration, max_connections: u32) -> PgPoolOptions {
    PgPoolOptions::new()
        .acquire_timeout(acquire_timeout)
        .max_connections(max_connections)
}

fn initial_pool_connect_error(error: sqlx::Error) -> anyhow::Error {
    anyhow!(
        "PostgreSQL initial pool connection failed: {}",
        sqlx_startup_error_class(&error)
    )
}

fn sqlx_startup_error_class(error: &sqlx::Error) -> &'static str {
    match error {
        sqlx::Error::Configuration(_) => "configuration",
        sqlx::Error::InvalidArgument(_) => "invalid argument",
        sqlx::Error::Database(_) => "database rejected",
        sqlx::Error::Io(error) => io_error_class(error.kind()),
        sqlx::Error::Tls(_) => "TLS",
        sqlx::Error::Protocol(_) => "protocol",
        sqlx::Error::PoolTimedOut => "pool timeout",
        sqlx::Error::PoolClosed => "pool closed",
        sqlx::Error::WorkerCrashed => "worker",
        _ => "unavailable",
    }
}

fn io_error_class(kind: std::io::ErrorKind) -> &'static str {
    match kind {
        std::io::ErrorKind::ConnectionRefused => "connection refused",
        std::io::ErrorKind::TimedOut => "timed out",
        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted => {
            "connection reset/aborted"
        }
        std::io::ErrorKind::AddrNotAvailable | std::io::ErrorKind::AddrInUse => {
            "address unavailable/in use"
        }
        std::io::ErrorKind::NotConnected => "not connected",
        std::io::ErrorKind::PermissionDenied => "permission denied",
        _ => "network I/O",
    }
}

fn apply_request_limits(
    app: Router,
    concurrency_limit: usize,
    request_timeout: Duration,
) -> Router {
    app.layer(from_fn_with_state(
        RequestLimits {
            permits: Arc::new(Semaphore::new(concurrency_limit)),
            request_timeout,
        },
        enforce_request_limits,
    ))
}

fn apply_request_limits_with_fleet_metrics(
    app: Router,
    concurrency_limit: usize,
    request_timeout: Duration,
    metrics: Arc<FleetMetrics>,
) -> Router {
    app.layer(from_fn_with_state(
        FleetRequestLimits {
            limits: RequestLimits {
                permits: Arc::new(Semaphore::new(concurrency_limit)),
                request_timeout,
            },
            metrics,
        },
        enforce_request_limits_with_fleet_metrics,
    ))
}

#[derive(Clone)]
struct RequestLimits {
    permits: Arc<Semaphore>,
    request_timeout: Duration,
}

#[derive(Clone)]
struct FleetRequestLimits {
    limits: RequestLimits,
    metrics: Arc<FleetMetrics>,
}

async fn enforce_request_limits(
    State(limits): State<RequestLimits>,
    request: Request,
    next: Next,
) -> Response {
    enforce_request_limits_inner(&limits, request, next).await
}

async fn enforce_request_limits_with_fleet_metrics(
    State(state): State<FleetRequestLimits>,
    request: Request,
    next: Next,
) -> Response {
    let is_fleet_poll = request.uri().path() == "/v1/fleet/poll";
    let started = std::time::Instant::now();
    let response = enforce_request_limits_inner(&state.limits, request, next).await;
    if is_fleet_poll
        && let Some(outcome) = response
            .extensions()
            .get::<cp_api::fleet::FleetPollObservation>()
            .copied()
    {
        let _ = state.metrics.record_observation(outcome, started.elapsed());
    }
    response
}

async fn enforce_request_limits_inner(
    limits: &RequestLimits,
    request: Request,
    next: Next,
) -> Response {
    let is_fleet_poll = request.uri().path() == "/v1/fleet/poll";
    match timeout(limits.request_timeout, async {
        let permit = limits.permits.acquire().await.map_err(|_| ())?;
        let response = next.run(request).await;
        drop(permit);
        Ok::<_, ()>(response)
    })
    .await
    {
        Ok(Ok(response)) => response,
        Ok(Err(())) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        Err(_) if is_fleet_poll => cp_api::fleet::FleetHttpError::Internal.into_response(),
        Err(_) => StatusCode::REQUEST_TIMEOUT.into_response(),
    }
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
    connection_limit: usize,
    header_read_timeout: Duration,
) -> Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let acceptor = tokio_rustls::TlsAcceptor::from(tls);
    let connection_permits = Arc::new(Semaphore::new(connection_limit));
    let mut connections = JoinSet::new();
    let graceful = GracefulShutdown::new();
    tokio::pin!(shutdown);

    loop {
        let permit = tokio::select! {
            biased;
            () = &mut shutdown => break,
            permit = Arc::clone(&connection_permits).acquire_owned() => {
                permit.map_err(|_| anyhow!("API listener failed"))?
            }
        };
        tokio::select! {
            biased;
            () = &mut shutdown => break,
            accepted = listener.accept() => {
                let (stream, _) = accepted.map_err(|_| anyhow!("API listener failed"))?;
                let acceptor = acceptor.clone();
                let app = app.clone();
                let watcher = graceful.watcher();
                connections.spawn(async move {
                    let _permit = permit;
                    serve_connection(acceptor, stream, app, watcher, header_read_timeout).await;
                });
            }
        }
    }

    let drain = async {
        tokio::join!(graceful.shutdown(), drain_connections(&mut connections));
    };
    if timeout(drain_timeout, drain).await.is_err() {
        connections.abort_all();
        drain_connections(&mut connections).await;
    }
    Ok(())
}

async fn serve_connection(
    acceptor: tokio_rustls::TlsAcceptor,
    stream: tokio::net::TcpStream,
    app: Router,
    watcher: Watcher,
    header_read_timeout: Duration,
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
    let mut builder = Http1Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(header_read_timeout);
    let _ = watcher
        .watch(builder.serve_connection(TokioIo::new(stream), service))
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

/// Serve probes with the shared process-local metric registry.
///
/// # Errors
///
/// Returns a sanitized error if the probe listener fails.
pub async fn serve_probes_with_metrics<F>(
    listener: TcpListener,
    readiness: Readiness,
    metrics: Arc<FleetMetrics>,
    shutdown: F,
) -> Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    axum::serve(listener, probe_router_with_metrics(readiness, metrics))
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
        if !run_readiness_cycle(
            readiness.clone(),
            async { store.ping().await.is_ok() },
            async { transit.readiness_check().await.is_ok() },
            shutdown.clone(),
        )
        .await
        {
            break;
        }
        tokio::select! {
            () = sleep(interval) => {},
            () = wait_for_shutdown(shutdown.clone()) => break,
        }
    }
}

/// Run the single bounded maintenance loop without taking ownership of store
/// state. A failed batch records availability and is retried at the next tick.
async fn maintenance_loop(
    store: Arc<dyn FleetPollStore>,
    metrics: Arc<FleetMetrics>,
    shutdown: watch::Receiver<bool>,
) {
    let mut cadence = interval_at(Instant::now() + MAINTENANCE_INTERVAL, MAINTENANCE_INTERVAL);
    cadence.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            () = wait_for_shutdown(shutdown.clone()) => return,
            _ = cadence.tick() => {},
        }
        for _ in 0..MAINTENANCE_BATCHES {
            let outcome = tokio::select! {
                () = wait_for_shutdown(shutdown.clone()) => return,
                result = timeout(MAINTENANCE_STATEMENT_TIMEOUT, store.maintain(MAINTENANCE_LIMITS)) => result,
            };
            if let Ok(Ok(result)) = outcome {
                metrics.record_maintenance_success(result);
            } else {
                metrics.record_maintenance_failure();
                break;
            }
        }
    }
}

async fn run_readiness_cycle<PostgresCheck, TransitCheck>(
    readiness: Readiness,
    postgres_check: PostgresCheck,
    transit_check: TransitCheck,
    shutdown: watch::Receiver<bool>,
) -> bool
where
    PostgresCheck: Future<Output = bool>,
    TransitCheck: Future<Output = bool>,
{
    tokio::select! {
        biased;
        () = wait_for_shutdown(shutdown) => false,
        (postgres_ready, transit_ready) = async { tokio::join!(postgres_check, transit_check) } => {
            readiness.publish(postgres_ready, transit_ready);
            true
        }
    }
}

async fn shutdown_signal() -> Result<()> {
    tokio::signal::ctrl_c()
        .await
        .context("shutdown signal was unavailable")
}

async fn supervise<Signal>(
    signal: Signal,
    shutdown_tx: watch::Sender<bool>,
    mut api: tokio::task::JoinHandle<Result<()>>,
    mut probes: tokio::task::JoinHandle<Result<()>>,
    mut checker: tokio::task::JoinHandle<Result<()>>,
) -> Result<()>
where
    Signal: Future<Output = Result<()>>,
{
    enum Trigger {
        Signal,
        Api,
        Probes,
        Checker,
    }

    let (trigger, primary_result) = tokio::select! {
        signal_result = signal => {
            (Trigger::Signal, signal_result)
        }
        result = &mut api => {
            (Trigger::Api, task_completion("API serving", result))
        }
        result = &mut probes => {
            (Trigger::Probes, task_completion("probe serving", result))
        }
        result = &mut checker => {
            (Trigger::Checker, task_completion("readiness", result))
        }
    };

    let _ = shutdown_tx.send(true);
    let drain_result = match trigger {
        Trigger::Signal => {
            let api_result = await_task("API serving", api).await;
            let probes_result = await_task("probe serving", probes).await;
            let checker_result = await_task("readiness", checker).await;
            api_result.and(probes_result).and(checker_result)
        }
        Trigger::Api => {
            let probes_result = await_task("probe serving", probes).await;
            let checker_result = await_task("readiness", checker).await;
            probes_result.and(checker_result)
        }
        Trigger::Probes => {
            let api_result = await_task("API serving", api).await;
            let checker_result = await_task("readiness", checker).await;
            api_result.and(checker_result)
        }
        Trigger::Checker => {
            let api_result = await_task("API serving", api).await;
            let probes_result = await_task("probe serving", probes).await;
            api_result.and(probes_result)
        }
    };
    match primary_result {
        Ok(()) => drain_result,
        Err(error) => Err(error),
    }
}

fn task_completion(
    task: &str,
    result: std::result::Result<Result<()>, tokio::task::JoinError>,
) -> Result<()> {
    match result {
        Ok(Ok(())) => Err(anyhow!("{task} task exited unexpectedly")),
        Ok(Err(error)) => Err(error),
        Err(_) => Err(anyhow!("{task} task failed")),
    }
}

async fn await_task(task: &str, handle: tokio::task::JoinHandle<Result<()>>) -> Result<()> {
    handle.await.map_err(|_| anyhow!("{task} task failed"))?
}

async fn wait_for_shutdown(mut shutdown: watch::Receiver<bool>) {
    if !*shutdown.borrow() {
        let _ = shutdown.changed().await;
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::{
        collections::VecDeque,
        future::pending,
        sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use anyhow::anyhow;
    use axum::{
        Router,
        body::Body,
        http::{Request, StatusCode},
        response::IntoResponse as _,
        routing::{get, post},
    };
    use tokio::{
        sync::{Notify, watch},
        time::{advance, timeout},
    };
    use tower::ServiceExt as _;

    use super::{
        apply_request_limits, apply_request_limits_with_fleet_metrics, development_state,
        maintenance_loop, postgres_pool_options, run_readiness_cycle, spawn_serve_tasks,
        sqlx_startup_error_class, supervise,
    };
    use crate::{Cli, Readiness};
    use clap::Parser as _;
    use cp_api::{
        auth::authenticate_request,
        authorization::{NewSnapshotBinding, SnapshotId, WorkspaceId},
        fleet::{FleetPollObservation, FleetPollOutcome},
    };
    use cp_runner_svc::{
        FleetPollStore, FleetStoreError, FleetStoreOutcome, MaintenanceLimits, MaintenanceResult,
    };

    #[derive(Debug)]
    struct CountingMaintenanceStore(AtomicUsize);

    #[async_trait::async_trait]
    impl FleetPollStore for CountingMaintenanceStore {
        async fn poll(
            &self,
            _principal: cp_runner_svc::FleetPrincipal,
            _request: &cp_runner_svc::ValidatedFleetPoll,
        ) -> Result<FleetStoreOutcome, FleetStoreError> {
            Err(FleetStoreError::Unavailable)
        }

        async fn maintain(
            &self,
            limits: MaintenanceLimits,
        ) -> Result<MaintenanceResult, FleetStoreError> {
            assert_eq!(limits.receipt_rows, 10_000);
            assert_eq!(limits.other_rows, 1_000);
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(MaintenanceResult::default())
        }
    }

    #[derive(Debug)]
    enum MaintenanceStep {
        Success(MaintenanceResult),
        Failure,
        Pending(Arc<Notify>),
    }

    /// A bounded fake maintenance store. Only successful steps increment the
    /// mutation counter, so failure and cancellation cannot mutate ownership.
    #[derive(Debug)]
    struct ScriptedMaintenanceStore {
        steps: Mutex<VecDeque<MaintenanceStep>>,
        default_result: MaintenanceResult,
        calls: AtomicUsize,
        successful_calls: AtomicUsize,
    }

    impl ScriptedMaintenanceStore {
        fn new(
            steps: impl IntoIterator<Item = MaintenanceStep>,
            result: MaintenanceResult,
        ) -> Self {
            Self {
                steps: Mutex::new(steps.into_iter().collect()),
                default_result: result,
                calls: AtomicUsize::new(0),
                successful_calls: AtomicUsize::new(0),
            }
        }
    }

    #[async_trait::async_trait]
    impl FleetPollStore for ScriptedMaintenanceStore {
        async fn poll(
            &self,
            _principal: cp_runner_svc::FleetPrincipal,
            _request: &cp_runner_svc::ValidatedFleetPoll,
        ) -> Result<FleetStoreOutcome, FleetStoreError> {
            Err(FleetStoreError::Unavailable)
        }

        async fn maintain(
            &self,
            limits: MaintenanceLimits,
        ) -> Result<MaintenanceResult, FleetStoreError> {
            assert_eq!(limits.receipt_rows, 10_000);
            assert_eq!(limits.other_rows, 1_000);
            self.calls.fetch_add(1, Ordering::SeqCst);
            let step = self
                .steps
                .lock()
                .expect("scripted maintenance mutex is not poisoned")
                .pop_front();
            match step.unwrap_or(MaintenanceStep::Success(self.default_result)) {
                MaintenanceStep::Success(result) => {
                    self.successful_calls.fetch_add(1, Ordering::SeqCst);
                    Ok(result)
                }
                MaintenanceStep::Failure => Err(FleetStoreError::Unavailable),
                MaintenanceStep::Pending(started) => {
                    started.notify_one();
                    pending::<Result<MaintenanceResult, FleetStoreError>>().await
                }
            }
        }
    }

    /// This exercises the production task-spawn boundary with a pending first
    /// Transit check. Both listener accept loops become active before that
    /// checker can resolve.
    #[tokio::test]
    async fn serve_start_spawns_listener_accept_loops_before_pending_transit_check() {
        let api_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind API listener");
        let api_address = api_listener.local_addr().expect("read API address");
        let probe_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind probe listener");
        let probe_address = probe_listener.local_addr().expect("read probe address");
        let api_started = Arc::new(Notify::new());
        let probes_started = Arc::new(Notify::new());
        let transit_started = Arc::new(Notify::new());
        let api_wait = Arc::clone(&api_started).notified_owned();
        let probes_wait = Arc::clone(&probes_started).notified_owned();
        let transit_wait = Arc::clone(&transit_started).notified_owned();

        let (api, probes, checker) = spawn_serve_tasks(
            async move {
                api_started.notify_one();
                let _ = api_listener.accept().await.expect("accept API connection");
                Ok(())
            },
            async move {
                probes_started.notify_one();
                let _ = probe_listener
                    .accept()
                    .await
                    .expect("accept probe connection");
                Ok(())
            },
            async move {
                transit_started.notify_one();
                pending::<()>().await;
                Ok(())
            },
        );

        timeout(Duration::from_secs(1), transit_wait)
            .await
            .expect("first Transit check begins and remains pending");
        timeout(Duration::from_secs(1), api_wait)
            .await
            .expect("API accept loop starts despite pending Transit");
        timeout(Duration::from_secs(1), probes_wait)
            .await
            .expect("probe accept loop starts despite pending Transit");
        let _api_connection = tokio::net::TcpStream::connect(api_address)
            .await
            .expect("API listener accepts while Transit is pending");
        let _probe_connection = tokio::net::TcpStream::connect(probe_address)
            .await
            .expect("probe listener accepts while Transit is pending");
        api.await
            .expect("API task joins")
            .expect("API loop succeeds");
        probes
            .await
            .expect("probe task joins")
            .expect("probe loop succeeds");
        checker.abort();
        let _ = checker.await;
    }

    #[tokio::test(start_paused = true)]
    async fn maintenance_waits_sixty_seconds_runs_four_bounded_batches_and_stops_on_shutdown() {
        let store = Arc::new(CountingMaintenanceStore(AtomicUsize::new(0)));
        let metrics = Arc::new(crate::FleetMetrics::default());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(maintenance_loop(store.clone(), metrics, shutdown_rx));
        tokio::task::yield_now().await;
        advance(Duration::from_secs(59)).await;
        tokio::task::yield_now().await;
        assert_eq!(store.0.load(Ordering::SeqCst), 0);
        advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(store.0.load(Ordering::SeqCst), 4);
        shutdown_tx.send(true).expect("maintenance receiver exists");
        task.await.expect("maintenance task must not panic");
    }

    /// This catches running a later batch after the current interval has an
    /// authoritative maintenance failure.
    #[tokio::test(start_paused = true)]
    async fn maintenance_failure_stops_the_interval_and_retries_on_the_next_one() {
        let store = Arc::new(ScriptedMaintenanceStore::new(
            [
                MaintenanceStep::Failure,
                MaintenanceStep::Success(MaintenanceResult::default()),
                MaintenanceStep::Success(MaintenanceResult::default()),
                MaintenanceStep::Success(MaintenanceResult::default()),
                MaintenanceStep::Success(MaintenanceResult::default()),
            ],
            MaintenanceResult::default(),
        ));
        let metrics = Arc::new(crate::FleetMetrics::default());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(maintenance_loop(
            store.clone(),
            metrics.clone(),
            shutdown_rx,
        ));
        tokio::task::yield_now().await;

        advance(Duration::from_secs(60)).await;
        tokio::task::yield_now().await;
        assert_eq!(store.calls.load(Ordering::SeqCst), 1);
        assert_eq!(store.successful_calls.load(Ordering::SeqCst), 0);
        let first_interval = metrics.render();
        assert!(first_interval.contains("cp_fleet_maintenance_failures_total 1\n"));
        assert!(first_interval.contains("cp_fleet_polls_failed_total 0\n"));

        advance(Duration::from_secs(60)).await;
        tokio::task::yield_now().await;
        assert_eq!(store.calls.load(Ordering::SeqCst), 5);
        assert_eq!(store.successful_calls.load(Ordering::SeqCst), 4);
        shutdown_tx.send(true).expect("maintenance receiver exists");
        task.await.expect("maintenance task must not panic");
    }

    /// This catches two local maintenance loops sharing a process-local gauge
    /// or exceeding their independently bounded four-call intervals.
    #[tokio::test(start_paused = true)]
    async fn concurrent_maintenance_loops_keep_bounded_calls_and_matching_snapshots() {
        let result = MaintenanceResult {
            receipts_deleted: 1,
            active_sessions: 3,
            stale_capacity_rows: 5,
            current_leases: 7,
            dead_letter_jobs: 11,
            ..MaintenanceResult::default()
        };
        let store = Arc::new(ScriptedMaintenanceStore::new([], result));
        let first_metrics = Arc::new(crate::FleetMetrics::default());
        let second_metrics = Arc::new(crate::FleetMetrics::default());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let first = tokio::spawn(maintenance_loop(
            store.clone(),
            first_metrics.clone(),
            shutdown_rx.clone(),
        ));
        let second = tokio::spawn(maintenance_loop(
            store.clone(),
            second_metrics.clone(),
            shutdown_rx,
        ));
        tokio::task::yield_now().await;

        advance(Duration::from_secs(60)).await;
        tokio::task::yield_now().await;
        assert_eq!(store.calls.load(Ordering::SeqCst), 8);
        assert_eq!(store.successful_calls.load(Ordering::SeqCst), 8);
        for metrics in [first_metrics, second_metrics] {
            let exposition = metrics.render();
            for expected in [
                "cp_fleet_cleanup_total 4\n",
                "cp_fleet_active_sessions 3\n",
                "cp_fleet_stale_capacity_rows 5\n",
                "cp_fleet_current_leases 7\n",
                "cp_fleet_dead_letter_jobs 11\n",
            ] {
                assert!(
                    exposition.contains(expected),
                    "missing {expected}: {exposition}"
                );
            }
        }
        shutdown_tx.send(true).expect("maintenance receivers exist");
        first.await.expect("first maintenance task must not panic");
        second
            .await
            .expect("second maintenance task must not panic");
    }

    /// This catches a sleeping maintenance loop missing shutdown and starting a
    /// new database call afterward.
    #[tokio::test(start_paused = true)]
    async fn maintenance_shutdown_while_sleeping_starts_no_store_call() {
        let store = Arc::new(ScriptedMaintenanceStore::new(
            [],
            MaintenanceResult::default(),
        ));
        let metrics = Arc::new(crate::FleetMetrics::default());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(maintenance_loop(store.clone(), metrics, shutdown_rx));
        tokio::task::yield_now().await;

        shutdown_tx.send(true).expect("maintenance receiver exists");
        task.await.expect("maintenance task must not panic");
        assert_eq!(store.calls.load(Ordering::SeqCst), 0);
    }

    /// This catches a pending store call delaying graceful shutdown or being
    /// incorrectly counted as a maintenance failure.
    #[tokio::test(start_paused = true)]
    async fn maintenance_shutdown_cancels_a_pending_store_call() {
        let started = Arc::new(Notify::new());
        let started_for_wait = Arc::clone(&started);
        let started_wait = started_for_wait.notified();
        let store = Arc::new(ScriptedMaintenanceStore::new(
            [MaintenanceStep::Pending(started)],
            MaintenanceResult::default(),
        ));
        let metrics = Arc::new(crate::FleetMetrics::default());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(maintenance_loop(
            store.clone(),
            metrics.clone(),
            shutdown_rx,
        ));
        tokio::task::yield_now().await;

        advance(Duration::from_secs(60)).await;
        started_wait.await;
        shutdown_tx.send(true).expect("maintenance receiver exists");
        task.await.expect("maintenance task must not panic");
        assert_eq!(store.calls.load(Ordering::SeqCst), 1);
        assert_eq!(store.successful_calls.load(Ordering::SeqCst), 0);
        assert!(
            metrics
                .render()
                .contains("cp_fleet_maintenance_failures_total 0\n")
        );
    }

    /// This catches a statement timeout terminating the maintenance loop
    /// rather than recording one maintenance failure and retrying later.
    #[tokio::test(start_paused = true)]
    async fn maintenance_timeout_records_one_failure_and_retries_next_interval() {
        let started = Arc::new(Notify::new());
        let started_for_wait = Arc::clone(&started);
        let started_wait = started_for_wait.notified();
        let store = Arc::new(ScriptedMaintenanceStore::new(
            [
                MaintenanceStep::Pending(started),
                MaintenanceStep::Success(MaintenanceResult::default()),
                MaintenanceStep::Success(MaintenanceResult::default()),
                MaintenanceStep::Success(MaintenanceResult::default()),
                MaintenanceStep::Success(MaintenanceResult::default()),
            ],
            MaintenanceResult::default(),
        ));
        let metrics = Arc::new(crate::FleetMetrics::default());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(maintenance_loop(
            store.clone(),
            metrics.clone(),
            shutdown_rx,
        ));
        tokio::task::yield_now().await;

        advance(Duration::from_secs(60)).await;
        started_wait.await;
        advance(Duration::from_secs(5)).await;
        tokio::task::yield_now().await;
        assert_eq!(store.calls.load(Ordering::SeqCst), 1);
        assert_eq!(store.successful_calls.load(Ordering::SeqCst), 0);
        assert!(
            metrics
                .render()
                .contains("cp_fleet_maintenance_failures_total 1\n")
        );

        advance(Duration::from_secs(60)).await;
        tokio::task::yield_now().await;
        assert_eq!(store.calls.load(Ordering::SeqCst), 5);
        assert_eq!(store.successful_calls.load(Ordering::SeqCst), 4);
        shutdown_tx.send(true).expect("maintenance receiver exists");
        task.await.expect("maintenance task must not panic");
    }

    /// A statement-timeout-length maintenance batch must retain the original
    /// 60-second cadence and cannot create a delayed or repeated tick.
    #[tokio::test(start_paused = true)]
    async fn long_maintenance_batch_keeps_anchored_cadence_without_missed_tick_burst() {
        let started = Arc::new(Notify::new());
        let started_for_wait = Arc::clone(&started);
        let started_wait = started_for_wait.notified();
        let store = Arc::new(ScriptedMaintenanceStore::new(
            [MaintenanceStep::Pending(started)],
            MaintenanceResult::default(),
        ));
        let metrics = Arc::new(crate::FleetMetrics::default());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(maintenance_loop(store.clone(), metrics, shutdown_rx));
        tokio::task::yield_now().await;

        advance(Duration::from_secs(60)).await;
        started_wait.await;
        advance(Duration::from_secs(5)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            store.calls.load(Ordering::SeqCst),
            1,
            "the timed-out batch starts no replacement work"
        );

        advance(Duration::from_secs(54)).await;
        tokio::task::yield_now().await;
        assert_eq!(store.calls.load(Ordering::SeqCst), 1);
        advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            store.calls.load(Ordering::SeqCst),
            5,
            "the following cycle remains anchored at 120 seconds"
        );

        shutdown_tx.send(true).expect("maintenance receiver exists");
        task.await.expect("maintenance task must not panic");
    }

    /// This catches status-based fleet instrumentation: the route-owned typed
    /// outcome is authoritative even if an intermediary response has status 200.
    #[tokio::test]
    async fn fleet_metrics_use_the_typed_route_outcome_not_http_status() {
        let metrics = Arc::new(crate::FleetMetrics::default());
        let app = apply_request_limits_with_fleet_metrics(
            Router::new().route(
                "/v1/fleet/poll",
                post(|| async {
                    let mut response = StatusCode::OK.into_response();
                    response
                        .extensions_mut()
                        .insert(FleetPollObservation::new(FleetPollOutcome::FailedInternal));
                    response
                }),
            ),
            1,
            Duration::from_secs(1),
            metrics.clone(),
        );

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/fleet/poll")
                    .body(Body::empty())
                    .expect("request is valid"),
            )
            .await
            .expect("router remains infallible");

        assert_eq!(response.status(), StatusCode::OK);
        let exposition = metrics.render();
        assert!(exposition.contains("cp_fleet_polls_accepted_total 0\n"));
        assert!(exposition.contains("cp_fleet_polls_failed_total 1\n"));
    }

    #[tokio::test]
    async fn outer_timeout_covers_concurrency_admission() {
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let app = apply_request_limits(
            Router::new().route(
                "/",
                get({
                    let started = Arc::clone(&started);
                    let release = Arc::clone(&release);
                    move || {
                        let started = Arc::clone(&started);
                        let release = Arc::clone(&release);
                        async move {
                            started.notify_one();
                            release.notified().await;
                            "complete"
                        }
                    }
                }),
            ),
            1,
            Duration::from_millis(60),
        );
        let first = tokio::spawn(app.clone().oneshot(Request::new(Body::empty())));
        started.notified().await;

        let queued = timeout(
            Duration::from_millis(90),
            app.oneshot(Request::new(Body::empty())),
        )
        .await
        .expect("queued request must complete by the outer deadline")
        .expect("router must remain infallible");
        assert_eq!(queued.status(), StatusCode::REQUEST_TIMEOUT);

        release.notify_one();
        first
            .await
            .expect("first task must not panic")
            .expect("router must remain infallible");
    }

    #[tokio::test(start_paused = true)]
    async fn fleet_timeout_is_a_typed_internal_outcome_for_metrics() {
        let metrics = Arc::new(crate::FleetMetrics::default());
        let app = apply_request_limits_with_fleet_metrics(
            Router::new().route(
                "/v1/fleet/poll",
                post(|| async { pending::<axum::response::Response>().await }),
            ),
            1,
            Duration::from_millis(1),
            metrics.clone(),
        );
        let request = Request::builder()
            .method("POST")
            .uri("/v1/fleet/poll")
            .body(Body::empty())
            .expect("request is valid");
        let task = tokio::spawn(app.oneshot(request));
        tokio::task::yield_now().await;
        advance(Duration::from_millis(1)).await;
        let response = task
            .await
            .expect("timeout task must not panic")
            .expect("router is infallible");

        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            response
                .extensions()
                .get::<FleetPollObservation>()
                .copied()
                .expect("fleet timeout has typed observation")
                .outcome(),
            FleetPollOutcome::FailedInternal
        );
        assert!(metrics.render().contains("cp_fleet_polls_failed_total 1\n"));
    }

    #[tokio::test(start_paused = true)]
    async fn fleet_metrics_limit_keeps_non_fleet_timeout_as_request_timeout() {
        let metrics = Arc::new(crate::FleetMetrics::default());
        let app = apply_request_limits_with_fleet_metrics(
            Router::new().route(
                "/healthz",
                get(|| async { pending::<axum::response::Response>().await }),
            ),
            1,
            Duration::from_millis(1),
            metrics.clone(),
        );
        let request = Request::builder()
            .uri("/healthz")
            .body(Body::empty())
            .expect("request is valid");
        let task = tokio::spawn(app.oneshot(request));
        tokio::task::yield_now().await;
        advance(Duration::from_millis(1)).await;
        let response = task
            .await
            .expect("timeout task must not panic")
            .expect("router is infallible");

        assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
        assert!(metrics.render().contains("cp_fleet_polls_failed_total 0\n"));
    }

    /// A development restart must recreate—not reuse—the in-memory durable
    /// authorization state that guards wrap and release operations.
    #[tokio::test]
    async fn development_state_factory_loses_snapshot_bindings_on_restart() {
        let directory = tempfile::TempDir::new().expect("temporary token directory");
        let token_file = directory.path().join("development-token");
        std::fs::write(&token_file, "development-token-long-enough\n")
            .expect("write development token");
        let config = Cli::try_parse_from([
            "cp-server",
            "--development",
            "serve",
            "--development-bearer-token-file",
            token_file.to_str().expect("UTF-8 temporary path"),
        ])
        .expect("parse development configuration")
        .into_serve_config()
        .expect("validate development configuration");
        let first = development_state(&config).expect("build first development state");
        let principal = authenticate_request(
            &first.auth,
            None,
            Some("Bearer development-token-long-enough"),
        )
        .expect("authenticate development principal");
        let runner = first
            .authorizer
            .resolve_active_runner(&principal, 10)
            .await
            .expect("resolve development runner");
        let policy = [0x51; 32];
        let first_binding = NewSnapshotBinding::new(
            SnapshotId::new("snapshot-restart").expect("valid snapshot"),
            WorkspaceId::new("workspace-restart").expect("valid workspace"),
            [0x52; 32],
            policy,
        );
        first
            .authorizer
            .require_policy_binding(&runner, &policy, 10)
            .await
            .expect("development policy exists");
        first
            .authorizer
            .record_snapshot_binding(&runner, &first_binding, 10)
            .await
            .expect("record first snapshot binding");

        let second = development_state(&config).expect("build restarted development state");
        let runner = second
            .authorizer
            .resolve_active_runner(&principal, 11)
            .await
            .expect("resolve restarted development runner");
        let second_binding = NewSnapshotBinding::new(
            SnapshotId::new("snapshot-restart").expect("valid snapshot"),
            WorkspaceId::new("workspace-restart").expect("valid workspace"),
            [0x53; 32],
            policy,
        );
        second
            .authorizer
            .require_policy_binding(&runner, &policy, 11)
            .await
            .expect("restarted development policy exists");
        second
            .authorizer
            .record_snapshot_binding(&runner, &second_binding, 11)
            .await
            .expect("restarted state has no prior snapshot binding");
    }

    #[test]
    fn postgres_pool_options_match_serve_configuration() {
        let options = postgres_pool_options(Duration::from_secs(2), 16);
        assert_eq!(options.get_acquire_timeout(), Duration::from_secs(2));
        assert_eq!(options.get_max_connections(), 16);
    }

    #[test]
    fn sqlx_startup_classifier_never_includes_nested_error_text() {
        let secret_shaped_detail = [
            "postgres",
            "://",
            "user",
            ":",
            "redacted",
            "@",
            "database.invalid",
            "/control_plane",
        ]
        .concat();
        let errors = [
            sqlx::Error::InvalidArgument(secret_shaped_detail.clone()),
            sqlx::Error::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                secret_shaped_detail.clone(),
            )),
            sqlx::Error::Io(std::io::Error::other(secret_shaped_detail.clone())),
        ];

        for error in &errors {
            let class = sqlx_startup_error_class(error);
            assert!(!class.contains(&secret_shaped_detail), "{class}");
        }
        assert_eq!(sqlx_startup_error_class(&errors[1]), "connection refused");
        assert_eq!(sqlx_startup_error_class(&errors[2]), "network I/O");
    }

    #[tokio::test]
    async fn child_failure_triggers_shared_shutdown_and_is_returned() {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let observer = shutdown_rx.clone();
        let api = tokio::spawn(async { Err(anyhow!("API listener failed")) });
        let probes = tokio::spawn({
            let shutdown = shutdown_rx.clone();
            async move {
                super::wait_for_shutdown(shutdown).await;
                Ok(())
            }
        });
        let checker = tokio::spawn(async move {
            super::wait_for_shutdown(shutdown_rx).await;
            Ok(())
        });

        let error = supervise(pending(), shutdown_tx, api, probes, checker)
            .await
            .expect_err("an API task failure must fail supervision");
        assert!(error.to_string().contains("API listener failed"));
        assert!(*observer.borrow());
    }

    #[tokio::test]
    async fn readiness_cycle_publishes_one_aggregate_and_can_cancel() {
        let readiness = Readiness::default();
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        assert!(
            run_readiness_cycle(
                readiness.clone(),
                async { true },
                async { false },
                shutdown_rx
            )
            .await
        );
        assert!(!readiness.is_ready());

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        shutdown_tx.send(true).expect("watch receiver must exist");
        assert!(
            !run_readiness_cycle(readiness, pending::<bool>(), pending::<bool>(), shutdown_rx,)
                .await
        );
    }
}
