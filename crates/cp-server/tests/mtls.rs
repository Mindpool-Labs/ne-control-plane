//! Real TLS handshakes for the control-plane API listener.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use anyhow::Result;
use axum::{Extension, Router, response::IntoResponse, routing::get};
use cp_api::fleet::{FleetPollObservation, FleetPollOutcome};
use cp_api::{
    AppState,
    auth::{AuthMode, ClientPrincipal},
    authorization::InMemoryDevelopmentAuthorizer,
    replay::InMemoryNonceStore,
};
use cp_kms::{BindingContext, KmsBackend, KmsError, WrappedDek};
use cp_runner_svc::{
    FleetPollStore, FleetService, FleetStoreError, FleetStoreOutcome, MaintenanceLimits,
    MaintenanceResult,
};
use cp_server::{
    Component, ComponentReadiness, FleetMetrics, Readiness, build_server_tls,
    serve::production_router, serve_mtls, serve_probes, serve_probes_with_metrics,
};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, date_time_ymd,
};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream},
    sync::{Notify, oneshot},
    time::timeout,
};
use tokio_rustls::{TlsConnector, client::TlsStream};
use zeroize::Zeroizing;

#[derive(Debug)]
struct UnavailableKms {
    calls: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl KmsBackend for UnavailableKms {
    async fn wrap(
        &self,
        _dek: &Zeroizing<[u8; 32]>,
        _ctx: &BindingContext<'_>,
    ) -> Result<WrappedDek, KmsError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(KmsError::Unavailable("test transit unavailable".to_owned()))
    }

    async fn unwrap(
        &self,
        _wrapped: &WrappedDek,
        _ctx: &BindingContext<'_>,
    ) -> Result<Zeroizing<[u8; 32]>, KmsError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(KmsError::Unavailable("test transit unavailable".to_owned()))
    }
}

#[derive(Debug)]
struct UnavailableFleetStore;

#[async_trait::async_trait]
impl FleetPollStore for UnavailableFleetStore {
    async fn poll(
        &self,
        _principal: cp_runner_svc::FleetPrincipal,
        _request: &cp_runner_svc::ValidatedFleetPoll,
    ) -> Result<FleetStoreOutcome, FleetStoreError> {
        Err(FleetStoreError::Unavailable)
    }

    async fn maintain(
        &self,
        _limits: MaintenanceLimits,
    ) -> Result<MaintenanceResult, FleetStoreError> {
        Err(FleetStoreError::Unavailable)
    }
}

struct TestCertificates {
    directory: TempDir,
    server_ca: Certificate,
    valid_client: (Certificate, KeyPair),
    wrong_ca_client: (Certificate, KeyPair),
    expired_client: (Certificate, KeyPair),
}

impl TestCertificates {
    fn new() -> Result<Self> {
        let (server_ca, server_ca_key) = certificate_authority("server-ca")?;
        let (wrong_ca, wrong_ca_key) = certificate_authority("wrong-ca")?;
        let (server, server_key) = signed_certificate(
            &server_ca,
            &server_ca_key,
            vec![ExtendedKeyUsagePurpose::ServerAuth],
            false,
        )?;
        let valid_client = signed_certificate(
            &server_ca,
            &server_ca_key,
            vec![ExtendedKeyUsagePurpose::ClientAuth],
            false,
        )?;
        let wrong_ca_client = signed_certificate(
            &wrong_ca,
            &wrong_ca_key,
            vec![ExtendedKeyUsagePurpose::ClientAuth],
            false,
        )?;
        let expired_client = signed_certificate(
            &server_ca,
            &server_ca_key,
            vec![ExtendedKeyUsagePurpose::ClientAuth],
            true,
        )?;
        let directory = TempDir::new()?;
        std::fs::write(directory.path().join("server.pem"), server.pem())?;
        std::fs::write(
            directory.path().join("server-key.pem"),
            server_key.serialize_pem(),
        )?;
        std::fs::write(directory.path().join("runner-ca.pem"), server_ca.pem())?;

        Ok(Self {
            directory,
            server_ca,
            valid_client,
            wrong_ca_client,
            expired_client,
        })
    }

    fn server_tls(&self) -> Result<Arc<rustls::ServerConfig>> {
        build_server_tls(
            &self.directory.path().join("server.pem"),
            &self.directory.path().join("server-key.pem"),
            &self.directory.path().join("runner-ca.pem"),
        )
    }

    fn client_config(&self, certificate: &(Certificate, KeyPair)) -> Arc<ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(self.server_ca.der().to_vec()))
            .unwrap();
        Arc::new(
            ClientConfig::builder()
                .with_root_certificates(roots)
                .with_client_auth_cert(
                    vec![CertificateDer::from(certificate.0.der().to_vec())],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certificate.1.serialize_der())),
                )
                .unwrap(),
        )
    }

    fn client_without_certificate(&self) -> Arc<ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(self.server_ca.der().to_vec()))
            .unwrap();
        Arc::new(
            ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    }
}

fn certificate_authority(common_name: &str) -> Result<(Certificate, KeyPair)> {
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let key = KeyPair::generate()?;
    Ok((params.self_signed(&key)?, key))
}

fn signed_certificate(
    ca: &Certificate,
    ca_key: &KeyPair,
    usages: Vec<ExtendedKeyUsagePurpose>,
    expired: bool,
) -> Result<(Certificate, KeyPair)> {
    let mut params = CertificateParams::new(vec!["localhost".to_owned()])?;
    params.extended_key_usages = usages;
    if expired {
        params.not_before = date_time_ymd(1975, 1, 1);
        params.not_after = date_time_ymd(1976, 1, 1);
    }
    let key = KeyPair::generate()?;
    Ok((params.signed_by(&key, ca, ca_key)?, key))
}

async fn tls_connect(
    address: SocketAddr,
    config: Arc<ClientConfig>,
) -> Result<TlsStream<TcpStream>> {
    let stream = TcpStream::connect(address).await?;
    let name = ServerName::try_from("localhost")?.to_owned();
    Ok(TlsConnector::from(config).connect(name, stream).await?)
}

async fn get_response(mut stream: TlsStream<TcpStream>) -> Result<String> {
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await?;
    let mut response = String::new();
    stream.read_to_string(&mut response).await?;
    Ok(response)
}

async fn request_response(mut stream: TlsStream<TcpStream>, request: &str) -> Result<String> {
    stream.write_all(request.as_bytes()).await?;
    let mut response = String::new();
    stream.read_to_string(&mut response).await?;
    Ok(response)
}

async fn probe_response(address: SocketAddr, path: &str) -> Result<String> {
    let mut stream = TcpStream::connect(address).await?;
    stream
        .write_all(
            format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await?;
    let mut response = String::new();
    stream.read_to_string(&mut response).await?;
    Ok(response)
}

async fn request_is_rejected(address: SocketAddr, config: Arc<ClientConfig>) -> Result<bool> {
    let Ok(stream) = tls_connect(address, config).await else {
        return Ok(true);
    };
    Ok(get_response(stream)
        .await
        .map_or_else(|_| true, |response| !response.starts_with("HTTP/1.1")))
}

#[tokio::test]
async fn valid_client_reaches_handler() -> Result<()> {
    let certificates = TestCertificates::new()?;
    let entries = Arc::new(AtomicUsize::new(0));
    let handler_entries = Arc::clone(&entries);
    let app = Router::new().route(
        "/",
        get(move |Extension(principal): Extension<ClientPrincipal>| {
            let entries = Arc::clone(&handler_entries);
            async move {
                entries.fetch_add(1, Ordering::SeqCst);
                format!("{principal:?}").into_response()
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let server = tokio::spawn({
        let tls = certificates.server_tls()?;
        async move {
            serve_mtls(
                listener,
                tls,
                app,
                async move {
                    let _ = shutdown_rx.await;
                },
                Duration::from_secs(1),
                1024,
                Duration::from_secs(15),
            )
            .await
        }
    });

    let response = get_response(
        tls_connect(
            address,
            certificates.client_config(&certificates.valid_client),
        )
        .await?,
    )
    .await?;
    assert!(response.starts_with("HTTP/1.1 200"));
    assert_eq!(entries.load(Ordering::SeqCst), 1);

    shutdown_tx.send(()).unwrap();
    server.await??;
    Ok(())
}

/// Transit readiness is a key-release dependency, not a listener or fleet
/// dependency. This runs the production router through both real listeners
/// with one injected unavailable KMS boundary and an authoritative fleet port.
#[tokio::test]
async fn transit_outage_keeps_fleet_listener_and_readiness_independent() -> Result<()> {
    let certificates = TestCertificates::new()?;
    let kms_calls = Arc::new(AtomicUsize::new(0));
    let app = production_router(AppState::with_authorizer_and_fleet(
        Arc::new(UnavailableKms {
            calls: Arc::clone(&kms_calls),
        }),
        Arc::new(InMemoryNonceStore::new()),
        AuthMode::MutualTls,
        Arc::new(InMemoryDevelopmentAuthorizer::new()),
        Arc::new(FleetService::new(Arc::new(UnavailableFleetStore))),
        Arc::new(|| 1_700_000_010),
    ));
    let readiness = Readiness::default();
    readiness.publish_components(ComponentReadiness::all().with(Component::Transit, false));
    let metrics = Arc::new(FleetMetrics::default());

    let api_listener = TcpListener::bind("127.0.0.1:0").await?;
    let api_address = api_listener.local_addr()?;
    let probe_listener = TcpListener::bind("127.0.0.1:0").await?;
    let probe_address = probe_listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let api = tokio::spawn({
        let tls = certificates.server_tls()?;
        async move {
            serve_mtls(
                api_listener,
                tls,
                app,
                async move {
                    let _ = shutdown_rx.await;
                },
                Duration::from_secs(1),
                1024,
                Duration::from_secs(15),
            )
            .await
        }
    });
    let (probe_shutdown_tx, probe_shutdown_rx) = oneshot::channel();
    let probes = tokio::spawn(serve_probes_with_metrics(
        probe_listener,
        readiness.clone(),
        metrics,
        async move {
            let _ = probe_shutdown_rx.await;
        },
    ));

    assert!(
        probe_response(probe_address, "/readyz/fleet")
            .await?
            .starts_with("HTTP/1.1 200")
    );
    for path in ["/readyz/key-release", "/readyz"] {
        assert!(
            probe_response(probe_address, path)
                .await?
                .starts_with("HTTP/1.1 503")
        );
    }

    let poll = r#"{"protocol":{"min_version":1,"max_version":1},"process_instance_id":"550e8400-e29b-41d4-a716-446655440000","session":null,"request_id":"550e8400-e29b-41d4-a716-446655440001","sequence":1,"capacity":{"revision":1,"configured_workspace_ceiling":1,"registered_workspaces":0,"resident_workspaces":0,"runnable_workspaces":0,"allocated_cpu_millicores":0,"allocated_memory_bytes":0,"warm_pool_reserved_slots":0,"profiles":[],"operations":[]},"supported_contracts":[],"renewals":[],"releases":[],"terminal_reports":[]}"#;
    let fleet_response = request_response(
        tls_connect(
            api_address,
            certificates.client_config(&certificates.valid_client),
        )
        .await?,
        &format!(
            "POST /v1/fleet/poll HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{poll}",
            poll.len()
        ),
    )
    .await?;
    assert!(
        fleet_response.starts_with("HTTP/1.1 503"),
        "{fleet_response}"
    );
    assert_eq!(kms_calls.load(Ordering::SeqCst), 0);

    readiness.set_transit_ready(true);
    for path in ["/readyz/fleet", "/readyz/key-release", "/readyz"] {
        assert!(
            probe_response(probe_address, path)
                .await?
                .starts_with("HTTP/1.1 200")
        );
    }

    shutdown_tx.send(()).unwrap();
    probe_shutdown_tx.send(()).unwrap();
    // Listener shutdown semantics have dedicated coverage below. Abort these
    // test fixtures after their routing assertions so a keep-alive socket can
    // never obscure the dependency-isolation result.
    api.abort();
    probes.abort();
    let _ = api.await;
    let _ = probes.await;
    Ok(())
}

#[test]
fn api_tls_advertises_only_http1() -> Result<()> {
    let certificates = TestCertificates::new()?;
    assert_eq!(
        certificates.server_tls()?.alpn_protocols,
        vec![b"http/1.1".to_vec()]
    );
    Ok(())
}

#[tokio::test]
async fn missing_wrong_ca_expired_and_plaintext_clients_never_reach_handler() -> Result<()> {
    let certificates = TestCertificates::new()?;
    let entries = Arc::new(AtomicUsize::new(0));
    let handler_entries = Arc::clone(&entries);
    let app = Router::new().route(
        "/",
        get(move || {
            let entries = Arc::clone(&handler_entries);
            async move {
                entries.fetch_add(1, Ordering::SeqCst);
                "entered"
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let server = tokio::spawn({
        let tls = certificates.server_tls()?;
        async move {
            serve_mtls(
                listener,
                tls,
                app,
                async move {
                    let _ = shutdown_rx.await;
                },
                Duration::from_secs(1),
                1024,
                Duration::from_secs(15),
            )
            .await
        }
    });

    assert!(request_is_rejected(address, certificates.client_without_certificate()).await?);
    assert_eq!(
        entries.load(Ordering::SeqCst),
        0,
        "missing client certificate"
    );
    assert!(
        request_is_rejected(
            address,
            certificates.client_config(&certificates.wrong_ca_client)
        )
        .await?
    );
    assert_eq!(
        entries.load(Ordering::SeqCst),
        0,
        "wrong CA client certificate"
    );
    assert!(
        request_is_rejected(
            address,
            certificates.client_config(&certificates.expired_client)
        )
        .await?
    );
    assert_eq!(
        entries.load(Ordering::SeqCst),
        0,
        "expired client certificate"
    );

    let mut plaintext = TcpStream::connect(address).await?;
    plaintext.write_all(b"GET / HTTP/1.1\r\n\r\n").await?;
    let mut received = [0_u8; 1];
    let received_len = plaintext.read(&mut received).await?;
    assert!(received_len == 0 || received[0] != b'H');
    assert_eq!(entries.load(Ordering::SeqCst), 0);

    shutdown_tx.send(()).unwrap();
    server.await??;
    Ok(())
}

#[tokio::test]
async fn shutdown_drains_an_in_flight_request() -> Result<()> {
    let certificates = TestCertificates::new()?;
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let app = Router::new().route(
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
                    "drained"
                }
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let server = tokio::spawn({
        let tls = certificates.server_tls()?;
        async move {
            serve_mtls(
                listener,
                tls,
                app,
                async move {
                    let _ = shutdown_rx.await;
                },
                Duration::from_secs(1),
                1024,
                Duration::from_secs(15),
            )
            .await
        }
    });

    let client = tokio::spawn(get_response(
        tls_connect(
            address,
            certificates.client_config(&certificates.valid_client),
        )
        .await?,
    ));
    started.notified().await;
    shutdown_tx.send(()).unwrap();
    tokio::task::yield_now().await;
    assert!(!server.is_finished());
    release.notify_one();
    assert!(client.await??.starts_with("HTTP/1.1 200"));
    server.await??;
    Ok(())
}

#[tokio::test]
async fn retained_connection_cannot_start_a_new_request_after_shutdown() -> Result<()> {
    let certificates = TestCertificates::new()?;
    let started = Arc::new(Notify::new());
    let entries = Arc::new(AtomicUsize::new(0));
    let app = Router::new().route(
        "/",
        get({
            let started = Arc::clone(&started);
            let entries = Arc::clone(&entries);
            move || {
                let started = Arc::clone(&started);
                let entries = Arc::clone(&entries);
                async move {
                    entries.fetch_add(1, Ordering::SeqCst);
                    started.notify_one();
                    "complete"
                }
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let server = tokio::spawn({
        let tls = certificates.server_tls()?;
        async move {
            serve_mtls(
                listener,
                tls,
                app,
                async move {
                    let _ = shutdown_rx.await;
                },
                Duration::from_secs(1),
                1024,
                Duration::from_secs(15),
            )
            .await
        }
    });

    let mut stream = tls_connect(
        address,
        certificates.client_config(&certificates.valid_client),
    )
    .await?;
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await?;
    started.notified().await;
    shutdown_tx.send(()).unwrap();

    let mut response = String::new();
    timeout(
        Duration::from_millis(100),
        stream.read_to_string(&mut response),
    )
    .await
    .expect("graceful shutdown must close the retained connection")?;
    assert!(response.starts_with("HTTP/1.1 200"));
    assert_eq!(entries.load(Ordering::SeqCst), 1);
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await?;
    let mut second_response = String::new();
    timeout(
        Duration::from_millis(100),
        stream.read_to_string(&mut second_response),
    )
    .await
    .expect("closed connection must not wait for a second response")?;
    assert!(second_response.is_empty());
    assert_eq!(entries.load(Ordering::SeqCst), 1);
    server.await??;
    Ok(())
}

#[tokio::test]
async fn stalled_pre_tls_connection_holds_the_only_connection_permit() -> Result<()> {
    let certificates = TestCertificates::new()?;
    let entries = Arc::new(AtomicUsize::new(0));
    let app = Router::new().route(
        "/",
        get({
            let entries = Arc::clone(&entries);
            move || {
                let entries = Arc::clone(&entries);
                async move {
                    entries.fetch_add(1, Ordering::SeqCst);
                    "entered"
                }
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let server = tokio::spawn({
        let tls = certificates.server_tls()?;
        async move {
            serve_mtls(
                listener,
                tls,
                app,
                async move {
                    let _ = shutdown_rx.await;
                },
                Duration::from_secs(1),
                1,
                Duration::from_secs(1),
            )
            .await
        }
    });

    let stalled = TcpStream::connect(address).await?;
    let client_tls = certificates.client_config(&certificates.valid_client);
    let mut second = tokio::spawn(async move {
        let stream = tls_connect(address, client_tls).await?;
        get_response(stream).await
    });
    assert!(
        timeout(Duration::from_millis(100), &mut second)
            .await
            .is_err(),
        "the second connection must remain outside TLS while the only permit is held"
    );
    assert_eq!(entries.load(Ordering::SeqCst), 0);

    drop(stalled);
    let response = timeout(Duration::from_secs(1), &mut second)
        .await
        .expect("the second connection must proceed after the stalled connection closes")??;
    assert!(response.starts_with("HTTP/1.1 200"));
    assert_eq!(entries.load(Ordering::SeqCst), 1);

    shutdown_tx.send(()).unwrap();
    server.await??;
    Ok(())
}

#[tokio::test]
async fn incomplete_authenticated_http1_headers_close_before_reaching_the_handler() -> Result<()> {
    let certificates = TestCertificates::new()?;
    let entries = Arc::new(AtomicUsize::new(0));
    let app = Router::new().route(
        "/",
        get({
            let entries = Arc::clone(&entries);
            move || {
                let entries = Arc::clone(&entries);
                async move {
                    entries.fetch_add(1, Ordering::SeqCst);
                    "entered"
                }
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let server = tokio::spawn({
        let tls = certificates.server_tls()?;
        async move {
            serve_mtls(
                listener,
                tls,
                app,
                async move {
                    let _ = shutdown_rx.await;
                },
                Duration::from_secs(1),
                1,
                Duration::from_millis(50),
            )
            .await
        }
    });

    let mut stream = tls_connect(
        address,
        certificates.client_config(&certificates.valid_client),
    )
    .await?;
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n")
        .await?;
    let mut response = Vec::new();
    let close_result = timeout(Duration::from_secs(1), stream.read_to_end(&mut response))
        .await
        .expect("incomplete headers must be closed by the configured deadline");
    if let Err(error) = close_result {
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
    }
    assert_eq!(entries.load(Ordering::SeqCst), 0);

    shutdown_tx.send(()).unwrap();
    server.await??;
    Ok(())
}

#[test]
fn tls_configuration_diagnostics_redact_all_sensitive_material() -> Result<()> {
    let directory = TempDir::new()?;
    let markers = [
        "full-certificate-material-must-not-appear",
        "fingerprint-must-not-appear",
        "token-must-not-appear",
        "nonce-must-not-appear",
        "ciphertext-must-not-appear",
        "dek-must-not-appear",
        "request-body-must-not-appear",
    ];
    let material = markers.join("|");
    let cert = directory.path().join("server.pem");
    let key = directory.path().join("server-key.pem");
    let ca = directory.path().join("runner-ca.pem");
    std::fs::write(&cert, &material)?;
    std::fs::write(&key, &material)?;
    std::fs::write(&ca, &material)?;
    let error = build_server_tls(&cert, &key, &ca).unwrap_err();
    let rendered = format!("{error:?}");
    for marker in markers {
        assert!(!rendered.contains(marker));
    }
    Ok(())
}

#[tokio::test]
async fn probe_listener_is_separate_from_mtls_api_listener() -> Result<()> {
    let certificates = TestCertificates::new()?;
    let api_listener = TcpListener::bind("127.0.0.1:0").await?;
    let api_address = api_listener.local_addr()?;
    let probe_listener = TcpListener::bind("127.0.0.1:0").await?;
    let probe_address = probe_listener.local_addr()?;
    assert_ne!(api_address, probe_address);

    let (api_shutdown_tx, api_shutdown_rx) = oneshot::channel();
    let api = tokio::spawn({
        let tls = certificates.server_tls()?;
        async move {
            serve_mtls(
                api_listener,
                tls,
                Router::new().route("/", get(|| async { "api" })),
                async move {
                    let _ = api_shutdown_rx.await;
                },
                Duration::from_secs(1),
                1024,
                Duration::from_secs(15),
            )
            .await
        }
    });
    let readiness = Readiness::default();
    readiness.set_postgres_ready(true);
    readiness.set_transit_ready(true);
    let (probe_shutdown_tx, probe_shutdown_rx) = oneshot::channel();
    let probes = tokio::spawn(serve_probes(probe_listener, readiness, async move {
        let _ = probe_shutdown_rx.await;
    }));

    let mut probe = TcpStream::connect(probe_address).await?;
    probe
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await?;
    let mut probe_response = String::new();
    probe.read_to_string(&mut probe_response).await?;
    assert!(probe_response.starts_with("HTTP/1.1 200"));

    let mut api_plaintext = TcpStream::connect(api_address).await?;
    api_plaintext
        .write_all(b"GET /healthz HTTP/1.1\r\n\r\n")
        .await?;
    let mut api_response = [0_u8; 1];
    let api_len = api_plaintext.read(&mut api_response).await?;
    assert!(api_len == 0 || api_response[0] != b'H');

    api_shutdown_tx.send(()).unwrap();
    probe_shutdown_tx.send(()).unwrap();
    api.await??;
    probes.await??;
    Ok(())
}

#[test]
fn fleet_metrics_render_fixed_prometheus_buckets_without_identity_labels() {
    let metrics = FleetMetrics::default();
    let _ = metrics.record_observation(
        FleetPollObservation::new(FleetPollOutcome::AcceptedFresh),
        Duration::from_millis(10),
    );
    let _ = metrics.record_observation(
        FleetPollObservation::new(FleetPollOutcome::RetriedReplayed),
        Duration::from_millis(600),
    );
    metrics.record_maintenance_success(MaintenanceResult {
        active_sessions: 3,
        stale_capacity_rows: 2,
        current_leases: 1,
        dead_letter_jobs: 4,
        ..Default::default()
    });
    metrics.record_maintenance_failure();
    let rendered = metrics.render();
    for marker in [
        "cp_fleet_polls_accepted_total 1",
        "cp_fleet_polls_retried_total 1",
        "cp_fleet_polls_failed_total 0",
        "cp_fleet_poll_latency_milliseconds_bucket{le=\"10\"} 1",
        "cp_fleet_poll_latency_milliseconds_bucket{le=\"+Inf\"} 2",
        "cp_fleet_poll_latency_milliseconds_count 2",
        "cp_fleet_poll_latency_milliseconds_sum 610",
        "cp_fleet_active_sessions 3",
        "cp_fleet_dead_letter_jobs 4",
    ] {
        assert!(rendered.contains(marker), "missing {marker}: {rendered}");
    }
    for forbidden in [
        "tenant",
        "runner",
        "job_id",
        "session",
        "lease",
        "certificate",
        "url",
    ] {
        assert!(!rendered.contains(&format!("{{{forbidden}=")), "{rendered}");
    }
}
