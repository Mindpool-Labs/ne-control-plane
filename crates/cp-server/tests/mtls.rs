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
use cp_api::auth::ClientPrincipal;
use cp_server::{Readiness, build_server_tls, serve_mtls, serve_probes};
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
