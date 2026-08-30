//! Required-client-certificate Rustls configuration.

use std::{
    fs::File,
    io::BufReader,
    path::Path,
    sync::{Arc, OnceLock},
};

use anyhow::{Result, anyhow};
use cp_api::auth::ClientPrincipal;
use rustls::{
    RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer},
    server::WebPkiClientVerifier,
};
use sha2::{Digest as _, Sha256};

static RING_PROVIDER_INSTALLED: OnceLock<std::result::Result<(), ()>> = OnceLock::new();

/// Build server TLS with a required, WebPKI-validated runner certificate.
///
/// The runner trust bundle may contain more than one PEM certificate. Each is
/// installed as a trust anchor. The verifier uses its default deny policy for
/// missing client certificates; this function intentionally never enables the
/// unauthenticated-client option.
///
/// # Errors
///
/// Returns a sanitized error when a configured file is unavailable, malformed,
/// or cannot form a required-client-certificate TLS configuration.
pub fn build_server_tls(
    certificate_file: &Path,
    key_file: &Path,
    runner_ca_file: &Path,
) -> Result<Arc<ServerConfig>> {
    install_ring_provider()?;

    let certificates = read_certificates(certificate_file)?;
    let key = read_private_key(key_file)?;
    let mut roots = RootCertStore::empty();
    for certificate in read_certificates(runner_ca_file)? {
        roots
            .add(certificate)
            .map_err(|_| tls_configuration_error())?;
    }
    if roots.is_empty() {
        return Err(tls_configuration_error());
    }

    let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .map_err(|_| tls_configuration_error())?;
    let mut config = ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(certificates, key)
        .map_err(|_| tls_configuration_error())?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// Derive the authenticated handler principal from the validated leaf DER.
#[must_use]
pub fn certificate_principal(certificate: &CertificateDer<'_>) -> ClientPrincipal {
    ClientPrincipal::from_fingerprint(Sha256::digest(certificate.as_ref()).into())
}

/// Install Rustls' ring provider before any database or Transit TLS client.
///
/// # Errors
///
/// Returns a sanitized error if another crypto provider was already selected.
pub fn install_ring_provider() -> Result<()> {
    RING_PROVIDER_INSTALLED
        .get_or_init(|| {
            rustls::crypto::ring::default_provider()
                .install_default()
                .map_err(|_| ())
        })
        .as_ref()
        .copied()
        .map_err(|()| tls_configuration_error())
}

fn read_certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let file = File::open(path).map_err(|_| tls_configuration_error())?;
    let mut reader = BufReader::new(file);
    let certificates = rustls_pemfile::certs(&mut reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| tls_configuration_error())?;
    if certificates.is_empty() {
        return Err(tls_configuration_error());
    }
    Ok(certificates)
}

fn read_private_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    let file = File::open(path).map_err(|_| tls_configuration_error())?;
    let mut reader = BufReader::new(file);
    rustls_pemfile::private_key(&mut reader)
        .map_err(|_| tls_configuration_error())?
        .ok_or_else(tls_configuration_error)
}

fn tls_configuration_error() -> anyhow::Error {
    anyhow!("TLS configuration was invalid")
}
