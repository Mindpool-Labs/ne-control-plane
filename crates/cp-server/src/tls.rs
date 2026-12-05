//! Required-client-certificate Rustls configuration.

use std::{
    path::Path,
    sync::{Arc, OnceLock},
};

use anyhow::{Result, anyhow};
use cp_api::{auth::ClientPrincipal, authorization::CertificateFingerprint};
use rustls::{
    RootCertStore, ServerConfig,
    pki_types::UnixTime,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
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
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// Derive the authenticated handler principal from the validated leaf DER.
#[must_use]
pub fn certificate_principal(certificate: &CertificateDer<'_>) -> ClientPrincipal {
    ClientPrincipal::from_fingerprint(Sha256::digest(certificate.as_ref()).into())
}

/// Parse one leaf-first PEM bundle, validate its leaf against the configured
/// runner CA bundle, and return only its SHA-256 fingerprint.
///
/// # Errors
///
/// Returns a sanitized error when either PEM input is unavailable, malformed,
/// or the leaf cannot be validated by the supplied trust anchors.
pub fn validated_runner_certificate_fingerprint(
    certificate_file: &Path,
    runner_ca_file: &Path,
) -> Result<CertificateFingerprint> {
    install_ring_provider()?;
    let mut certificates = read_certificates(certificate_file)?;
    let leaf = certificates.remove(0);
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
    verifier
        .verify_client_cert(&leaf, &certificates, UnixTime::now())
        .map_err(|_| tls_configuration_error())?;
    Ok(CertificateFingerprint::new(
        Sha256::digest(leaf.as_ref()).into(),
    ))
}

/// Parse a leaf-first PEM bundle and return the leaf DER fingerprint.
///
/// This is intentionally used only for terminal certificate revocation. A
/// trust-chain check is required for enrollment and rotation.
///
/// # Errors
///
/// Returns a sanitized error when the certificate input is unavailable or
/// malformed.
pub fn leaf_certificate_fingerprint(certificate_file: &Path) -> Result<CertificateFingerprint> {
    let certificates = read_certificates(certificate_file)?;
    let Some(leaf) = certificates.first() else {
        return Err(tls_configuration_error());
    };
    Ok(CertificateFingerprint::new(
        Sha256::digest(leaf.as_ref()).into(),
    ))
}

/// Install Rustls' ring provider before any database or Transit TLS client.
///
/// # Errors
///
/// Returns a sanitized error if another crypto provider was already selected.
pub fn install_ring_provider() -> Result<()> {
    RING_PROVIDER_INSTALLED
        .get_or_init(|| {
            // ring is intentionally selected for Apache-2.0 supply-chain parity.
            #[allow(deprecated)]
            rustls::crypto::ring::default_provider()
                .install_default()
                .map_err(|_| ())
        })
        .as_ref()
        .copied()
        .map_err(|()| tls_configuration_error())
}

fn read_certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let certificates = CertificateDer::pem_file_iter(path)
        .map_err(|_| tls_configuration_error())?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| tls_configuration_error())?;
    if certificates.is_empty() {
        return Err(tls_configuration_error());
    }
    Ok(certificates)
}

fn read_private_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    PrivateKeyDer::from_pem_file(path).map_err(|_| tls_configuration_error())
}

fn tls_configuration_error() -> anyhow::Error {
    anyhow!("TLS configuration was invalid")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::{
        leaf_certificate_fingerprint, read_certificates, read_private_key,
        validated_runner_certificate_fingerprint,
    };
    use rcgen::{
        BasicConstraints, Certificate, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair,
        KeyUsagePurpose, date_time_ymd,
    };
    use sha2::{Digest as _, Sha256};

    fn certificate_authority() -> (Certificate, KeyPair) {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let key = KeyPair::generate().unwrap();
        (params.self_signed(&key).unwrap(), key)
    }

    enum Validity {
        Current,
        Expired,
        NotYetValid,
    }

    fn signed_leaf(
        ca: &Certificate,
        ca_key: &KeyPair,
        usage: ExtendedKeyUsagePurpose,
        validity: Validity,
    ) -> Certificate {
        let mut params = CertificateParams::new(vec!["runner.example.test".to_owned()]).unwrap();
        params.extended_key_usages = vec![usage];
        match validity {
            Validity::Current => {}
            Validity::Expired => {
                params.not_before = date_time_ymd(1975, 1, 1);
                params.not_after = date_time_ymd(1976, 1, 1);
            }
            Validity::NotYetValid => {
                params.not_before = date_time_ymd(2090, 1, 1);
                params.not_after = date_time_ymd(2091, 1, 1);
            }
        }
        let key = KeyPair::generate().unwrap();
        params.signed_by(&key, ca, ca_key).unwrap()
    }

    #[test]
    fn pem_loaders_reject_empty_and_malformed_files_with_a_sanitized_error() {
        let directory = tempfile::TempDir::new().unwrap();
        let certificate_file = directory.path().join("certificate.pem");
        let key_file = directory.path().join("key.pem");

        std::fs::write(&certificate_file, "").unwrap();
        assert_eq!(
            read_certificates(&certificate_file)
                .unwrap_err()
                .to_string(),
            "TLS configuration was invalid"
        );
        std::fs::write(&certificate_file, "not a PEM certificate").unwrap();
        assert_eq!(
            read_certificates(&certificate_file)
                .unwrap_err()
                .to_string(),
            "TLS configuration was invalid"
        );

        std::fs::write(&key_file, "").unwrap();
        assert_eq!(
            read_private_key(&key_file).unwrap_err().to_string(),
            "TLS configuration was invalid"
        );
        std::fs::write(&key_file, "not a PEM private key").unwrap();
        assert_eq!(
            read_private_key(&key_file).unwrap_err().to_string(),
            "TLS configuration was invalid"
        );
    }

    #[test]
    fn pem_loaders_keep_certificate_bundles_and_generated_pkcs8_keys() {
        let directory = tempfile::TempDir::new().unwrap();
        let certificate_file = directory.path().join("certificate.pem");
        let key_file = directory.path().join("key.pem");
        let first_key = KeyPair::generate().unwrap();
        let first = CertificateParams::new(vec!["first.example.test".to_owned()])
            .unwrap()
            .self_signed(&first_key)
            .unwrap();
        let second_key = KeyPair::generate().unwrap();
        let second = CertificateParams::new(vec!["second.example.test".to_owned()])
            .unwrap()
            .self_signed(&second_key)
            .unwrap();
        std::fs::write(
            &certificate_file,
            format!("{}{}", first.pem(), second.pem()),
        )
        .unwrap();
        std::fs::write(&key_file, first_key.serialize_pem()).unwrap();

        assert_eq!(read_certificates(&certificate_file).unwrap().len(), 2);
        assert!(matches!(
            read_private_key(&key_file).unwrap(),
            rustls::pki_types::PrivateKeyDer::Pkcs8(_)
        ));
    }

    #[test]
    fn enrollment_certificate_requires_current_client_leaf_from_configured_ca() {
        let directory = tempfile::TempDir::new().unwrap();
        let (runner_ca, runner_ca_key) = certificate_authority();
        let (wrong_ca, wrong_ca_key) = certificate_authority();
        let current_client = signed_leaf(
            &runner_ca,
            &runner_ca_key,
            ExtendedKeyUsagePurpose::ClientAuth,
            Validity::Current,
        );
        let wrong_ca_client = signed_leaf(
            &wrong_ca,
            &wrong_ca_key,
            ExtendedKeyUsagePurpose::ClientAuth,
            Validity::Current,
        );
        let expired_client = signed_leaf(
            &runner_ca,
            &runner_ca_key,
            ExtendedKeyUsagePurpose::ClientAuth,
            Validity::Expired,
        );
        let future_client = signed_leaf(
            &runner_ca,
            &runner_ca_key,
            ExtendedKeyUsagePurpose::ClientAuth,
            Validity::NotYetValid,
        );
        let server_leaf = signed_leaf(
            &runner_ca,
            &runner_ca_key,
            ExtendedKeyUsagePurpose::ServerAuth,
            Validity::Current,
        );
        let runner_ca_file = directory.path().join("runner-ca.pem");
        std::fs::write(&runner_ca_file, runner_ca.pem()).unwrap();
        let current_file = directory.path().join("current-client.pem");
        let wrong_ca_file = directory.path().join("wrong-ca-client.pem");
        let expired_file = directory.path().join("expired-client.pem");
        let future_file = directory.path().join("future-client.pem");
        let server_file = directory.path().join("server-leaf.pem");
        let ca_file = directory.path().join("ca-as-leaf.pem");
        std::fs::write(&current_file, current_client.pem()).unwrap();
        std::fs::write(&wrong_ca_file, wrong_ca_client.pem()).unwrap();
        std::fs::write(&expired_file, expired_client.pem()).unwrap();
        std::fs::write(&future_file, future_client.pem()).unwrap();
        std::fs::write(&server_file, server_leaf.pem()).unwrap();
        std::fs::write(&ca_file, runner_ca.pem()).unwrap();

        let expected: [u8; 32] = Sha256::digest(current_client.der()).into();
        assert_eq!(
            validated_runner_certificate_fingerprint(&current_file, &runner_ca_file)
                .unwrap()
                .as_bytes(),
            &expected
        );
        for certificate in [
            &wrong_ca_file,
            &expired_file,
            &future_file,
            &server_file,
            &ca_file,
        ] {
            assert_eq!(
                validated_runner_certificate_fingerprint(certificate, &runner_ca_file)
                    .unwrap_err()
                    .to_string(),
                "TLS configuration was invalid"
            );
        }
        assert_eq!(
            leaf_certificate_fingerprint(&current_file)
                .unwrap()
                .as_bytes(),
            &expected
        );
    }
}
