//! Transit-compatible KMS backend.
//!
//! This module implements only the encrypt and decrypt HTTP boundary used by
//! the control plane. It does not depend on, import, or name a KMS server.

use std::{fmt, net::IpAddr, path::PathBuf, time::Duration};

use base64::Engine as _;
use rand::RngCore as _;
use reqwest::{
    Certificate, Client, Url,
    header::{AUTHORIZATION, HeaderValue},
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{BindingContext, KmsBackend, KmsError, WrappedDek};

const READINESS_DOMAIN: &[u8] = b"ne-control-plane-transit-readiness-v1";
const MAX_SUCCESS_RESPONSE_BYTES: usize = 64 * 1024;

/// Connection and credential settings for a Transit-compatible KMS endpoint.
#[derive(Clone)]
pub struct TransitConfig {
    /// Base URL of the KMS API endpoint.
    pub endpoint: Url,
    /// Mount path that exposes the Transit API.
    pub mount: String,
    /// Name of the KMS key to use for DEK wrapping.
    pub key_name: String,
    /// File containing the current bearer token.
    pub token_file: PathBuf,
    /// Optional PEM bundle appended to the normal Rustls trust store.
    pub ca_cert_file: Option<PathBuf>,
    /// Maximum duration of one KMS HTTP request.
    pub request_timeout: Duration,
    /// Permit HTTP only for an explicit local-development loopback endpoint.
    pub allow_loopback_http: bool,
}

/// A KMS backend that uses Transit-compatible encrypt and decrypt endpoints.
pub struct TransitKmsBackend {
    config: TransitConfig,
    client: Client,
}

impl fmt::Debug for TransitKmsBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Configuration includes both an endpoint and a credential path. The
        // path can disclose deployment layout, while the endpoint, mount, and
        // key name disclose KMS internals. Do not expose any of them in logs.
        f.debug_struct("TransitKmsBackend")
            .field("configuration", &"<redacted>")
            .finish()
    }
}

impl TransitKmsBackend {
    /// Construct a backend with Rustls certificate validation and configured
    /// request timeout.
    ///
    /// # Errors
    ///
    /// Returns [`KmsError::Backend`] for an unsafe or malformed local
    /// configuration. Network and KMS response failures are reported by the
    /// individual operations as [`KmsError::Unavailable`].
    pub fn new(config: TransitConfig) -> Result<Self, KmsError> {
        Self::validate_config(&config)?;
        let mut builder = Client::builder()
            .timeout(config.request_timeout)
            .redirect(reqwest::redirect::Policy::none());

        if let Some(ca_cert_file) = &config.ca_cert_file {
            let ca_bytes = std::fs::read(ca_cert_file).map_err(|_| Self::configuration_error())?;
            let certificates =
                Certificate::from_pem_bundle(&ca_bytes).map_err(|_| Self::configuration_error())?;
            if certificates.is_empty() {
                return Err(Self::configuration_error());
            }
            for certificate in certificates {
                builder = builder.add_root_certificate(certificate);
            }
        }

        let client = builder.build().map_err(|_| Self::configuration_error())?;
        Ok(Self { config, client })
    }

    #[cfg(test)]
    fn new_with_client(config: TransitConfig, client: Client) -> Result<Self, KmsError> {
        Self::validate_config(&config)?;
        Ok(Self { config, client })
    }

    /// Exercise both KMS operations with a fresh, bound 32-byte canary.
    ///
    /// # Errors
    ///
    /// Returns [`KmsError::Unavailable`] if either KMS operation fails, does
    /// not return 32 bytes, or does not return the exact canary.
    pub async fn readiness_check(&self) -> Result<(), KmsError> {
        let mut canary = Zeroizing::new([0_u8; 32]);
        rand::rngs::OsRng.fill_bytes(&mut canary[..]);

        let ciphertext = self.encrypt(&canary, READINESS_DOMAIN).await?;
        let returned = self
            .decrypt(ciphertext.as_bytes(), READINESS_DOMAIN)
            .await?;
        if *returned != *canary {
            return Err(KmsError::Unavailable(
                "transit readiness canary mismatch".to_owned(),
            ));
        }
        Ok(())
    }

    fn validate_config(config: &TransitConfig) -> Result<(), KmsError> {
        if config.endpoint.host_str().is_none()
            || !valid_component(&config.mount)
            || !valid_component(&config.key_name)
            || config.request_timeout.is_zero()
        {
            return Err(Self::configuration_error());
        }

        match config.endpoint.scheme() {
            "https" => Ok(()),
            "http"
                if config.allow_loopback_http && is_loopback_host(config.endpoint.host_str()) =>
            {
                Ok(())
            }
            _ => Err(Self::configuration_error()),
        }
    }

    fn configuration_error() -> KmsError {
        KmsError::Backend("invalid transit configuration".to_owned())
    }

    async fn encrypt(
        &self,
        dek: &Zeroizing<[u8; 32]>,
        associated_data: &[u8],
    ) -> Result<Zeroizing<String>, KmsError> {
        let plaintext = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(&dek[..]));
        let associated_data = base64::engine::general_purpose::STANDARD.encode(associated_data);
        let response = self
            .post(
                "encrypt",
                EncryptRequest {
                    plaintext: &plaintext,
                    associated_data: &associated_data,
                },
            )
            .await?;
        if !response.status().is_success() {
            return Err(KmsError::Unavailable(
                "transit encrypt request failed".to_owned(),
            ));
        }
        let response_body = Self::read_success_response(response).await?;
        let body: EncryptResponse = serde_json::from_slice(&response_body).map_err(|_| {
            KmsError::Unavailable("transit encrypt response was invalid".to_owned())
        })?;
        Ok(Zeroizing::new(body.data.ciphertext))
    }

    async fn decrypt(
        &self,
        ciphertext: &[u8],
        associated_data: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, KmsError> {
        let ciphertext = std::str::from_utf8(ciphertext)
            .map_err(|_| KmsError::Unavailable("transit ciphertext was not UTF-8".to_owned()))?;
        let associated_data = base64::engine::general_purpose::STANDARD.encode(associated_data);
        let response = self
            .post(
                "decrypt",
                DecryptRequest {
                    ciphertext,
                    associated_data: &associated_data,
                },
            )
            .await?;
        if !response.status().is_success() {
            return if response.status() == reqwest::StatusCode::BAD_REQUEST {
                Err(KmsError::Authentication)
            } else {
                Err(KmsError::Unavailable(
                    "transit decrypt request failed".to_owned(),
                ))
            };
        }
        let response_body = Self::read_success_response(response).await?;
        let body: DecryptResponse = serde_json::from_slice(&response_body).map_err(|_| {
            KmsError::Unavailable("transit decrypt response was invalid".to_owned())
        })?;
        let encoded_plaintext = Zeroizing::new(body.data.plaintext);
        let plaintext = Zeroizing::new(
            base64::engine::general_purpose::STANDARD
                .decode(encoded_plaintext.as_bytes())
                .map_err(|_| {
                    KmsError::Unavailable("transit decrypt plaintext was invalid".to_owned())
                })?,
        );
        let plaintext = plaintext.as_slice().try_into().map_err(|_| {
            KmsError::Unavailable("transit decrypt plaintext had an invalid length".to_owned())
        })?;
        Ok(Zeroizing::new(plaintext))
    }

    async fn post<T: Serialize>(
        &self,
        operation: &str,
        request: T,
    ) -> Result<reqwest::Response, KmsError> {
        let token = self.load_token()?;
        let url = self.operation_url(operation)?;
        self.client
            .post(url)
            .header(AUTHORIZATION, token)
            .json(&request)
            .send()
            .await
            .map_err(|_| KmsError::Unavailable("transit request failed".to_owned()))
    }

    async fn read_success_response(mut response: reqwest::Response) -> Result<Vec<u8>, KmsError> {
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| KmsError::Unavailable("transit response was unavailable".to_owned()))?
        {
            if body.len().saturating_add(chunk.len()) > MAX_SUCCESS_RESPONSE_BYTES {
                return Err(KmsError::Unavailable(
                    "transit response exceeded the size limit".to_owned(),
                ));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    fn operation_url(&self, operation: &str) -> Result<Url, KmsError> {
        self.config
            .endpoint
            .join(&format!(
                "/v1/{}/{}/{}",
                self.config.mount, operation, self.config.key_name
            ))
            .map_err(|_| KmsError::Unavailable("transit request URL was invalid".to_owned()))
    }

    fn load_token(&self) -> Result<HeaderValue, KmsError> {
        let token = Zeroizing::new(
            std::fs::read(&self.config.token_file)
                .map_err(|_| KmsError::Unavailable("transit token was unavailable".to_owned()))?,
        );
        let token = token.as_slice().trim_ascii();
        if token.is_empty() {
            return Err(KmsError::Unavailable(
                "transit token was unavailable".to_owned(),
            ));
        }
        let mut authorization = Zeroizing::new(b"Bearer ".to_vec());
        authorization.extend_from_slice(token);
        let mut header = HeaderValue::from_bytes(&authorization)
            .map_err(|_| KmsError::Unavailable("transit token was unavailable".to_owned()))?;
        header.set_sensitive(true);
        Ok(header)
    }
}

#[async_trait::async_trait]
impl KmsBackend for TransitKmsBackend {
    async fn wrap(
        &self,
        dek: &Zeroizing<[u8; 32]>,
        ctx: &BindingContext<'_>,
    ) -> Result<WrappedDek, KmsError> {
        let ciphertext = self.encrypt(dek, &ctx.associated_data()).await?;
        Ok(WrappedDek::OpaqueKms {
            ciphertext: ciphertext.as_bytes().to_vec(),
        })
    }

    async fn unwrap(
        &self,
        wrapped: &WrappedDek,
        ctx: &BindingContext<'_>,
    ) -> Result<Zeroizing<[u8; 32]>, KmsError> {
        let ciphertext = match wrapped {
            WrappedDek::OpaqueKms { ciphertext } => ciphertext,
            WrappedDek::SoftwareAesGcm { .. } => return Err(KmsError::InvalidEnvelopeKind),
        };
        self.decrypt(ciphertext, &ctx.associated_data()).await
    }
}

fn valid_component(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

fn is_loopback_host(host: Option<&str>) -> bool {
    host.is_some_and(|host| {
        host == "localhost"
            || host
                .parse::<IpAddr>()
                .is_ok_and(|address| address.is_loopback())
    })
}

#[derive(Serialize)]
struct EncryptRequest<'a> {
    plaintext: &'a str,
    associated_data: &'a str,
}

#[derive(Serialize)]
struct DecryptRequest<'a> {
    ciphertext: &'a str,
    associated_data: &'a str,
}

#[derive(Deserialize)]
struct EncryptResponse {
    data: EncryptData,
}

#[derive(Deserialize)]
struct EncryptData {
    ciphertext: String,
}

#[derive(Deserialize)]
struct DecryptResponse {
    data: DecryptData,
}

#[derive(Deserialize)]
struct DecryptData {
    plaintext: String,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use std::time::Duration;

    use super::{TransitConfig, TransitKmsBackend};

    fn config_with_ca(ca_cert_file: std::path::PathBuf) -> TransitConfig {
        TransitConfig {
            endpoint: "https://kms.example.test".parse().unwrap(),
            mount: "transit".to_owned(),
            key_name: "snapshot-kek".to_owned(),
            token_file: std::path::PathBuf::from("unused-by-construction"),
            ca_cert_file: Some(ca_cert_file),
            request_timeout: Duration::from_secs(1),
            allow_loopback_http: false,
        }
    }

    #[test]
    fn transit_ca_bundle_rejects_empty_and_invalid_content_and_accepts_multiple_certificates() {
        let directory = tempfile::TempDir::new().unwrap();
        let ca_file = directory.path().join("ca.pem");

        std::fs::write(&ca_file, "").unwrap();
        assert!(matches!(
            TransitKmsBackend::new(config_with_ca(ca_file.clone())),
            Err(crate::KmsError::Backend(message)) if message == "invalid transit configuration"
        ));

        std::fs::write(&ca_file, "not a PEM certificate").unwrap();
        assert!(matches!(
            TransitKmsBackend::new(config_with_ca(ca_file.clone())),
            Err(crate::KmsError::Backend(message)) if message == "invalid transit configuration"
        ));

        let first_key = rcgen::KeyPair::generate().unwrap();
        let first = rcgen::CertificateParams::new(vec!["first.example.test".to_owned()])
            .unwrap()
            .self_signed(&first_key)
            .unwrap();
        let second_key = rcgen::KeyPair::generate().unwrap();
        let second = rcgen::CertificateParams::new(vec!["second.example.test".to_owned()])
            .unwrap()
            .self_signed(&second_key)
            .unwrap();
        std::fs::write(&ca_file, format!("{}{}", first.pem(), second.pem())).unwrap();
        assert!(TransitKmsBackend::new(config_with_ca(ca_file)).is_ok());
    }

    /// Catches returning a bearer credential that request diagnostics may
    /// expose because its sensitive bit was not set.
    #[test]
    fn bearer_token_header_is_sensitive() {
        let directory = tempfile::TempDir::new().unwrap();
        let token_file = directory.path().join("token");
        std::fs::write(&token_file, "unit-test-token\n").unwrap();
        let backend = TransitKmsBackend::new_with_client(
            TransitConfig {
                endpoint: "https://kms.example.test".parse().unwrap(),
                mount: "transit".to_owned(),
                key_name: "snapshot-kek".to_owned(),
                token_file,
                ca_cert_file: None,
                request_timeout: Duration::from_secs(1),
                allow_loopback_http: false,
            },
            reqwest::Client::new(),
        )
        .unwrap();

        assert!(backend.load_token().unwrap().is_sensitive());
    }
}
