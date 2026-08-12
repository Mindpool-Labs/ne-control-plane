//! Shared handler state.

use std::sync::Arc;

use cp_kms::KmsBackend;

use crate::auth::BearerToken;
use crate::replay::NonceStore;

/// Seconds since the Unix epoch. Injectable so tests can pin the attestation
/// freshness window without sleeping, mirroring `ne_seal::key_release_cp::NowFn`.
pub type NowFn = Arc<dyn Fn() -> i64 + Send + Sync>;

/// State shared by the key-release handlers.
///
/// `Debug` is derived, which is safe only because every field that holds a
/// secret redacts itself: [`BearerToken`] and `cp_kms::SoftwareKmsBackend`
/// both hand-write `Debug`. Adding a field here that derives `Debug` over key
/// material would put that material into any `tracing::debug!(?state)`.
#[derive(Clone)]
pub struct AppState {
    /// The KMS backend that owns the KEK.
    pub kms: Arc<dyn KmsBackend>,
    /// Single-use enforcement for attestation challenge nonces.
    pub nonces: Arc<dyn NonceStore>,
    /// The expected bearer token.
    pub token: BearerToken,
    /// Current time, injectable.
    pub now: NowFn,
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppState")
            .field("kms", &self.kms)
            .field("nonces", &self.nonces)
            .field("token", &self.token)
            .finish_non_exhaustive()
    }
}

impl AppState {
    /// Assemble handler state.
    #[must_use]
    pub fn new(
        kms: Arc<dyn KmsBackend>,
        nonces: Arc<dyn NonceStore>,
        token: BearerToken,
        now: NowFn,
    ) -> Self {
        Self {
            kms,
            nonces,
            token,
            now,
        }
    }
}
