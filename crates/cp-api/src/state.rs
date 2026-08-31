//! Shared handler state.

use std::sync::Arc;

use cp_kms::KmsBackend;

use crate::auth::AuthMode;
use crate::auth::ClientPrincipal;
use crate::authorization::{
    AuthorizationError, AuthorizedRunner, NewSnapshotBinding, ReleaseAuthorization,
    RunnerAuthorizer,
};
use crate::replay::NonceStore;

/// Seconds since the Unix epoch. Injectable so tests can pin the attestation
/// freshness window without sleeping, mirroring `ne_seal::key_release_cp::NowFn`.
pub type NowFn = Arc<dyn Fn() -> i64 + Send + Sync>;

/// State shared by the key-release handlers.
///
/// `Debug` is derived, which is safe only because every field that holds a
/// secret redacts itself: [`AuthMode`] and `cp_kms::SoftwareKmsBackend`
/// both hand-write `Debug`. Adding a field here that derives `Debug` over key
/// material would put that material into any `tracing::debug!(?state)`.
#[derive(Clone)]
pub struct AppState {
    /// The KMS backend that owns the KEK.
    pub kms: Arc<dyn KmsBackend>,
    /// Single-use enforcement for attestation challenge nonces.
    pub nonces: Arc<dyn NonceStore>,
    /// Authentication required by this control-plane environment.
    pub auth: AuthMode,
    /// Durable runner authorization required before key operations.
    pub authorizer: Arc<dyn RunnerAuthorizer>,
    /// Current time, injectable.
    pub now: NowFn,
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppState")
            .field("kms", &self.kms)
            .field("nonces", &self.nonces)
            .field("auth", &self.auth)
            .field("authorizer", &self.authorizer)
            .finish_non_exhaustive()
    }
}

impl AppState {
    /// Assemble handler state.
    #[must_use]
    pub fn new(
        kms: Arc<dyn KmsBackend>,
        nonces: Arc<dyn NonceStore>,
        auth: AuthMode,
        now: NowFn,
    ) -> Self {
        Self::with_authorizer(kms, nonces, auth, Arc::new(DenyAllAuthorizer), now)
    }

    /// Assemble handler state with the durable authorization dependency.
    #[must_use]
    pub fn with_authorizer(
        kms: Arc<dyn KmsBackend>,
        nonces: Arc<dyn NonceStore>,
        auth: AuthMode,
        authorizer: Arc<dyn RunnerAuthorizer>,
        now: NowFn,
    ) -> Self {
        Self {
            kms,
            nonces,
            auth,
            authorizer,
            now,
        }
    }
}

/// Safe default for legacy construction until the server wires its durable store.
#[derive(Debug)]
struct DenyAllAuthorizer;

#[async_trait::async_trait]
impl RunnerAuthorizer for DenyAllAuthorizer {
    async fn resolve_active_runner(
        &self,
        _principal: &ClientPrincipal,
        _now: i64,
    ) -> Result<AuthorizedRunner, AuthorizationError> {
        Err(AuthorizationError::RunnerNotAuthorized)
    }
    async fn require_policy_binding(
        &self,
        _runner: &AuthorizedRunner,
        _policy_sha256: &[u8; 32],
        _now: i64,
    ) -> Result<(), AuthorizationError> {
        Err(AuthorizationError::PolicyNotAuthorized)
    }
    async fn check_snapshot_binding(
        &self,
        _runner: &AuthorizedRunner,
        _binding: &NewSnapshotBinding,
        _now: i64,
    ) -> Result<(), AuthorizationError> {
        Err(AuthorizationError::SnapshotNotAuthorized)
    }
    async fn record_snapshot_binding(
        &self,
        _runner: &AuthorizedRunner,
        _binding: &NewSnapshotBinding,
        _now: i64,
    ) -> Result<(), AuthorizationError> {
        Err(AuthorizationError::RunnerNotAuthorized)
    }
    async fn authorize_release(
        &self,
        _runner: &AuthorizedRunner,
        _request: &ReleaseAuthorization<'_>,
        _now: i64,
    ) -> Result<(), AuthorizationError> {
        Err(AuthorizationError::RunnerNotAuthorized)
    }
}
