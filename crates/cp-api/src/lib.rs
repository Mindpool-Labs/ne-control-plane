//! Control plane API surface.
//!
//! Hosts the HTTP endpoints for sealed-snapshot key release. The release path
//! delegates its decision to `cp-attestation` and its key handling to `cp-kms`.
//!
//! Only the sealed-snapshot key release is implemented so far. The runner job
//! poll, the operator endpoints, and the gRPC surface are not started.
//!
//! # What this crate is responsible for
//!
//! `cp-attestation` decides, `cp-kms` holds keys, and this crate does
//! everything between the socket and those two: parsing, validating,
//! authenticating, ordering the checks, enforcing anti-replay, and mapping
//! outcomes onto HTTP status codes. No cryptography and no policy evaluation
//! lives here.
//!
//! It also never names a runtime crate. `ne-attestation` and `ne-seal` are
//! reached through `cp-attestation` and `cp-kms`, so the Apache→BSL dependency
//! edge stays confined to those two manifests.
//!
//! # Current security invariants
//!
//! - `nonce_b64` is validated by [`seal::decode_challenge_nonce`] through
//!   `Nonce::new`.
//! - `dek_b64` must decode to `[u8; 32]` in [`seal::decode_dek`].
//! - Replay retention is bounded and covers the complete freshness window.
//! - [`replay::NonceStore::claim`] is one atomic operation.
//! - Wrap failures are faults, while failed unwrap authentication is a denial.
//! - [`cp_attestation::GateError::Denied`] always carries a reason.
//!
//! This crate uses the in-process software key backend for evaluation. No
//! production cloud KMS path is implemented.

pub mod auth;
pub mod authorization;
pub mod error;
pub mod fleet;
pub mod replay;
pub mod seal;
pub mod state;

use axum::Router;
use axum::middleware::map_response;
use axum::routing::post;
use tower_http::limit::RequestBodyLimitLayer;

pub use state::AppState;

/// Maximum accepted request body.
///
/// Authentication happens inside the handler rather than in a layer, so an
/// unauthenticated caller can drive JSON parsing. This bound is what keeps
/// that from being a memory-exhaustion lever. A release request carries an
/// evidence blob with a certificate chain, so the limit has to clear that with
/// room to spare.
pub const MAX_BODY_BYTES: usize = 256 * 1024;

/// Route exposure mode for the key-release API.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RouterMode {
    /// Production exposes the durable-authorization v2 API only.
    #[default]
    Production,
    /// Explicit migration-test mode also exposes v1 aliases.
    DevelopmentMigration,
}

/// Build the production key-release router.
///
/// # Why authentication is not a middleware layer
///
/// The specified check order is `parse → validate → auth → gate → replay →
/// unwrap`, so validation runs before the request credential is checked. A `tower` auth
/// layer would run before the body is parsed and invert that. The tradeoff is
/// accepted knowingly: an unauthenticated caller learns whether its request
/// was well-formed, which is a shape oracle and not a secret, and
/// [`MAX_BODY_BYTES`] bounds the work it can cause.
pub fn router(state: AppState) -> Router {
    router_with_mode(state, RouterMode::Production)
}

/// Build the key-release router for an explicit exposure mode.
pub fn router_with_mode(state: AppState, mode: RouterMode) -> Router {
    // v1 has no durable authorization contract. A caller may opt into its
    // aliases only when the state itself is development-authenticated; an
    // accidental migration-mode flag cannot widen an mTLS production router.
    let expose_v1 = mode == RouterMode::DevelopmentMigration && state.auth.is_development();
    let router = Router::new()
        .route(
            "/v1/fleet/poll",
            post(fleet::poll)
                .route_layer(RequestBodyLimitLayer::new(MAX_BODY_BYTES))
                .route_layer(map_response(fleet::normalize_payload_too_large)),
        )
        .route(
            "/v2/seal/wrap-dek",
            post(seal::wrap_dek).route_layer(RequestBodyLimitLayer::new(MAX_BODY_BYTES)),
        )
        .route(
            "/v2/seal/release-dek",
            post(seal::release_dek).route_layer(RequestBodyLimitLayer::new(MAX_BODY_BYTES)),
        );
    let router = if expose_v1 {
        router
            .route(
                "/v1/seal/wrap-dek",
                post(seal::wrap_dek).route_layer(RequestBodyLimitLayer::new(MAX_BODY_BYTES)),
            )
            .route(
                "/v1/seal/release-dek",
                post(seal::release_dek).route_layer(RequestBodyLimitLayer::new(MAX_BODY_BYTES)),
            )
    } else {
        router
    };
    router.with_state(state)
}
