//! Control plane API surface.
//!
//! Hosts the REST and gRPC endpoints that runners, SDK clients, and the
//! operator dashboard talk to (ARCH §18.1). The two load-bearing paths are the
//! runner job poll (ARCH §18.2 — pull-based, so runners can sit behind NAT)
//! and the sealed-snapshot key release, which delegates its decision to
//! `cp-attestation` and its key handling to `cp-kms`.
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
//! # Inherited defects that are not inherited
//!
//! A prior TypeScript implementation of this wire contract was audited and
//! seven defects were recorded. Each is closed here, and the mechanism is
//! documented at the point it applies:
//!
//! | Defect in the reference | Closed by |
//! |---|---|
//! | `nonce_b64` bound documented, never enforced | `seal::decode_challenge_nonce` via `Nonce::new` |
//! | `dek_b64` unchecked, wraps garbage silently | `[u8; 32]` in `seal::decode_dek` |
//! | Replay TTL caller-supplied and unbounded; `0` disables it | [`seal::replay_ttl_seconds`] and [`seal::validate_freshness_band`] |
//! | Nonce cache raced on get-then-put | [`replay::NonceStore::claim`] is specified atomic |
//! | wrap fails 500, unwrap fails 403 | preserved deliberately — see [`error`] |
//! | Reasonless `verified:false` became a 500 | `cp_attestation::GateError::Denied` carries a non-optional reason |
//! | `AWS SigV4` never run against live KMS | no AWS backend is claimed here |
//!
//! The last one is worth stating plainly: this crate ships one KMS backend,
//! the in-process software backend, which PRD §17 marks evaluation-only. No
//! cloud KMS path is implemented, so none is claimed to work.

pub mod auth;
pub mod error;
pub mod replay;
pub mod seal;
pub mod state;

use axum::Router;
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

/// Build the key-release router.
///
/// # Why authentication is not a middleware layer
///
/// The specified check order is `parse → validate → auth → gate → replay →
/// unwrap`, so validation runs before the token is checked. A `tower` auth
/// layer would run before the body is parsed and invert that. The tradeoff is
/// accepted knowingly: an unauthenticated caller learns whether its request
/// was well-formed, which is a shape oracle and not a secret, and
/// [`MAX_BODY_BYTES`] bounds the work it can cause.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/v1/seal/wrap-dek", post(seal::wrap_dek))
        .route("/v1/seal/release-dek", post(seal::release_dek))
        .layer(RequestBodyLimitLayer::new(MAX_BODY_BYTES))
        .with_state(state)
}
