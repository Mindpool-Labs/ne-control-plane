//! HTTP error taxonomy for the key-release endpoints.
//!
//! # The status codes are a contract, not a convenience
//!
//! The runtime's client (`ne_seal::key_release_cp`) branches on exactly three
//! statuses: 200, 401, and 403. Every other status collapses into a single
//! transport error. That asymmetry shapes what each code has to mean here.
//!
//! - **403** is a *decision*: the control plane evaluated the request and
//!   refused it. The client surfaces the `reason` string to the operator.
//! - **401** is a credential problem, distinct from a decision.
//! - **400** and **500** are both *faults*. The client cannot tell them apart,
//!   which is fine — neither is actionable by the runtime. They must never be
//!   used for a denial, because that would present a security decision to the
//!   operator as an outage.
//!
//! Reporting a denial as a 500 would make a rejected attestation look like a
//! broken control plane. [`cp_attestation::GateError::Denied`] carries a
//! non-optional reason, so that state cannot be constructed here.
//!
//! # Wrap and unwrap fail differently on purpose
//!
//! A failed **wrap** is a 500. Wrap takes no caller-supplied ciphertext, so
//! there is nothing for the caller to have got wrong; a failure means the
//! backend is broken.
//!
//! A failed **unwrap** is a 403. The caller supplied a ciphertext, a nonce, and
//! a binding context, and authentication over them failed. That is a decision
//! about caller-supplied material, not an outage. The API preserves this
//! distinction deliberately.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use cp_attestation::GateError;
use cp_kms::KmsError;

use crate::authorization::AuthorizationError;
use crate::replay::NonceStoreError;

/// The error body carried by every response this crate's handlers produce.
///
/// The field name `reason` is fixed by the runtime client, which deserializes
/// `{"reason": "..."}` on 403 and falls back to the literal `"denied"` when
/// the body does not parse.
///
/// It is **not** the body of every non-200 response. Four statuses are
/// produced by layers above the handlers and emit plain text instead: 413
/// from the body-size limit, 415 on a missing `Content-Type`, 422 on a JSON
/// data error, and 400 on a JSON syntax error. The runtime client is
/// unaffected — it parses `reason` only on 403 — but 422 is what wire-schema
/// drift produces, so anything that consumes these endpoints generically must
/// tolerate a non-JSON body.
#[derive(Debug, serde::Serialize)]
pub struct ErrorBody {
    /// Human-readable, non-secret explanation.
    pub reason: String,
}

/// An error on a key-release path, with the status it maps to.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ApiError {
    /// The request was malformed: bad base64, a wrong-length field, a policy
    /// that could not be parsed, or a binding context that failed validation.
    /// 400.
    #[error("{0}")]
    BadRequest(String),

    /// The bearer token was missing, malformed, or wrong. 401.
    #[error("unauthorized")]
    Unauthorized,

    /// The control plane evaluated the request and refused it: the attestation
    /// gate denied, the nonce was already spent, or the wrapped DEK failed
    /// authentication. 403.
    #[error("{0}")]
    Denied(String),

    /// An immutable same-tenant snapshot binding differs. 409.
    #[error("{0}")]
    Conflict(String),

    /// Something inside the control plane failed. 500. The message is
    /// logged, never returned, so an internal string cannot reach the wire.
    #[error("{0}")]
    Internal(String),

    /// A dependency required to make a safe release decision is unavailable.
    /// 503. The detail is logged only in redacted form.
    #[error("{0}")]
    Unavailable(String),
}

impl ApiError {
    /// The HTTP status this error maps to.
    #[must_use]
    pub const fn status(&self) -> StatusCode {
        match self {
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::Denied(_) => StatusCode::FORBIDDEN,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
            Self::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    /// The `reason` string sent to the client.
    ///
    /// An internal fault reports a fixed string. Its detail is logged instead:
    /// the caller can do nothing with it, and it may name internal state.
    fn client_reason(&self) -> String {
        match self {
            Self::BadRequest(m) | Self::Denied(m) | Self::Conflict(m) => m.clone(),
            Self::Unauthorized => "unauthorized".to_owned(),
            Self::Internal(_) => "internal error".to_owned(),
            Self::Unavailable(_) => "service unavailable".to_owned(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        match &self {
            Self::Internal(detail) => tracing::error!(
                detail = %sanitized_log_detail(detail),
                "key-release request failed internally"
            ),
            Self::Unavailable(detail) => tracing::warn!(
                detail = %sanitized_log_detail(detail),
                "key-release dependency unavailable"
            ),
            Self::BadRequest(_) | Self::Unauthorized | Self::Denied(_) | Self::Conflict(_) => {}
        }
        (
            self.status(),
            Json(ErrorBody {
                reason: self.client_reason(),
            }),
        )
            .into_response()
    }
}

/// Replace dependency diagnostics with a bounded, content-free record before
/// logging. Backend strings can contain endpoint URLs, credentials, or
/// attacker-controlled response text, so even an internal log must not carry
/// them verbatim.
fn sanitized_log_detail(detail: &str) -> String {
    format!("detail redacted ({} bytes)", detail.len())
}

impl From<GateError> for ApiError {
    fn from(e: GateError) -> Self {
        match e {
            // A denial always carries a reason, so this arm can never produce
            // an empty explanation.
            GateError::Denied(reason) => Self::Denied(format!("attestation denied: {reason:?}")),
            // The policy never parsed, so nothing was evaluated. Calling this
            // a denial would claim a decision that was never made.
            GateError::MalformedPolicy(m) => Self::BadRequest(format!("malformed policy: {m}")),
            GateError::Internal(m) => Self::Internal(m),
            // `GateError` is `#[non_exhaustive]`. An unclassified variant is a
            // fault until someone decides otherwise: 500 is the only status
            // that can never be mistaken for a security decision.
            ref other => Self::Internal(format!("unclassified gate error: {other}")),
        }
    }
}

impl From<KmsError> for ApiError {
    fn from(e: KmsError) -> Self {
        match e {
            // Caller-supplied ciphertext failed authentication: a decision.
            KmsError::Authentication => Self::Denied("unwrap_failed".to_owned()),
            KmsError::InvalidBinding(m) => Self::BadRequest(format!("invalid binding: {m}")),
            KmsError::InvalidWrapNonce { got } => {
                Self::BadRequest(format!("wrap_nonce_b64 must decode to 12 bytes, got {got}"))
            }
            KmsError::InvalidEnvelopeKind => {
                Self::Internal("kms backend received an unsupported envelope kind".to_owned())
            }
            KmsError::Unavailable(m) => Self::Unavailable(format!("kms dependency: {m}")),
            KmsError::Backend(m) => Self::Internal(format!("kms backend: {m}")),
            // `KmsError` is `#[non_exhaustive]`; a future variant is a fault
            // until it is classified deliberately. Failing closed to 500 is
            // right: 500 is never mistaken for a policy decision.
            ref other => Self::Internal(format!("unclassified kms error: {other}")),
        }
    }
}

impl From<NonceStoreError> for ApiError {
    /// A store failure is a fault, never a fresh nonce.
    ///
    /// Mapping this to anything that lets the request continue would disable
    /// replay protection precisely when the store is unhealthy.
    fn from(e: NonceStoreError) -> Self {
        match e {
            NonceStoreError::Unavailable(m) => Self::Unavailable(format!("nonce store: {m}")),
        }
    }
}

impl From<AuthorizationError> for ApiError {
    fn from(error: AuthorizationError) -> Self {
        match error {
            AuthorizationError::RunnerNotAuthorized => {
                Self::Denied("runner_not_authorized".to_owned())
            }
            AuthorizationError::TenantNotAuthorized => {
                Self::Denied("tenant_not_authorized".to_owned())
            }
            AuthorizationError::PolicyNotAuthorized => {
                Self::Denied("policy_not_authorized".to_owned())
            }
            AuthorizationError::SnapshotNotAuthorized => {
                Self::Denied("snapshot_not_authorized".to_owned())
            }
            AuthorizationError::RestoreNotAuthorized => {
                Self::Denied("restore_not_authorized".to_owned())
            }
            AuthorizationError::SnapshotBindingConflict => {
                Self::Conflict("snapshot_binding_conflict".to_owned())
            }
            AuthorizationError::Unavailable => Self::Unavailable("authorization store".to_owned()),
            AuthorizationError::InvalidInput => {
                Self::BadRequest("invalid authorization input".to_owned())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::ApiError;
    use crate::authorization::AuthorizationError;
    use crate::replay::NonceStoreError;
    use axum::http::StatusCode;
    use cp_attestation::{FailReason, GateError};
    use cp_kms::KmsError;

    /// A gate denial is a 403 carrying a reason — never a 500.
    #[test]
    fn gate_denial_is_forbidden_with_a_reason() {
        let err = ApiError::from(GateError::Denied(FailReason::UntrustedSigner));

        assert_eq!(err.status(), StatusCode::FORBIDDEN);
        assert!(
            format!("{err}").contains("UntrustedSigner"),
            "reason must survive: {err}"
        );
    }

    /// A policy that never parsed is a 400. The request was not evaluated, so
    /// reporting a denial would assert a decision that was never taken.
    #[test]
    fn malformed_policy_is_bad_request_not_forbidden() {
        let err = ApiError::from(GateError::MalformedPolicy("ARK parse".to_owned()));
        assert_eq!(err.status(), StatusCode::BAD_REQUEST);
    }

    /// The wrap/unwrap asymmetry: authentication failure is a decision (403),
    /// backend breakage is a fault (500).
    #[test]
    fn kms_errors_split_decision_from_fault() {
        assert_eq!(
            ApiError::from(KmsError::Authentication).status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            ApiError::from(KmsError::Backend("aes".to_owned())).status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(
            ApiError::from(KmsError::InvalidWrapNonce { got: 0 }).status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            ApiError::from(KmsError::InvalidBinding("bad id")).status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            ApiError::from(KmsError::Unavailable("vault timeout".to_owned())).status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[test]
    fn durable_authorization_classes_have_stable_http_outcomes() {
        for (error, status, reason) in [
            (
                AuthorizationError::RunnerNotAuthorized,
                StatusCode::FORBIDDEN,
                "runner_not_authorized",
            ),
            (
                AuthorizationError::TenantNotAuthorized,
                StatusCode::FORBIDDEN,
                "tenant_not_authorized",
            ),
            (
                AuthorizationError::PolicyNotAuthorized,
                StatusCode::FORBIDDEN,
                "policy_not_authorized",
            ),
            (
                AuthorizationError::SnapshotNotAuthorized,
                StatusCode::FORBIDDEN,
                "snapshot_not_authorized",
            ),
            (
                AuthorizationError::RestoreNotAuthorized,
                StatusCode::FORBIDDEN,
                "restore_not_authorized",
            ),
            (
                AuthorizationError::SnapshotBindingConflict,
                StatusCode::CONFLICT,
                "snapshot_binding_conflict",
            ),
        ] {
            let mapped = ApiError::from(error);
            assert_eq!(mapped.status(), status);
            assert_eq!(mapped.client_reason(), reason);
        }
        assert_eq!(
            ApiError::from(AuthorizationError::Unavailable).status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            ApiError::from(AuthorizationError::InvalidInput).status(),
            StatusCode::BAD_REQUEST
        );
    }

    /// Dependency availability is a fail-closed 503. The client only sees a
    /// fixed reason, never a backend's diagnostic text.
    #[tokio::test]
    async fn unavailable_dependency_detail_is_not_sent_to_the_client() {
        use axum::response::IntoResponse as _;
        use http_body_util::BodyExt as _;

        let err = ApiError::from(KmsError::Unavailable(
            "vault at https://kms.internal timed out".to_owned(),
        ));
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let body = String::from_utf8(bytes.to_vec()).unwrap();

        assert!(
            !body.contains("kms.internal"),
            "detail reached the wire: {body}"
        );
        assert_eq!(body, r#"{"reason":"service unavailable"}"#);
    }

    /// The nonce store guards replay, so any unavailable result must stop the
    /// release path with the same fixed 503 response.
    #[tokio::test]
    async fn unavailable_nonce_store_is_a_fixed_503_response() {
        use axum::response::IntoResponse as _;
        use http_body_util::BodyExt as _;

        let resp = ApiError::from(NonceStoreError::Unavailable(
            "redis://nonce-store.internal unavailable".to_owned(),
        ))
        .into_response();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(bytes.as_ref(), br#"{"reason":"service unavailable"}"#);
    }

    /// An internal fault never leaks its detail to the caller.
    ///
    /// Driven through `IntoResponse` and the serialized body, not through the
    /// private helper — the claim is about what reaches the wire.
    #[tokio::test]
    async fn internal_detail_is_not_sent_to_the_client() {
        use axum::response::IntoResponse as _;
        use http_body_util::BodyExt as _;

        let err = ApiError::Internal("kek at /var/lib/secret".to_owned());
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let body = String::from_utf8(bytes.to_vec()).unwrap();

        assert!(!body.contains("secret"), "detail reached the wire: {body}");
        assert!(!body.contains("/var/lib"), "path reached the wire: {body}");
        assert_eq!(body, r#"{"reason":"internal error"}"#);
    }
}
