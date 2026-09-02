//! Authenticated fleet-poll HTTP endpoint.

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use cp_runner_svc::{FleetPrincipal, FleetServiceError, parse_poll_body};
use ne_protocol::fleet::{
    FLEET_PROTOCOL_V1, FleetErrorCode, FleetErrorResponse, FleetPollResponse, FleetProtocolRange,
};

use crate::auth::{ClientPrincipal, authenticate_request};
use crate::state::AppState;

const UNAVAILABLE_RETRY_AFTER_MS: u32 = 1_000;

/// Stable fleet HTTP errors. This mapping is fleet-local because key release
/// and fleet polling have different public protocols.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FleetHttpError {
    /// The raw body is not valid fleet JSON.
    MalformedRequest,
    /// A known fleet wire value violates its public constraints.
    ValidationFailed,
    /// The request body exceeds the fleet body cap.
    PayloadTooLarge,
    /// The request has no verified fleet certificate identity.
    Unauthenticated,
    /// Runner or tenant lifecycle denies this poll.
    LifecycleDenied,
    /// The runner must retry from the given sequence.
    SequenceGap {
        /// The next acceptable sequence.
        expected_sequence: u64,
        /// The minimum retry delay.
        retry_after_ms: u32,
    },
    /// The runner must back off before retrying.
    RateLimited {
        /// The minimum retry delay.
        retry_after_ms: u32,
    },
    /// The runner and server have no compatible fleet protocol.
    ProtocolConflict,
    /// The request ID has already committed different content.
    RequestConflict,
    /// A newer session fenced this request.
    SessionFenced,
    /// The server cannot determine whether the request committed.
    Internal,
    /// The authoritative fleet store is unavailable.
    Unavailable,
}

impl From<FleetServiceError> for FleetHttpError {
    fn from(error: FleetServiceError) -> Self {
        match error {
            FleetServiceError::MalformedRequest => Self::MalformedRequest,
            FleetServiceError::ValidationFailed => Self::ValidationFailed,
            FleetServiceError::CertificateRequired => Self::Unauthenticated,
            FleetServiceError::SequenceGap {
                expected_sequence,
                retry_after_ms,
            } => Self::SequenceGap {
                expected_sequence,
                retry_after_ms,
            },
            FleetServiceError::RateLimited { retry_after_ms } => {
                Self::RateLimited { retry_after_ms }
            }
            FleetServiceError::ProtocolConflict => Self::ProtocolConflict,
            FleetServiceError::RequestConflict => Self::RequestConflict,
            FleetServiceError::SessionFenced => Self::SessionFenced,
            FleetServiceError::LifecycleDenied => Self::LifecycleDenied,
            FleetServiceError::Unavailable => Self::Unavailable,
            FleetServiceError::Internal | FleetServiceError::InvalidSettings => Self::Internal,
        }
    }
}

impl IntoResponse for FleetHttpError {
    fn into_response(self) -> Response {
        let (status, error, retry_after_ms) = match self {
            Self::MalformedRequest => (
                StatusCode::BAD_REQUEST,
                error(FleetErrorCode::MalformedRequest),
                None,
            ),
            Self::ValidationFailed => (
                StatusCode::UNPROCESSABLE_ENTITY,
                error(FleetErrorCode::ValidationFailed),
                None,
            ),
            Self::PayloadTooLarge => (
                StatusCode::PAYLOAD_TOO_LARGE,
                error(FleetErrorCode::PayloadTooLarge),
                None,
            ),
            Self::Unauthenticated => (
                StatusCode::UNAUTHORIZED,
                error(FleetErrorCode::Unauthenticated),
                None,
            ),
            Self::LifecycleDenied => (
                StatusCode::FORBIDDEN,
                error(FleetErrorCode::LifecycleDenied),
                None,
            ),
            Self::SequenceGap {
                expected_sequence,
                retry_after_ms,
            } => (
                StatusCode::CONFLICT,
                FleetErrorResponse {
                    code: FleetErrorCode::SequenceGap,
                    expected_sequence: Some(expected_sequence),
                    retry_after_ms: Some(retry_after_ms),
                    supported_protocol: None,
                },
                Some(retry_after_ms),
            ),
            Self::RateLimited { retry_after_ms } => (
                StatusCode::TOO_MANY_REQUESTS,
                FleetErrorResponse {
                    code: FleetErrorCode::RateLimited,
                    expected_sequence: None,
                    retry_after_ms: Some(retry_after_ms),
                    supported_protocol: None,
                },
                Some(retry_after_ms),
            ),
            Self::ProtocolConflict => (
                StatusCode::UPGRADE_REQUIRED,
                FleetErrorResponse {
                    code: FleetErrorCode::ProtocolConflict,
                    expected_sequence: None,
                    retry_after_ms: None,
                    supported_protocol: Some(FleetProtocolRange {
                        min_version: FLEET_PROTOCOL_V1,
                        max_version: FLEET_PROTOCOL_V1,
                    }),
                },
                None,
            ),
            Self::RequestConflict => (
                StatusCode::CONFLICT,
                error(FleetErrorCode::RequestConflict),
                None,
            ),
            Self::SessionFenced => (
                StatusCode::CONFLICT,
                error(FleetErrorCode::SessionFenced),
                None,
            ),
            Self::Internal => (
                StatusCode::INTERNAL_SERVER_ERROR,
                error(FleetErrorCode::Internal),
                None,
            ),
            Self::Unavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                FleetErrorResponse {
                    code: FleetErrorCode::Unavailable,
                    expected_sequence: None,
                    retry_after_ms: Some(UNAVAILABLE_RETRY_AFTER_MS),
                    supported_protocol: None,
                },
                Some(UNAVAILABLE_RETRY_AFTER_MS),
            ),
        };
        let mut response = (status, Json(error)).into_response();
        if let Some(delay) = retry_after_ms {
            let seconds = delay.div_ceil(1_000).max(1);
            if let Ok(value) = HeaderValue::from_str(&seconds.to_string()) {
                response.headers_mut().insert(header::RETRY_AFTER, value);
            }
        }
        response
    }
}

/// Parse the complete raw body before authenticating the request, then submit
/// only its validated representation with the verified certificate identity.
pub async fn poll(
    State(state): State<AppState>,
    principal: Option<Extension<ClientPrincipal>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<FleetPollResponse>, FleetHttpError> {
    let request = parse_poll_body(&body).map_err(FleetHttpError::from)?;
    let principal = authenticate_request(
        &state.auth,
        principal.as_ref().map(|principal| &principal.0),
        authorization(&headers),
    )
    .map_err(|_| FleetHttpError::Unauthenticated)?;
    let principal = FleetPrincipal::try_from_certificate_sha256(principal.certificate_sha256())
        .map_err(FleetHttpError::from)?;
    let response = state
        .fleet
        .poll(principal, &request)
        .await
        .map_err(FleetHttpError::from)?;
    Ok(Json(response))
}

/// Rewrite only this route's body-limit response into the fleet protocol.
pub async fn normalize_payload_too_large(response: Response) -> Response {
    if response.status() == StatusCode::PAYLOAD_TOO_LARGE {
        FleetHttpError::PayloadTooLarge.into_response()
    } else {
        response
    }
}

fn error(code: FleetErrorCode) -> FleetErrorResponse {
    FleetErrorResponse {
        code,
        expected_sequence: None,
        retry_after_ms: None,
        supported_protocol: None,
    }
}

fn authorization(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
}
