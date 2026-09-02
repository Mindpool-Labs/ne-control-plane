//! Authenticated fleet-poll HTTP endpoint.

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use cp_runner_svc::{FleetPollEffects, FleetPrincipal, FleetServiceError, parse_poll_body};
use ne_protocol::fleet::{
    FLEET_PROTOCOL_V1, FleetErrorCode, FleetErrorResponse, FleetProtocolRange, FleetReplayStatus,
};

use crate::auth::{ClientPrincipal, authenticate_request};
use crate::state::AppState;

const UNAVAILABLE_RETRY_AFTER_MS: u32 = 1_000;

/// One stable, bounded observability classification for a fleet poll.
///
/// This is private to the control-plane process boundary. It contains no
/// request, identity, certificate, or database data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FleetPollOutcome {
    /// An authoritative fresh poll was accepted.
    AcceptedFresh,
    /// An existing accepted receipt was replayed.
    RetriedReplayed,
    /// A retained receipt was obsolete.
    RetriedObsolete,
    /// A suspended runner acknowledged its sanitized state.
    AcceptedSuspended,
    /// The raw request was malformed.
    RejectedMalformed,
    /// A known wire field failed validation.
    RejectedValidation,
    /// The fleet request exceeded its body limit.
    RejectedSize,
    /// No verified certificate principal was available.
    RejectedAuthentication,
    /// Runner lifecycle denied the poll.
    RejectedLifecycle,
    /// The runner must retry the same sequence.
    RetriedSequenceGap,
    /// The runner must retry after store-owned backoff.
    RetriedRateLimit,
    /// The protocol range has no common version.
    RejectedProtocol,
    /// A request ID has conflicting content.
    RejectedConflict,
    /// A newer session generation fenced the poll.
    FencedSession,
    /// The store result is internally unsafe to classify as committed.
    FailedInternal,
    /// The authoritative store is temporarily unavailable.
    FailedUnavailable,
}

/// Stable static fields for one fleet observability event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FleetPollEvent {
    /// Fixed fleet event name.
    pub event_class: &'static str,
    /// Stable outcome family.
    pub class: &'static str,
    /// Stable outcome detail.
    pub detail: &'static str,
}

/// Bounded counts from one accepted fleet poll.
///
/// This carries only operation counts between private process layers; it never
/// retains an operation identifier or a public request field.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FleetPollOperations {
    assigned: usize,
    renewed: usize,
    released: usize,
    completed: usize,
    expired_leases: u8,
}

impl FleetPollOperations {
    /// Construct operation counts from store-owned fresh effects.
    #[must_use]
    pub const fn from_effects(effects: FleetPollEffects) -> Self {
        Self {
            assigned: effects.assigned_leases() as usize,
            renewed: effects.renewed_leases() as usize,
            released: effects.released_leases() as usize,
            completed: effects.completed_leases() as usize,
            expired_leases: effects.expired_leases(),
        }
    }

    /// Construct bounded operation counts for the private metrics boundary.
    #[must_use]
    pub const fn new(assigned: usize, renewed: usize, released: usize, completed: usize) -> Self {
        Self {
            assigned,
            renewed,
            released,
            completed,
            expired_leases: 0,
        }
    }

    /// Return the four bounded counts without exposing any operation identity.
    #[must_use]
    pub const fn counts(self) -> (usize, usize, usize, usize) {
        (self.assigned, self.renewed, self.released, self.completed)
    }

    /// Attach the bounded count of leases actually expired by fresh recovery.
    #[must_use]
    pub const fn with_expired_leases(mut self, expired_leases: u8) -> Self {
        self.expired_leases = expired_leases;
        self
    }

    /// Return the bounded fresh recovery count.
    #[must_use]
    pub const fn expired_leases(self) -> u8 {
        self.expired_leases
    }

    /// Return whether this accepted poll contained no lease work.
    #[must_use]
    pub const fn is_zero(self) -> bool {
        self.assigned == 0 && self.renewed == 0 && self.released == 0 && self.completed == 0
    }
}

/// Typed outcome and bounded authoritative operation counts for one poll.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FleetPollObservation {
    outcome: FleetPollOutcome,
    operations: FleetPollOperations,
}

impl FleetPollObservation {
    /// Construct an outcome with no authoritative operation effects.
    #[must_use]
    pub const fn new(outcome: FleetPollOutcome) -> Self {
        Self {
            outcome,
            operations: FleetPollOperations::new(0, 0, 0, 0),
        }
    }

    /// Construct an outcome with its bounded operation effects.
    #[must_use]
    pub const fn with_operations(
        outcome: FleetPollOutcome,
        operations: FleetPollOperations,
    ) -> Self {
        Self {
            outcome,
            operations,
        }
    }

    /// Return the typed outcome only.
    #[must_use]
    pub const fn outcome(self) -> FleetPollOutcome {
        self.outcome
    }

    /// Return bounded operation effects only.
    #[must_use]
    pub const fn operations(self) -> FleetPollOperations {
        self.operations
    }
}

impl FleetPollOutcome {
    /// Return the one allowed structured event representation.
    #[must_use]
    pub const fn event(self) -> FleetPollEvent {
        let (class, detail) = match self {
            Self::AcceptedFresh => ("accepted", "fresh"),
            Self::RetriedReplayed => ("retried", "replayed"),
            Self::RetriedObsolete => ("retried", "obsolete"),
            Self::AcceptedSuspended => ("accepted", "suspended"),
            Self::RejectedMalformed => ("rejected", "malformed"),
            Self::RejectedValidation => ("rejected", "validation"),
            Self::RejectedSize => ("rejected", "size"),
            Self::RejectedAuthentication => ("rejected", "authentication"),
            Self::RejectedLifecycle => ("rejected", "lifecycle"),
            Self::RetriedSequenceGap => ("retried", "sequence-gap"),
            Self::RetriedRateLimit => ("retried", "rate-limit"),
            Self::RejectedProtocol => ("rejected", "protocol"),
            Self::RejectedConflict => ("rejected", "conflict"),
            Self::FencedSession => ("fenced", "session"),
            Self::FailedInternal => ("failed", "internal"),
            Self::FailedUnavailable => ("failed", "unavailable"),
        };
        FleetPollEvent {
            event_class: "fleet_poll",
            class,
            detail,
        }
    }

    const fn from_replay_status(status: FleetReplayStatus) -> Self {
        match status {
            FleetReplayStatus::Fresh => Self::AcceptedFresh,
            FleetReplayStatus::Replayed => Self::RetriedReplayed,
            FleetReplayStatus::ReceiptObsolete => Self::RetriedObsolete,
            FleetReplayStatus::SuspendedAcknowledgement => Self::AcceptedSuspended,
        }
    }
}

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
        let outcome = self.outcome();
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
            .extensions_mut()
            .insert(FleetPollObservation::new(outcome));
        response
    }
}

impl FleetHttpError {
    const fn outcome(self) -> FleetPollOutcome {
        match self {
            Self::MalformedRequest => FleetPollOutcome::RejectedMalformed,
            Self::ValidationFailed => FleetPollOutcome::RejectedValidation,
            Self::PayloadTooLarge => FleetPollOutcome::RejectedSize,
            Self::Unauthenticated => FleetPollOutcome::RejectedAuthentication,
            Self::LifecycleDenied => FleetPollOutcome::RejectedLifecycle,
            Self::SequenceGap { .. } => FleetPollOutcome::RetriedSequenceGap,
            Self::RateLimited { .. } => FleetPollOutcome::RetriedRateLimit,
            Self::ProtocolConflict => FleetPollOutcome::RejectedProtocol,
            Self::RequestConflict => FleetPollOutcome::RejectedConflict,
            Self::SessionFenced => FleetPollOutcome::FencedSession,
            Self::Internal => FleetPollOutcome::FailedInternal,
            Self::Unavailable => FleetPollOutcome::FailedUnavailable,
        }
    }
}

/// Parse the complete raw body before authenticating the request, then submit
/// only its validated representation with the verified certificate identity.
pub async fn poll(
    State(state): State<AppState>,
    principal: Option<Extension<ClientPrincipal>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, FleetHttpError> {
    let request = parse_poll_body(&body).map_err(FleetHttpError::from)?;
    let principal = authenticate_request(
        &state.auth,
        principal.as_ref().map(|principal| &principal.0),
        authorization(&headers),
    )
    .map_err(|_| FleetHttpError::Unauthenticated)?;
    let principal = FleetPrincipal::try_from_certificate_sha256(principal.certificate_sha256())
        .map_err(FleetHttpError::from)?;
    let success = state
        .fleet
        .poll(principal, &request)
        .await
        .map_err(FleetHttpError::from)?;
    let effects = success.effects();
    let response = success.into_response();
    let outcome = FleetPollOutcome::from_replay_status(response.replay_status);
    let operations = if outcome == FleetPollOutcome::AcceptedFresh {
        FleetPollOperations::from_effects(effects)
    } else {
        FleetPollOperations::default()
    };
    let mut response = Json(response).into_response();
    response
        .extensions_mut()
        .insert(FleetPollObservation::with_operations(outcome, operations));
    Ok(response)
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

#[cfg(test)]
mod tests {
    use axum::response::IntoResponse as _;

    use cp_runner_svc::FleetPollEffects;

    use super::{
        FleetHttpError, FleetPollObservation, FleetPollOperations, FleetPollOutcome,
        FleetReplayStatus,
    };

    /// This catches the server falling back to HTTP status after a typed fleet
    /// rejection has already been classified at the route boundary.
    #[test]
    fn fleet_error_response_carries_its_typed_observability_outcome() {
        let cases = [
            (
                FleetHttpError::MalformedRequest,
                FleetPollOutcome::RejectedMalformed,
            ),
            (
                FleetHttpError::ValidationFailed,
                FleetPollOutcome::RejectedValidation,
            ),
            (
                FleetHttpError::PayloadTooLarge,
                FleetPollOutcome::RejectedSize,
            ),
            (
                FleetHttpError::Unauthenticated,
                FleetPollOutcome::RejectedAuthentication,
            ),
            (
                FleetHttpError::LifecycleDenied,
                FleetPollOutcome::RejectedLifecycle,
            ),
            (
                FleetHttpError::SequenceGap {
                    expected_sequence: 2,
                    retry_after_ms: 5_000,
                },
                FleetPollOutcome::RetriedSequenceGap,
            ),
            (
                FleetHttpError::RateLimited {
                    retry_after_ms: 5_000,
                },
                FleetPollOutcome::RetriedRateLimit,
            ),
            (
                FleetHttpError::ProtocolConflict,
                FleetPollOutcome::RejectedProtocol,
            ),
            (
                FleetHttpError::RequestConflict,
                FleetPollOutcome::RejectedConflict,
            ),
            (
                FleetHttpError::SessionFenced,
                FleetPollOutcome::FencedSession,
            ),
            (FleetHttpError::Internal, FleetPollOutcome::FailedInternal),
            (
                FleetHttpError::Unavailable,
                FleetPollOutcome::FailedUnavailable,
            ),
        ];

        for (error, expected) in cases {
            let response = error.into_response();
            assert_eq!(
                response
                    .extensions()
                    .get::<FleetPollObservation>()
                    .map(|observation| observation.outcome()),
                Some(expected)
            );
        }
    }

    /// Metrics must consume database-confirmed effects, never public lease or
    /// request operation lists that can include accepted idempotent no-ops.
    #[test]
    fn fresh_operations_are_derived_only_from_private_effects() {
        let operations = FleetPollOperations::from_effects(FleetPollEffects::new(2, 3, 4, 5, 7));

        assert_eq!(operations.counts(), (2, 3, 4, 5));
        assert_eq!(operations.expired_leases(), 7);
        assert!(!operations.is_zero());
    }

    /// This pins every accepted replay state to its separate typed outcome.
    #[test]
    fn replay_statuses_keep_their_distinct_observability_outcomes() {
        for (status, expected) in [
            (FleetReplayStatus::Fresh, FleetPollOutcome::AcceptedFresh),
            (
                FleetReplayStatus::Replayed,
                FleetPollOutcome::RetriedReplayed,
            ),
            (
                FleetReplayStatus::ReceiptObsolete,
                FleetPollOutcome::RetriedObsolete,
            ),
            (
                FleetReplayStatus::SuspendedAcknowledgement,
                FleetPollOutcome::AcceptedSuspended,
            ),
        ] {
            assert_eq!(FleetPollOutcome::from_replay_status(status), expected);
        }
    }
}
