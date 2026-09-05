//! Private fleet-poll domain boundary.

mod canonical;
/// API-neutral job intake and lifecycle domain interfaces.
pub mod job;
mod service;

pub use canonical::{ValidatedFleetPoll, parse_poll_body};
pub use service::{
    FleetPollEffects, FleetPollStore, FleetPollSuccess, FleetPrincipal, FleetService,
    FleetStoreError, FleetStoreOutcome, FleetStoreRejection, FleetStoreSettings, MaintenanceLimits,
    MaintenanceResult,
};

/// A stable service-level fleet-poll error.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FleetServiceError {
    /// Raw request JSON was malformed or had duplicate object keys.
    #[error("fleet poll body is malformed")]
    MalformedRequest,
    /// A known public wire value did not meet the fleet protocol contract.
    #[error("fleet poll request failed validation")]
    ValidationFailed,
    /// A production fleet request had no validated certificate principal.
    #[error("fleet poll requires a certificate principal")]
    CertificateRequired,
    /// A fleet-storage configuration did not meet its retention invariants.
    #[error("fleet store settings are invalid")]
    InvalidSettings,
    /// The runner must retry from the indicated sequence.
    #[error("fleet sequence gap")]
    SequenceGap {
        /// The next sequence that can be accepted.
        expected_sequence: u64,
        /// The minimum retry delay.
        retry_after_ms: u32,
    },
    /// The runner must retry after the indicated backoff.
    #[error("fleet poll is rate limited")]
    RateLimited {
        /// The minimum retry delay.
        retry_after_ms: u32,
    },
    /// The runner and control plane do not share a protocol version.
    #[error("fleet protocol is incompatible")]
    ProtocolConflict,
    /// The request identifier conflicts with an accepted request.
    #[error("fleet request conflicts with an accepted request")]
    RequestConflict,
    /// A newer session generation fenced this request.
    #[error("fleet session is fenced")]
    SessionFenced,
    /// Fleet lifecycle state denies the request.
    #[error("fleet lifecycle denies this request")]
    LifecycleDenied,
    /// The fleet store cannot make an authoritative decision.
    #[error("fleet store is unavailable")]
    Unavailable,
    /// The fleet store encountered an unexpected or commit-ambiguous fault.
    #[error("fleet store encountered an internal failure")]
    Internal,
}
