use std::{ops::Deref, sync::Arc};

use ne_protocol::fleet::FleetPollResponse;

use crate::{FleetServiceError, ValidatedFleetPoll};

const MIN_RECEIPT_RETENTION_SECONDS: i64 = 600;

/// Certificate-derived identity for a production fleet poll.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct FleetPrincipal([u8; 32]);

impl FleetPrincipal {
    /// Construct a principal from the separately verified client certificate.
    #[must_use]
    pub const fn from_certificate_sha256(value: [u8; 32]) -> Self {
        Self(value)
    }

    /// Return the verified certificate digest for the private store boundary.
    #[must_use]
    pub const fn certificate_sha256(self) -> [u8; 32] {
        self.0
    }

    /// Require a production certificate fingerprint before a fleet poll.
    ///
    /// # Errors
    ///
    /// Returns [`FleetServiceError::CertificateRequired`] when development
    /// authentication did not provide a verified certificate fingerprint.
    pub fn try_from_certificate_sha256(value: Option<[u8; 32]>) -> Result<Self, FleetServiceError> {
        value
            .map(Self::from_certificate_sha256)
            .ok_or(FleetServiceError::CertificateRequired)
    }
}

impl std::fmt::Debug for FleetPrincipal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "FleetPrincipal({:02x}{:02x}{:02x}{:02x})",
            self.0[0], self.0[1], self.0[2], self.0[3]
        )
    }
}

/// Bounded maintenance work for the fleet store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MaintenanceLimits {
    /// Maximum receipt rows to delete in one run.
    pub receipt_rows: u32,
    /// Maximum total rows to delete across non-receipt maintenance categories.
    pub other_rows: u32,
}

/// Store-owned timing and retention settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FleetStoreSettings {
    /// Runner's nominal fleet-poll cadence.
    pub poll_interval_ms: u32,
    /// Authoritative lease duration.
    pub lease_duration_ms: u32,
    /// Retention for accepted-poll receipts.
    pub receipt_retention_seconds: i64,
    /// Retention for attempt records; sessions retain this plus SQL's 24-hour grace.
    pub attempt_retention_seconds: i64,
    /// Capacity age threshold derived during server configuration.
    pub stale_capacity_after_seconds: i32,
}

impl FleetStoreSettings {
    /// Validate fleet timing and retention invariants once during composition.
    ///
    /// # Errors
    ///
    /// Returns [`FleetServiceError::InvalidSettings`] if an invariant or a
    /// checked duration conversion fails.
    pub fn validate(self) -> Result<Self, FleetServiceError> {
        let minimum_lease = u64::from(self.poll_interval_ms)
            .checked_mul(3)
            .ok_or(FleetServiceError::InvalidSettings)?;
        if self.poll_interval_ms == 0
            || self.lease_duration_ms == 0
            || u64::from(self.lease_duration_ms) < minimum_lease
            || self.receipt_retention_seconds < MIN_RECEIPT_RETENTION_SECONDS
            || self.attempt_retention_seconds < self.receipt_retention_seconds
            || self.stale_capacity_after_seconds <= 0
        {
            return Err(FleetServiceError::InvalidSettings);
        }
        let _ = self.session_retention_seconds()?;
        let _ = self.stale_capacity_after_seconds()?;
        Ok(self)
    }

    /// Derive session retention as attempt retention plus the SQL 24-hour grace.
    ///
    /// # Errors
    ///
    /// Returns [`FleetServiceError::InvalidSettings`] on an invalid or
    /// overflowing duration conversion.
    pub fn session_retention_seconds(self) -> Result<i64, FleetServiceError> {
        self.attempt_retention_seconds
            .checked_add(86_400)
            .ok_or(FleetServiceError::InvalidSettings)
    }

    /// Derive the point at which a capacity report is stale.
    ///
    /// # Errors
    ///
    /// Returns the validated configuration-derived stale-capacity threshold.
    pub fn stale_capacity_after_seconds(self) -> Result<i32, FleetServiceError> {
        if self.stale_capacity_after_seconds <= 0 {
            return Err(FleetServiceError::InvalidSettings);
        }
        Ok(self.stale_capacity_after_seconds)
    }
}

/// Summary counters from one bounded maintenance run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MaintenanceResult {
    /// Accepted receipt rows removed.
    pub receipts_deleted: u32,
    /// Attempt rows removed.
    pub attempts_deleted: u32,
    /// Completed job rows removed.
    pub jobs_deleted: u32,
    /// Expired session rows removed.
    pub sessions_deleted: u32,
    /// Sessions still active after maintenance.
    pub active_sessions: u64,
    /// Capacity rows older than the configured stale window.
    pub stale_capacity_rows: u64,
    /// Leases that remain current after maintenance.
    pub current_leases: u64,
    /// Jobs retained for operator investigation.
    pub dead_letter_jobs: u64,
}

/// Store result for one authoritative fleet poll.
#[derive(Clone, PartialEq, Eq)]
pub enum FleetStoreOutcome {
    /// The store accepted a new request or returned its exact receipt.
    Accepted(FleetPollSuccess),
    /// The store refused the request with a typed, stable outcome.
    Rejected(FleetStoreRejection),
}

/// Bounded authoritative effects produced only by a fresh committed poll.
///
/// These values are private process metadata. They are neither protocol
/// response fields nor receipt contents.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FleetPollEffects {
    assigned: u8,
    renewed: u8,
    released: u8,
    completed: u8,
    expired: u8,
}

impl FleetPollEffects {
    /// Construct all bounded effects reported by one fresh committed poll.
    #[must_use]
    pub const fn new(
        assigned_leases: u8,
        renewed_leases: u8,
        released_leases: u8,
        completed_leases: u8,
        expired_leases: u8,
    ) -> Self {
        Self {
            assigned: assigned_leases,
            renewed: renewed_leases,
            released: released_leases,
            completed: completed_leases,
            expired: expired_leases,
        }
    }

    /// Construct effects with only bounded expiry recovery for compatibility.
    #[must_use]
    pub const fn with_expired_leases(expired_leases: u8) -> Self {
        Self::new(0, 0, 0, 0, expired_leases)
    }

    /// Return assigned leases.
    #[must_use]
    pub const fn assigned_leases(self) -> u8 {
        self.assigned
    }

    /// Return renewed leases.
    #[must_use]
    pub const fn renewed_leases(self) -> u8 {
        self.renewed
    }

    /// Return released leases.
    #[must_use]
    pub const fn released_leases(self) -> u8 {
        self.released
    }

    /// Return terminally completed leases.
    #[must_use]
    pub const fn completed_leases(self) -> u8 {
        self.completed
    }

    /// Return the number of leases actually transitioned to expired.
    #[must_use]
    pub const fn expired_leases(self) -> u8 {
        self.expired
    }
}

/// One accepted protocol response plus private authoritative effects.
#[derive(Clone, PartialEq, Eq)]
pub struct FleetPollSuccess {
    response: FleetPollResponse,
    effects: FleetPollEffects,
}

impl std::fmt::Debug for FleetPollSuccess {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("FleetPollSuccess(<redacted>)")
    }
}

impl serde::Serialize for FleetPollSuccess {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.response.serialize(serializer)
    }
}

impl FleetPollSuccess {
    /// Construct a success with no private effects, for receipts and fakes.
    #[must_use]
    pub const fn new(response: FleetPollResponse) -> Self {
        Self {
            response,
            effects: FleetPollEffects::with_expired_leases(0),
        }
    }

    /// Attach bounded effects to a fresh committed response.
    #[must_use]
    pub const fn with_effects(response: FleetPollResponse, effects: FleetPollEffects) -> Self {
        Self { response, effects }
    }

    /// Return private authoritative effects.
    #[must_use]
    pub const fn effects(&self) -> FleetPollEffects {
        self.effects
    }

    /// Consume the private wrapper and retain only the protocol response.
    #[must_use]
    pub fn into_response(self) -> FleetPollResponse {
        self.response
    }
}

impl Deref for FleetPollSuccess {
    type Target = FleetPollResponse;

    fn deref(&self) -> &Self::Target {
        &self.response
    }
}

impl std::fmt::Debug for FleetStoreOutcome {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Accepted(_) => formatter.write_str("FleetStoreOutcome::Accepted(<redacted>)"),
            Self::Rejected(rejection) => formatter
                .debug_tuple("FleetStoreOutcome::Rejected")
                .field(rejection)
                .finish(),
        }
    }
}

/// Typed store rejections that retain no attacker-supplied strings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FleetStoreRejection {
    /// The runner skipped an unaccepted sequence.
    SequenceGap {
        /// The next acceptable sequence.
        expected_sequence: u64,
        /// The required retry delay.
        retry_after_ms: u32,
    },
    /// The runner exceeded the store-owned rate limit.
    RateLimited {
        /// The required retry delay.
        retry_after_ms: u32,
    },
    /// The protocol range has no common version.
    ProtocolIncompatible,
    /// The request identifier has different canonical content.
    RequestConflict,
    /// A newer session generation fenced this request.
    SessionFenced,
    /// Tenant or runner lifecycle state denies the request.
    LifecycleDenied,
    /// The store cannot make an authoritative decision.
    Unavailable,
}

/// A storage fault that does not disclose database diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FleetStoreError {
    /// The authoritative store cannot be reached or queried safely.
    #[error("fleet store unavailable")]
    Unavailable,
    /// The store encountered an unexpected or malformed authoritative result.
    #[error("fleet store internal failure")]
    Internal,
}

/// Private port for authoritative fleet lifecycle, sessions, receipts, and leases.
#[async_trait::async_trait]
pub trait FleetPollStore: Send + Sync + std::fmt::Debug {
    /// Process one validated poll using store-owned time and lifecycle state.
    async fn poll(
        &self,
        principal: FleetPrincipal,
        request: &ValidatedFleetPoll,
    ) -> Result<FleetStoreOutcome, FleetStoreError>;

    /// Run bounded retention and observability maintenance.
    async fn maintain(
        &self,
        limits: MaintenanceLimits,
    ) -> Result<MaintenanceResult, FleetStoreError>;
}

/// Fleet-poll domain service.
pub struct FleetService {
    store: Arc<dyn FleetPollStore>,
}

impl FleetService {
    /// Construct the service from its only authority-bearing dependency.
    #[must_use]
    pub fn new(store: Arc<dyn FleetPollStore>) -> Self {
        Self { store }
    }

    /// Submit one validated, certificate-bound fleet poll.
    ///
    /// # Errors
    ///
    /// Returns a typed store rejection without parsing diagnostic text.
    pub async fn poll(
        &self,
        principal: FleetPrincipal,
        request: &ValidatedFleetPoll,
    ) -> Result<FleetPollSuccess, FleetServiceError> {
        match self
            .store
            .poll(principal, request)
            .await
            .map_err(map_store_error)?
        {
            FleetStoreOutcome::Accepted(response) => Ok(response),
            FleetStoreOutcome::Rejected(rejection) => Err(map_rejection(rejection)),
        }
    }
}

fn map_store_error(error: FleetStoreError) -> FleetServiceError {
    match error {
        FleetStoreError::Unavailable => FleetServiceError::Unavailable,
        FleetStoreError::Internal => FleetServiceError::Internal,
    }
}

fn map_rejection(rejection: FleetStoreRejection) -> FleetServiceError {
    match rejection {
        FleetStoreRejection::SequenceGap {
            expected_sequence,
            retry_after_ms,
        } => FleetServiceError::SequenceGap {
            expected_sequence,
            retry_after_ms,
        },
        FleetStoreRejection::RateLimited { retry_after_ms } => {
            FleetServiceError::RateLimited { retry_after_ms }
        }
        FleetStoreRejection::ProtocolIncompatible => FleetServiceError::ProtocolConflict,
        FleetStoreRejection::RequestConflict => FleetServiceError::RequestConflict,
        FleetStoreRejection::SessionFenced => FleetServiceError::SessionFenced,
        FleetStoreRejection::LifecycleDenied => FleetServiceError::LifecycleDenied,
        FleetStoreRejection::Unavailable => FleetServiceError::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use std::sync::{Arc, Mutex};

    use ne_protocol::fleet::{
        FLEET_PROTOCOL_V1, FleetPollResponse, FleetReplayStatus, FleetSession, FleetUuid,
    };

    use super::*;

    #[derive(Debug)]
    struct FakeStore {
        reply: FleetStoreOutcome,
        principal: Mutex<Option<FleetPrincipal>>,
    }

    #[async_trait::async_trait]
    impl FleetPollStore for FakeStore {
        async fn poll(
            &self,
            principal: FleetPrincipal,
            _request: &ValidatedFleetPoll,
        ) -> Result<FleetStoreOutcome, FleetStoreError> {
            *self.principal.lock().unwrap() = Some(principal);
            Ok(self.reply.clone())
        }

        async fn maintain(
            &self,
            _limits: MaintenanceLimits,
        ) -> Result<MaintenanceResult, FleetStoreError> {
            Err(FleetStoreError::Unavailable)
        }
    }

    #[tokio::test]
    async fn service_passes_the_certificate_principal_separately_from_the_body() {
        let principal = FleetPrincipal::from_certificate_sha256([0xabu8; 32]);
        let store = Arc::new(FakeStore {
            reply: FleetStoreOutcome::Accepted(FleetPollSuccess::new(response(
                FleetReplayStatus::Fresh,
            ))),
            principal: Mutex::new(None),
        });
        let service = FleetService::new(store.clone());

        let response = service.poll(principal, &request()).await.unwrap();

        assert_eq!(response.replay_status, FleetReplayStatus::Fresh);
        assert_eq!(*store.principal.lock().unwrap(), Some(principal));
    }

    #[tokio::test]
    async fn service_preserves_private_fresh_effects() {
        let service = FleetService::new(Arc::new(FakeStore {
            reply: FleetStoreOutcome::Accepted(FleetPollSuccess::with_effects(
                response(FleetReplayStatus::Fresh),
                FleetPollEffects::new(2, 3, 4, 5, 7),
            )),
            principal: Mutex::new(None),
        }));

        let success = service
            .poll(
                FleetPrincipal::from_certificate_sha256([0xabu8; 32]),
                &request(),
            )
            .await
            .expect("fresh success");
        assert_eq!(success.effects().assigned_leases(), 2);
        assert_eq!(success.effects().renewed_leases(), 3);
        assert_eq!(success.effects().released_leases(), 4);
        assert_eq!(success.effects().completed_leases(), 5);
        assert_eq!(success.effects().expired_leases(), 7);
    }

    #[tokio::test]
    async fn service_preserves_each_successful_replay_classification() {
        for replay_status in [
            FleetReplayStatus::Fresh,
            FleetReplayStatus::Replayed,
            FleetReplayStatus::ReceiptObsolete,
            FleetReplayStatus::SuspendedAcknowledgement,
        ] {
            let service = FleetService::new(Arc::new(FakeStore {
                reply: FleetStoreOutcome::Accepted(FleetPollSuccess::new(response(replay_status))),
                principal: Mutex::new(None),
            }));
            assert_eq!(
                service
                    .poll(
                        FleetPrincipal::from_certificate_sha256([0xabu8; 32]),
                        &request(),
                    )
                    .await
                    .unwrap()
                    .replay_status,
                replay_status
            );
        }
    }

    #[test]
    fn development_without_a_certificate_cannot_construct_a_fleet_principal() {
        assert_eq!(
            FleetPrincipal::try_from_certificate_sha256(None),
            Err(FleetServiceError::CertificateRequired)
        );
    }

    #[test]
    fn principal_exposes_the_verified_certificate_digest_to_the_store_boundary() {
        let digest = [0xabu8; 32];

        assert_eq!(
            FleetPrincipal::from_certificate_sha256(digest).certificate_sha256(),
            digest
        );
    }

    #[tokio::test]
    async fn service_maps_store_rejections_without_parsing_error_text() {
        let cases = [
            (
                FleetStoreRejection::SequenceGap {
                    expected_sequence: 9,
                    retry_after_ms: 5_000,
                },
                FleetServiceError::SequenceGap {
                    expected_sequence: 9,
                    retry_after_ms: 5_000,
                },
            ),
            (
                FleetStoreRejection::RateLimited {
                    retry_after_ms: 5_000,
                },
                FleetServiceError::RateLimited {
                    retry_after_ms: 5_000,
                },
            ),
            (
                FleetStoreRejection::ProtocolIncompatible,
                FleetServiceError::ProtocolConflict,
            ),
            (
                FleetStoreRejection::RequestConflict,
                FleetServiceError::RequestConflict,
            ),
            (
                FleetStoreRejection::SessionFenced,
                FleetServiceError::SessionFenced,
            ),
            (
                FleetStoreRejection::LifecycleDenied,
                FleetServiceError::LifecycleDenied,
            ),
            (
                FleetStoreRejection::Unavailable,
                FleetServiceError::Unavailable,
            ),
        ];

        for (rejection, expected) in cases {
            let store = Arc::new(FakeStore {
                reply: FleetStoreOutcome::Rejected(rejection),
                principal: Mutex::new(None),
            });
            let error = FleetService::new(store)
                .poll(
                    FleetPrincipal::from_certificate_sha256([0xabu8; 32]),
                    &request(),
                )
                .await
                .unwrap_err();
            assert_eq!(error, expected);
        }
    }

    #[test]
    fn settings_protect_leases_and_retention_with_checked_derived_durations() {
        let settings = FleetStoreSettings {
            poll_interval_ms: 5_000,
            lease_duration_ms: 15_000,
            receipt_retention_seconds: 600,
            attempt_retention_seconds: 900,
            stale_capacity_after_seconds: 30,
        };
        assert_eq!(settings.validate(), Ok(settings));
        assert_eq!(settings.session_retention_seconds(), Ok(87_300));
        assert_eq!(settings.stale_capacity_after_seconds(), Ok(30));

        for invalid in [
            FleetStoreSettings {
                lease_duration_ms: 14_999,
                ..settings
            },
            FleetStoreSettings {
                receipt_retention_seconds: 599,
                ..settings
            },
            FleetStoreSettings {
                attempt_retention_seconds: 599,
                ..settings
            },
        ] {
            assert_eq!(invalid.validate(), Err(FleetServiceError::InvalidSettings));
        }
    }

    /// A receipt must outlive the full client retry window, not only several
    /// ordinary polls. This catches a shortened replay window.
    #[test]
    fn receipt_retention_has_a_600_second_boundary() {
        let settings = FleetStoreSettings {
            poll_interval_ms: 5_000,
            lease_duration_ms: 15_000,
            receipt_retention_seconds: 600,
            attempt_retention_seconds: 900,
            stale_capacity_after_seconds: 30,
        };

        assert_eq!(settings.validate(), Ok(settings));
        assert_eq!(
            FleetStoreSettings {
                receipt_retention_seconds: 599,
                ..settings
            }
            .validate(),
            Err(FleetServiceError::InvalidSettings)
        );
    }

    fn request() -> ValidatedFleetPoll {
        crate::parse_poll_body(
            br#"{
                "protocol":{"min_version":1,"max_version":1},
                "process_instance_id":"550e8400-e29b-41d4-a716-446655440000",
                "session":null,
                "request_id":"550e8400-e29b-41d4-a716-446655440001",
                "sequence":1,
                "capacity":{
                    "revision":1,"configured_workspace_ceiling":1,
                    "registered_workspaces":0,"resident_workspaces":0,
                    "runnable_workspaces":0,"allocated_cpu_millicores":0,
                    "allocated_memory_bytes":0,"warm_pool_reserved_slots":0,
                    "profiles":["standard"],"operations":["create"]
                },
                "supported_contracts":[],"renewals":[],"releases":[],"terminal_reports":[]
            }"#,
        )
        .unwrap()
    }

    fn response(replay_status: FleetReplayStatus) -> FleetPollResponse {
        FleetPollResponse {
            protocol_version: FLEET_PROTOCOL_V1,
            session: FleetSession {
                session_id: FleetUuid::parse_canonical("550e8400-e29b-41d4-a716-446655440002")
                    .unwrap(),
                generation: 1,
            },
            request_id: FleetUuid::parse_canonical("550e8400-e29b-41d4-a716-446655440001").unwrap(),
            accepted_sequence: 1,
            server_time_unix_ms: 1_700_000_000_000,
            poll_after_ms: 5_000,
            replay_status,
            leases: Vec::new(),
        }
    }
}
