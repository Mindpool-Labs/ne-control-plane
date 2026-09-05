use std::sync::Arc;

use super::{
    CancelJobOutcome, CancellationReason, JobEnvelopeV1, JobId, JobInputError, JobState, JobView,
    OperatorContext, SubmitJobOutcome, ValidatedJobEnvelopeV1, intake_fingerprint_v1,
};

/// Durable outcomes returned by the submission storage boundary.
#[derive(Clone, Eq, PartialEq)]
pub enum JobSubmitStoreOutcome {
    /// A new durable job was created.
    Created(JobView),
    /// The exact durable submission already existed.
    Replayed(JobView),
    /// The permanent intake key exists but the job row was retired.
    JobRetired,
    /// The tenant and job key exists with different immutable input.
    Conflict,
    /// The requested tenant does not exist.
    NotFound,
}

impl std::fmt::Debug for JobSubmitStoreOutcome {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Created(_) => "JobSubmitStoreOutcome::Created([REDACTED])",
            Self::Replayed(_) => "JobSubmitStoreOutcome::Replayed([REDACTED])",
            Self::JobRetired => "JobSubmitStoreOutcome::JobRetired",
            Self::Conflict => "JobSubmitStoreOutcome::Conflict",
            Self::NotFound => "JobSubmitStoreOutcome::NotFound",
        })
    }
}

/// Durable outcomes returned by the cancellation storage boundary.
#[derive(Clone, Eq, PartialEq)]
pub enum JobCancelStoreOutcome {
    /// The ready job became cancelled.
    Cancelled(JobView),
    /// The job was already cancelled and was not changed.
    AlreadyCancelled(JobView),
    /// The current state cannot be cancelled.
    NotCancellable {
        /// The state observed while holding the job lock.
        state: JobState,
    },
    /// No job exists in the tenant scope.
    NotFound,
}

impl std::fmt::Debug for JobCancelStoreOutcome {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cancelled(_) => {
                formatter.write_str("JobCancelStoreOutcome::Cancelled([REDACTED])")
            }
            Self::AlreadyCancelled(_) => {
                formatter.write_str("JobCancelStoreOutcome::AlreadyCancelled([REDACTED])")
            }
            Self::NotCancellable { state } => formatter
                .debug_struct("JobCancelStoreOutcome::NotCancellable")
                .field("state", state)
                .finish(),
            Self::NotFound => formatter.write_str("JobCancelStoreOutcome::NotFound"),
        }
    }
}

/// A stable failure class from the durable job store.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum JobStoreError {
    /// The database session cannot use the management capability.
    #[error("job management is not authorized")]
    AuthorizationDenied,
    /// A retryable database condition prevented the operation.
    #[error("job store is unavailable")]
    Unavailable,
    /// The store returned an unexpected internal result.
    #[error("job store failed internally")]
    Internal,
}

/// The persistence boundary for tenant-scoped job management.
#[async_trait::async_trait]
pub trait JobStore: Send + Sync + std::fmt::Debug {
    /// Create or replay one validated durable job.
    async fn submit(
        &self,
        context: &OperatorContext,
        value: &ValidatedJobEnvelopeV1,
        fingerprint: [u8; 32],
    ) -> Result<JobSubmitStoreOutcome, JobStoreError>;

    /// Read one job and its retained attempt history.
    async fn get(
        &self,
        context: &OperatorContext,
        job_id: &JobId,
    ) -> Result<Option<JobView>, JobStoreError>;

    /// Cancel one eligible job.
    async fn cancel(
        &self,
        context: &OperatorContext,
        job_id: &JobId,
        reason: &CancellationReason,
    ) -> Result<JobCancelStoreOutcome, JobStoreError>;
}

/// API-neutral job intake and lifecycle service.
pub struct JobService {
    store: Arc<dyn JobStore>,
}

impl JobService {
    /// Build a service over the selected durable store.
    #[must_use]
    pub fn new(store: Arc<dyn JobStore>) -> Self {
        Self { store }
    }

    /// Validate and submit one tenant-scoped job.
    pub async fn submit(
        &self,
        context: &OperatorContext,
        raw: JobEnvelopeV1,
    ) -> Result<SubmitJobOutcome, JobServiceError> {
        let value = ValidatedJobEnvelopeV1::try_from(raw)?;
        let fingerprint = intake_fingerprint_v1(&value);
        self.store
            .submit(context, &value, fingerprint)
            .await
            .map_err(JobServiceError::from)
            .and_then(map_submit_outcome)
    }

    /// Read one tenant-scoped job and its attempt history.
    pub async fn get(
        &self,
        context: &OperatorContext,
        job_id: &JobId,
    ) -> Result<JobView, JobServiceError> {
        self.store
            .get(context, job_id)
            .await
            .map_err(JobServiceError::from)?
            .ok_or(JobServiceError::NotFound)
    }

    /// Cancel one eligible tenant-scoped job.
    pub async fn cancel(
        &self,
        context: &OperatorContext,
        job_id: &JobId,
        reason: CancellationReason,
    ) -> Result<CancelJobOutcome, JobServiceError> {
        self.store
            .cancel(context, job_id, &reason)
            .await
            .map_err(JobServiceError::from)
            .and_then(map_cancel_outcome)
    }
}

impl std::fmt::Debug for JobService {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("JobService([REDACTED])")
    }
}

/// A stable service-level job-management failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum JobServiceError {
    /// The raw intake document failed domain validation.
    #[error("job input is invalid")]
    InvalidInput(#[from] JobInputError),
    /// The permanent key exists but the retained job row does not.
    #[error("job was retired")]
    JobRetired,
    /// The tenant and job key exists with different immutable input.
    #[error("job submission conflicts with existing input")]
    Conflict,
    /// No job exists in the tenant scope.
    #[error("job was not found")]
    NotFound,
    /// The current job state cannot be cancelled.
    #[error("job state is not cancellable")]
    NotCancellable {
        /// The state observed while holding the job lock.
        state: JobState,
    },
    /// The database session cannot use the management capability.
    #[error("job management is not authorized")]
    AuthorizationDenied,
    /// A retryable database condition prevented the operation.
    #[error("job management is unavailable")]
    Unavailable,
    /// An unexpected internal result prevented the operation.
    #[error("job management failed internally")]
    Internal,
}

impl From<JobStoreError> for JobServiceError {
    fn from(value: JobStoreError) -> Self {
        match value {
            JobStoreError::AuthorizationDenied => Self::AuthorizationDenied,
            JobStoreError::Unavailable => Self::Unavailable,
            JobStoreError::Internal => Self::Internal,
        }
    }
}

fn map_submit_outcome(outcome: JobSubmitStoreOutcome) -> Result<SubmitJobOutcome, JobServiceError> {
    match outcome {
        JobSubmitStoreOutcome::Created(view) => Ok(SubmitJobOutcome::Created(view)),
        JobSubmitStoreOutcome::Replayed(view) => Ok(SubmitJobOutcome::Replayed(view)),
        JobSubmitStoreOutcome::JobRetired => Err(JobServiceError::JobRetired),
        JobSubmitStoreOutcome::Conflict => Err(JobServiceError::Conflict),
        JobSubmitStoreOutcome::NotFound => Err(JobServiceError::NotFound),
    }
}

fn map_cancel_outcome(outcome: JobCancelStoreOutcome) -> Result<CancelJobOutcome, JobServiceError> {
    match outcome {
        JobCancelStoreOutcome::Cancelled(view) => Ok(CancelJobOutcome::Cancelled(view)),
        JobCancelStoreOutcome::AlreadyCancelled(view) => {
            Ok(CancelJobOutcome::AlreadyCancelled(view))
        }
        JobCancelStoreOutcome::NotCancellable { state } => {
            Err(JobServiceError::NotCancellable { state })
        }
        JobCancelStoreOutcome::NotFound => Err(JobServiceError::NotFound),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use std::sync::{Arc, Mutex};

    use ne_protocol::fleet::JobContract;
    use serde_json::json;

    use super::{
        JobCancelStoreOutcome, JobService, JobServiceError, JobStore, JobStoreError,
        JobSubmitStoreOutcome,
    };
    use crate::job::{
        CancellationReason, JobEnvelopeV1, JobId, JobState, JobStateReason, JobView,
        OperatorContext, SubmitJobOutcome, TenantId, ValidatedJobEnvelopeV1, intake_fingerprint_v1,
    };

    struct Submission {
        tenant_id: TenantId,
        value: ValidatedJobEnvelopeV1,
        fingerprint: [u8; 32],
    }

    struct FakeJobStore {
        submit_outcome: Result<JobSubmitStoreOutcome, JobStoreError>,
        get_outcome: Result<Option<JobView>, JobStoreError>,
        cancel_outcome: Result<JobCancelStoreOutcome, JobStoreError>,
        submissions: Mutex<Vec<Submission>>,
    }

    impl std::fmt::Debug for FakeJobStore {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("FakeJobStore([REDACTED])")
        }
    }

    #[async_trait::async_trait]
    impl JobStore for FakeJobStore {
        async fn submit(
            &self,
            context: &OperatorContext,
            value: &ValidatedJobEnvelopeV1,
            fingerprint: [u8; 32],
        ) -> Result<JobSubmitStoreOutcome, JobStoreError> {
            self.submissions
                .lock()
                .expect("submission lock")
                .push(Submission {
                    tenant_id: context.tenant_id().clone(),
                    value: value.clone(),
                    fingerprint,
                });
            self.submit_outcome.clone()
        }

        async fn get(
            &self,
            _context: &OperatorContext,
            _job_id: &JobId,
        ) -> Result<Option<JobView>, JobStoreError> {
            self.get_outcome.clone()
        }

        async fn cancel(
            &self,
            _context: &OperatorContext,
            _job_id: &JobId,
            _reason: &CancellationReason,
        ) -> Result<JobCancelStoreOutcome, JobStoreError> {
            self.cancel_outcome.clone()
        }
    }

    impl FakeJobStore {
        fn with_submit(outcome: Result<JobSubmitStoreOutcome, JobStoreError>) -> Self {
            Self {
                submit_outcome: outcome,
                get_outcome: Ok(None),
                cancel_outcome: Ok(JobCancelStoreOutcome::NotFound),
                submissions: Mutex::new(Vec::new()),
            }
        }

        fn with_get(outcome: Result<Option<JobView>, JobStoreError>) -> Self {
            Self {
                submit_outcome: Ok(JobSubmitStoreOutcome::Created(job_view(JobState::Ready))),
                get_outcome: outcome,
                cancel_outcome: Ok(JobCancelStoreOutcome::NotFound),
                submissions: Mutex::new(Vec::new()),
            }
        }

        fn with_cancel(outcome: Result<JobCancelStoreOutcome, JobStoreError>) -> Self {
            Self {
                submit_outcome: Ok(JobSubmitStoreOutcome::Created(job_view(JobState::Ready))),
                get_outcome: Ok(None),
                cancel_outcome: outcome,
                submissions: Mutex::new(Vec::new()),
            }
        }

        fn submissions(&self) -> std::sync::MutexGuard<'_, Vec<Submission>> {
            self.submissions.lock().expect("submission lock")
        }
    }

    fn local_context(tenant: &str) -> OperatorContext {
        OperatorContext::database_session(
            TenantId::try_from(tenant.to_owned()).expect("valid tenant"),
        )
    }

    fn job_id() -> JobId {
        JobId::try_from("job-2026-0001".to_owned()).expect("valid job ID")
    }

    fn reason() -> CancellationReason {
        CancellationReason::try_from("operator request".to_owned()).expect("valid reason")
    }

    fn valid_raw_envelope() -> JobEnvelopeV1 {
        serde_json::from_value(json!({
            "intake_version": 1,
            "job_id": "job-2026-0001",
            "contract": { "id": "agent-run", "version": "1" },
            "payload_sha256": "0123456789abcdef".repeat(4),
            "required_profile": "standard",
            "required_operation": "execute",
            "priority": 0,
            "not_before": null,
            "max_attempts": 3
        }))
        .expect("fixture must deserialize")
    }

    fn job_view(state: JobState) -> JobView {
        JobView {
            schema_version: 1,
            tenant_id: TenantId::try_from("tenant-a".to_owned()).expect("valid tenant"),
            job_id: job_id(),
            intake_version: 1,
            contract: JobContract::new("agent-run", "1").expect("valid contract"),
            payload_sha256: Some([7; 32]),
            required_profile: Some(ne_protocol::profile::ExecutionProfile::Standard),
            required_operation: Some(ne_protocol::profile::WorkspaceOperation::Execute),
            required_slots: 1,
            priority: 0,
            requested_not_before_unix_us: None,
            ready_at_unix_us: 1,
            max_attempts: 3,
            state,
            state_reason: JobStateReason::Submitted,
            submitted_at_unix_us: Some(1),
            submitted_by: Some("db:operator".to_owned()),
            state_changed_at_unix_us: 1,
            closed_at_unix_us: None,
            cancelled_by: None,
            cancellation_reason: None,
            attempts: Vec::new(),
        }
    }

    #[tokio::test]
    async fn submit_validates_and_passes_the_fingerprint_to_the_store() {
        let store = Arc::new(FakeJobStore::with_submit(Ok(
            JobSubmitStoreOutcome::Created(job_view(JobState::Ready)),
        )));
        let service = JobService::new(store.clone());

        let outcome = service
            .submit(&local_context("tenant-a"), valid_raw_envelope())
            .await
            .expect("submit succeeds");

        assert!(matches!(outcome, SubmitJobOutcome::Created(_)));
        let submissions = store.submissions();
        assert_eq!(submissions.len(), 1);
        assert_eq!(submissions[0].tenant_id.as_str(), "tenant-a");
        assert_eq!(
            submissions[0].fingerprint,
            intake_fingerprint_v1(&submissions[0].value)
        );
    }

    #[tokio::test]
    async fn invalid_submission_never_reaches_the_store() {
        let store = Arc::new(FakeJobStore::with_submit(Ok(
            JobSubmitStoreOutcome::Created(job_view(JobState::Ready)),
        )));
        let service = JobService::new(store.clone());
        let mut raw = valid_raw_envelope();
        raw.max_attempts = 0;

        assert!(matches!(
            service.submit(&local_context("tenant-a"), raw).await,
            Err(JobServiceError::InvalidInput(_))
        ));
        assert!(store.submissions().is_empty());
    }

    #[tokio::test]
    async fn submit_preserves_created_and_replayed_outcomes() {
        for (stored, expected) in [
            (
                JobSubmitStoreOutcome::Created(job_view(JobState::Ready)),
                "created",
            ),
            (
                JobSubmitStoreOutcome::Replayed(job_view(JobState::Ready)),
                "replayed",
            ),
        ] {
            let service = JobService::new(Arc::new(FakeJobStore::with_submit(Ok(stored))));
            let actual = service
                .submit(&local_context("tenant-a"), valid_raw_envelope())
                .await
                .expect("submit succeeds");
            assert_eq!(
                match actual {
                    SubmitJobOutcome::Created(_) => "created",
                    SubmitJobOutcome::Replayed(_) => "replayed",
                },
                expected
            );
        }
    }

    #[tokio::test]
    async fn submit_maps_retired_and_conflicting_keys() {
        for (stored, expected) in [
            (
                JobSubmitStoreOutcome::JobRetired,
                JobServiceError::JobRetired,
            ),
            (JobSubmitStoreOutcome::Conflict, JobServiceError::Conflict),
            (JobSubmitStoreOutcome::NotFound, JobServiceError::NotFound),
        ] {
            let service = JobService::new(Arc::new(FakeJobStore::with_submit(Ok(stored))));
            assert_eq!(
                service
                    .submit(&local_context("tenant-a"), valid_raw_envelope())
                    .await
                    .expect_err("submit must fail"),
                expected
            );
        }
    }

    #[tokio::test]
    async fn get_maps_present_and_missing_jobs() {
        let expected = job_view(JobState::Ready);
        let found = JobService::new(Arc::new(FakeJobStore::with_get(Ok(Some(expected.clone())))));
        assert_eq!(
            found
                .get(&local_context("tenant-a"), &job_id())
                .await
                .expect("get succeeds"),
            expected
        );

        let missing = JobService::new(Arc::new(FakeJobStore::with_get(Ok(None))));
        assert_eq!(
            missing
                .get(&local_context("tenant-a"), &job_id())
                .await
                .expect_err("get must fail"),
            JobServiceError::NotFound
        );
    }

    #[tokio::test]
    async fn cancel_preserves_success_and_not_cancellable_outcomes() {
        let cases = [
            (
                JobCancelStoreOutcome::Cancelled(job_view(JobState::Cancelled)),
                "cancelled",
            ),
            (
                JobCancelStoreOutcome::AlreadyCancelled(job_view(JobState::Cancelled)),
                "already_cancelled",
            ),
        ];
        for (stored, expected) in cases {
            let service = JobService::new(Arc::new(FakeJobStore::with_cancel(Ok(stored))));
            let actual = service
                .cancel(&local_context("tenant-a"), &job_id(), reason())
                .await
                .expect("cancel succeeds");
            assert_eq!(
                match actual {
                    crate::job::CancelJobOutcome::Cancelled(_) => "cancelled",
                    crate::job::CancelJobOutcome::AlreadyCancelled(_) => "already_cancelled",
                },
                expected
            );
        }

        let service = JobService::new(Arc::new(FakeJobStore::with_cancel(Ok(
            JobCancelStoreOutcome::NotCancellable {
                state: JobState::Leased,
            },
        ))));
        assert_eq!(
            service
                .cancel(&local_context("tenant-a"), &job_id(), reason())
                .await
                .expect_err("leased job must not cancel"),
            JobServiceError::NotCancellable {
                state: JobState::Leased
            }
        );

        let missing = JobService::new(Arc::new(FakeJobStore::with_cancel(Ok(
            JobCancelStoreOutcome::NotFound,
        ))));
        assert_eq!(
            missing
                .cancel(&local_context("tenant-a"), &job_id(), reason())
                .await
                .expect_err("missing job must fail"),
            JobServiceError::NotFound
        );
    }

    #[tokio::test]
    async fn store_error_classes_map_without_text_inspection() {
        for (stored, expected) in [
            (
                JobStoreError::AuthorizationDenied,
                JobServiceError::AuthorizationDenied,
            ),
            (JobStoreError::Unavailable, JobServiceError::Unavailable),
            (JobStoreError::Internal, JobServiceError::Internal),
        ] {
            let service = JobService::new(Arc::new(FakeJobStore::with_submit(Err(stored))));
            assert_eq!(
                service
                    .submit(&local_context("tenant-a"), valid_raw_envelope())
                    .await
                    .expect_err("store error must map"),
                expected
            );
        }
    }

    #[test]
    fn debug_output_redacts_service_internals_and_sensitive_values() {
        let store = Arc::new(FakeJobStore::with_submit(Err(JobStoreError::Internal)));
        let service = JobService::new(store);
        let context = local_context("tenant-a");
        let sensitive = [
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "operator request",
            "database driver detail",
        ];

        let output = format!(
            "{service:?} {context:?} {:?} {:?}",
            JobStoreError::Internal,
            JobServiceError::Internal
        );
        for value in sensitive {
            assert!(!output.contains(value));
        }
    }
}
