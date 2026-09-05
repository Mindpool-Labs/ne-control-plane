//! PostgreSQL implementation of tenant-scoped job management.

use cp_runner_svc::job::{
    CancellationReason, JobAttemptState, JobAttemptView, JobCancelStoreOutcome, JobId, JobState,
    JobStateReason, JobStore, JobStoreError, JobSubmitStoreOutcome, JobView, OperatorContext,
    ValidatedJobEnvelopeV1,
};
use ne_protocol::{
    fleet::JobContract,
    profile::{ExecutionProfile, WorkspaceOperation},
};
use serde_json::{Map, Value};
use sqlx::{PgPool, Postgres, Transaction, types::Json};

/// Durable PostgreSQL-backed job management store.
#[derive(Clone, Debug)]
pub struct PostgresJobStore {
    pool: PgPool,
}

impl PostgresJobStore {
    /// Construct a store from an existing administrative pool.
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Connect an administrative job store without exposing the database URL.
    pub async fn connect(database_url: &str) -> Result<Self, JobStoreError> {
        PgPool::connect(database_url)
            .await
            .map(Self::new)
            .map_err(database_failure)
    }

    async fn begin(&self) -> Result<Transaction<'_, Postgres>, JobStoreError> {
        let mut transaction = self.pool.begin().await.map_err(database_failure)?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *transaction)
            .await
            .map_err(database_failure)?;
        sqlx::query("SET LOCAL ROLE cp_job_management")
            .execute(&mut *transaction)
            .await
            .map_err(role_failure)?;
        Ok(transaction)
    }

    async fn submit_once(
        &self,
        context: &OperatorContext,
        value: &ValidatedJobEnvelopeV1,
        fingerprint: [u8; 32],
    ) -> Result<JobSubmitStoreOutcome, JobStoreError> {
        let mut transaction = self.begin().await?;
        let result: Json<Value> =
            sqlx::query_scalar("SELECT cp_job_submit_v1($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)")
                .bind(context.tenant_id().as_str())
                .bind(value.job_id.as_str())
                .bind(&value.contract.id)
                .bind(&value.contract.version)
                .bind(value.payload_sha256.to_vec())
                .bind(profile_wire(value.required_profile))
                .bind(operation_wire(value.required_operation))
                .bind(value.priority)
                .bind(value.requested_not_before_unix_us)
                .bind(i32::from(value.max_attempts))
                .bind(fingerprint.to_vec())
                .fetch_one(&mut *transaction)
                .await
                .map_err(database_failure)?;

        let outcome = match required_text(value_object(&result.0)?, "status")? {
            "created" => JobSubmitStoreOutcome::Created(
                load_required_job(&mut transaction, context, &value.job_id).await?,
            ),
            "replayed" => JobSubmitStoreOutcome::Replayed(
                load_required_job(&mut transaction, context, &value.job_id).await?,
            ),
            "job_retired" => JobSubmitStoreOutcome::JobRetired,
            "conflict" => JobSubmitStoreOutcome::Conflict,
            "not_found" => JobSubmitStoreOutcome::NotFound,
            "unauthorized" => return Err(JobStoreError::AuthorizationDenied),
            _ => return Err(JobStoreError::Internal),
        };
        transaction.commit().await.map_err(database_failure)?;
        Ok(outcome)
    }
}

#[async_trait::async_trait]
impl JobStore for PostgresJobStore {
    async fn submit(
        &self,
        context: &OperatorContext,
        value: &ValidatedJobEnvelopeV1,
        fingerprint: [u8; 32],
    ) -> Result<JobSubmitStoreOutcome, JobStoreError> {
        const MAX_ATTEMPTS: usize = 3;
        for attempt in 1..=MAX_ATTEMPTS {
            match self.submit_once(context, value, fingerprint).await {
                Err(JobStoreError::Unavailable) if attempt < MAX_ATTEMPTS => {}
                outcome => return outcome,
            }
        }
        Err(JobStoreError::Unavailable)
    }

    async fn get(
        &self,
        context: &OperatorContext,
        job_id: &JobId,
    ) -> Result<Option<JobView>, JobStoreError> {
        let mut transaction = self.begin().await?;
        let view = load_job(&mut transaction, context, job_id).await?;
        transaction.commit().await.map_err(database_failure)?;
        Ok(view)
    }

    async fn cancel(
        &self,
        context: &OperatorContext,
        job_id: &JobId,
        reason: &CancellationReason,
    ) -> Result<JobCancelStoreOutcome, JobStoreError> {
        let mut transaction = self.begin().await?;
        let result: Json<Value> = sqlx::query_scalar("SELECT cp_job_cancel_v1($1,$2,$3)")
            .bind(context.tenant_id().as_str())
            .bind(job_id.as_str())
            .bind(reason.as_str())
            .fetch_one(&mut *transaction)
            .await
            .map_err(database_failure)?;
        let object = value_object(&result.0)?;
        let outcome = match required_text(object, "status")? {
            "cancelled" => JobCancelStoreOutcome::Cancelled(
                load_required_job(&mut transaction, context, job_id).await?,
            ),
            "already_cancelled" => JobCancelStoreOutcome::AlreadyCancelled(
                load_required_job(&mut transaction, context, job_id).await?,
            ),
            "not_cancellable" => JobCancelStoreOutcome::NotCancellable {
                state: parse_job_state(required_text(object, "state")?)?,
            },
            "not_found" => JobCancelStoreOutcome::NotFound,
            _ => return Err(JobStoreError::Internal),
        };
        transaction.commit().await.map_err(database_failure)?;
        Ok(outcome)
    }
}

async fn load_required_job(
    transaction: &mut Transaction<'_, Postgres>,
    context: &OperatorContext,
    job_id: &JobId,
) -> Result<JobView, JobStoreError> {
    load_job(transaction, context, job_id)
        .await?
        .ok_or(JobStoreError::Internal)
}

async fn load_job(
    transaction: &mut Transaction<'_, Postgres>,
    context: &OperatorContext,
    job_id: &JobId,
) -> Result<Option<JobView>, JobStoreError> {
    let result: Option<Json<Value>> = sqlx::query_scalar("SELECT cp_job_get_v1($1,$2)")
        .bind(context.tenant_id().as_str())
        .bind(job_id.as_str())
        .fetch_one(&mut **transaction)
        .await
        .map_err(database_failure)?;
    let Some(result) = result else {
        return Ok(None);
    };
    let attempts: Json<Value> = sqlx::query_scalar("SELECT cp_job_attempts_v1($1,$2)")
        .bind(context.tenant_id().as_str())
        .bind(job_id.as_str())
        .fetch_one(&mut **transaction)
        .await
        .map_err(database_failure)?;
    parse_job_view(result.0, attempts.0).map(Some)
}

fn parse_job_view(job: Value, attempts: Value) -> Result<JobView, JobStoreError> {
    let job = value_object(&job)?;
    let schema_version = required_u16(job, "schema_version")?;
    if schema_version != 1 {
        return Err(JobStoreError::Internal);
    }
    let tenant_id = required_text(job, "tenant_id")?
        .to_owned()
        .try_into()
        .map_err(|_| JobStoreError::Internal)?;
    let job_id = required_text(job, "job_id")?
        .to_owned()
        .try_into()
        .map_err(|_| JobStoreError::Internal)?;
    let intake_version = required_u16(job, "intake_version")?;
    if intake_version > 1 {
        return Err(JobStoreError::Internal);
    }
    let contract = required_object(job, "contract")?;
    let contract = JobContract::new(
        required_text(contract, "id")?,
        required_text(contract, "version")?,
    )
    .map_err(|_| JobStoreError::Internal)?;
    let payload_sha256 = optional_digest(job, "payload_sha256")?;
    let required_profile = optional_text(job, "required_profile")?
        .map(parse_profile)
        .transpose()?;
    let required_operation = optional_text(job, "required_operation")?
        .map(parse_operation)
        .transpose()?;
    let submitted_at_unix_us = optional_i64(job, "submitted_at_unix_us")?;
    if (intake_version == 0
        && (required_profile.is_some()
            || required_operation.is_some()
            || submitted_at_unix_us.is_some()))
        || (intake_version == 1
            && (payload_sha256.is_none()
                || required_profile.is_none()
                || required_operation.is_none()
                || submitted_at_unix_us.is_none()))
    {
        return Err(JobStoreError::Internal);
    }

    let attempts = attempts
        .as_array()
        .ok_or(JobStoreError::Internal)?
        .iter()
        .map(parse_attempt_view)
        .collect::<Result<Vec<_>, _>>()?;
    if attempts
        .windows(2)
        .any(|pair| pair[0].attempt_generation >= pair[1].attempt_generation)
    {
        return Err(JobStoreError::Internal);
    }

    Ok(JobView {
        schema_version,
        tenant_id,
        job_id,
        intake_version,
        contract,
        payload_sha256,
        required_profile,
        required_operation,
        required_slots: required_u32(job, "required_slots")?,
        priority: required_i32(job, "priority")?,
        requested_not_before_unix_us: optional_i64(job, "requested_not_before_unix_us")?,
        ready_at_unix_us: required_i64(job, "ready_at_unix_us")?,
        max_attempts: required_u8(job, "max_attempts")?,
        state: parse_job_state(required_text(job, "state")?)?,
        state_reason: parse_job_state_reason(required_text(job, "state_reason")?)?,
        submitted_at_unix_us,
        submitted_by: optional_owned_text(job, "submitted_by")?,
        state_changed_at_unix_us: required_i64(job, "state_changed_at_unix_us")?,
        closed_at_unix_us: optional_i64(job, "closed_at_unix_us")?,
        cancelled_by: optional_owned_text(job, "cancelled_by")?,
        cancellation_reason: optional_owned_text(job, "cancellation_reason")?,
        attempts,
    })
}

fn parse_attempt_view(value: &Value) -> Result<JobAttemptView, JobStoreError> {
    let value = value_object(value)?;
    Ok(JobAttemptView {
        attempt_generation: required_u32(value, "attempt_generation")?,
        runner_id: required_text(value, "runner_id")?.to_owned(),
        session_id: required_text(value, "session_id")?.to_owned(),
        lease_id: required_text(value, "lease_id")?.to_owned(),
        state: parse_attempt_state(required_text(value, "state")?)?,
        leased_at_unix_us: required_i64(value, "leased_at_unix_us")?,
        lease_expires_at_unix_us: required_i64(value, "lease_expires_at_unix_us")?,
        closed_at_unix_us: optional_i64(value, "closed_at_unix_us")?,
        terminal_result_code: optional_owned_text(value, "terminal_result_code")?,
        cpu_milliseconds: optional_u64(value, "cpu_milliseconds")?,
        output_bytes: optional_u64(value, "output_bytes")?,
    })
}

fn value_object(value: &Value) -> Result<&Map<String, Value>, JobStoreError> {
    value.as_object().ok_or(JobStoreError::Internal)
}

fn required_object<'a>(
    value: &'a Map<String, Value>,
    key: &str,
) -> Result<&'a Map<String, Value>, JobStoreError> {
    value
        .get(key)
        .and_then(Value::as_object)
        .ok_or(JobStoreError::Internal)
}

fn required_text<'a>(value: &'a Map<String, Value>, key: &str) -> Result<&'a str, JobStoreError> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or(JobStoreError::Internal)
}

fn optional_text<'a>(
    value: &'a Map<String, Value>,
    key: &str,
) -> Result<Option<&'a str>, JobStoreError> {
    match value.get(key) {
        Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value)),
        _ => Err(JobStoreError::Internal),
    }
}

fn optional_owned_text(
    value: &Map<String, Value>,
    key: &str,
) -> Result<Option<String>, JobStoreError> {
    optional_text(value, key).map(|value| value.map(ToOwned::to_owned))
}

fn required_i64(value: &Map<String, Value>, key: &str) -> Result<i64, JobStoreError> {
    value
        .get(key)
        .and_then(Value::as_i64)
        .ok_or(JobStoreError::Internal)
}

fn optional_i64(value: &Map<String, Value>, key: &str) -> Result<Option<i64>, JobStoreError> {
    match value.get(key) {
        Some(Value::Null) => Ok(None),
        Some(value) => value.as_i64().map(Some).ok_or(JobStoreError::Internal),
        None => Err(JobStoreError::Internal),
    }
}

fn required_i32(value: &Map<String, Value>, key: &str) -> Result<i32, JobStoreError> {
    i32::try_from(required_i64(value, key)?).map_err(|_| JobStoreError::Internal)
}

fn required_u16(value: &Map<String, Value>, key: &str) -> Result<u16, JobStoreError> {
    u16::try_from(required_i64(value, key)?).map_err(|_| JobStoreError::Internal)
}

fn required_u32(value: &Map<String, Value>, key: &str) -> Result<u32, JobStoreError> {
    u32::try_from(required_i64(value, key)?).map_err(|_| JobStoreError::Internal)
}

fn required_u8(value: &Map<String, Value>, key: &str) -> Result<u8, JobStoreError> {
    u8::try_from(required_i64(value, key)?).map_err(|_| JobStoreError::Internal)
}

fn optional_u64(value: &Map<String, Value>, key: &str) -> Result<Option<u64>, JobStoreError> {
    optional_i64(value, key)?
        .map(|value| u64::try_from(value).map_err(|_| JobStoreError::Internal))
        .transpose()
}

fn optional_digest(
    value: &Map<String, Value>,
    key: &str,
) -> Result<Option<[u8; 32]>, JobStoreError> {
    let Some(value) = value.get(key) else {
        return Err(JobStoreError::Internal);
    };
    if value.is_null() {
        return Ok(None);
    }
    let bytes = value.as_array().ok_or(JobStoreError::Internal)?;
    if bytes.len() != 32 {
        return Err(JobStoreError::Internal);
    }
    let mut digest = [0_u8; 32];
    for (target, source) in digest.iter_mut().zip(bytes) {
        *target = source
            .as_u64()
            .and_then(|value| u8::try_from(value).ok())
            .ok_or(JobStoreError::Internal)?;
    }
    Ok(Some(digest))
}

fn parse_profile(value: &str) -> Result<ExecutionProfile, JobStoreError> {
    match value {
        "standard" => Ok(ExecutionProfile::Standard),
        "confidential-azure" => Ok(ExecutionProfile::ConfidentialAzure),
        _ => Err(JobStoreError::Internal),
    }
}

fn parse_operation(value: &str) -> Result<WorkspaceOperation, JobStoreError> {
    match value {
        "create" => Ok(WorkspaceOperation::Create),
        "destroy" => Ok(WorkspaceOperation::Destroy),
        "execute" => Ok(WorkspaceOperation::Execute),
        "write_file" => Ok(WorkspaceOperation::WriteFile),
        "read_file" => Ok(WorkspaceOperation::ReadFile),
        "pause" => Ok(WorkspaceOperation::Pause),
        "resume" => Ok(WorkspaceOperation::Resume),
        "snapshot" => Ok(WorkspaceOperation::Snapshot),
        "restore" => Ok(WorkspaceOperation::Restore),
        "fork" => Ok(WorkspaceOperation::Fork),
        "warm_pool" => Ok(WorkspaceOperation::WarmPool),
        "ingress" => Ok(WorkspaceOperation::Ingress),
        "attest" => Ok(WorkspaceOperation::Attest),
        _ => Err(JobStoreError::Internal),
    }
}

const fn profile_wire(value: ExecutionProfile) -> &'static str {
    match value {
        ExecutionProfile::Standard => "standard",
        ExecutionProfile::ConfidentialAzure => "confidential-azure",
    }
}

const fn operation_wire(value: WorkspaceOperation) -> &'static str {
    match value {
        WorkspaceOperation::Create => "create",
        WorkspaceOperation::Destroy => "destroy",
        WorkspaceOperation::Execute => "execute",
        WorkspaceOperation::WriteFile => "write_file",
        WorkspaceOperation::ReadFile => "read_file",
        WorkspaceOperation::Pause => "pause",
        WorkspaceOperation::Resume => "resume",
        WorkspaceOperation::Snapshot => "snapshot",
        WorkspaceOperation::Restore => "restore",
        WorkspaceOperation::Fork => "fork",
        WorkspaceOperation::WarmPool => "warm_pool",
        WorkspaceOperation::Ingress => "ingress",
        WorkspaceOperation::Attest => "attest",
    }
}

fn parse_job_state(value: &str) -> Result<JobState, JobStoreError> {
    match value {
        "ready" => Ok(JobState::Ready),
        "leased" => Ok(JobState::Leased),
        "succeeded" => Ok(JobState::Succeeded),
        "failed_terminal" => Ok(JobState::FailedTerminal),
        "dead_letter" => Ok(JobState::DeadLetter),
        "cancelled" => Ok(JobState::Cancelled),
        _ => Err(JobStoreError::Internal),
    }
}

fn parse_job_state_reason(value: &str) -> Result<JobStateReason, JobStoreError> {
    match value {
        "submitted" => Ok(JobStateReason::Submitted),
        "assigned" => Ok(JobStateReason::Assigned),
        "released" => Ok(JobStateReason::Released),
        "lease_expired" => Ok(JobStateReason::LeaseExpired),
        "retryable_failure" => Ok(JobStateReason::RetryableFailure),
        "succeeded" => Ok(JobStateReason::Succeeded),
        "terminal_failure" => Ok(JobStateReason::TerminalFailure),
        "attempt_limit" => Ok(JobStateReason::AttemptLimit),
        "operator_cancelled" => Ok(JobStateReason::OperatorCancelled),
        "legacy_migration" => Ok(JobStateReason::LegacyMigration),
        _ => Err(JobStoreError::Internal),
    }
}

fn parse_attempt_state(value: &str) -> Result<JobAttemptState, JobStoreError> {
    match value {
        "leased" => Ok(JobAttemptState::Leased),
        "released" => Ok(JobAttemptState::Released),
        "succeeded" => Ok(JobAttemptState::Succeeded),
        "failed_retryable" => Ok(JobAttemptState::FailedRetryable),
        "failed_terminal" => Ok(JobAttemptState::FailedTerminal),
        "expired" => Ok(JobAttemptState::Expired),
        _ => Err(JobStoreError::Internal),
    }
}

fn database_failure(error: sqlx::Error) -> JobStoreError {
    if let sqlx::Error::Database(database_error) = &error {
        match database_error.code().as_deref() {
            Some("42501") => return JobStoreError::AuthorizationDenied,
            Some("40001" | "40P01" | "55P03" | "57014") => {
                return JobStoreError::Unavailable;
            }
            _ => {}
        }
    }
    match error {
        sqlx::Error::Io(_)
        | sqlx::Error::Tls(_)
        | sqlx::Error::PoolTimedOut
        | sqlx::Error::PoolClosed
        | sqlx::Error::WorkerCrashed => JobStoreError::Unavailable,
        _ => JobStoreError::Internal,
    }
}

fn role_failure(error: sqlx::Error) -> JobStoreError {
    if let sqlx::Error::Database(database_error) = &error
        && let Some("42501" | "42704") = database_error.code().as_deref()
    {
        return JobStoreError::AuthorizationDenied;
    }
    database_failure(error)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{JobStoreError, database_failure, parse_job_view};

    #[test]
    fn malformed_private_result_is_a_sanitized_internal_failure() {
        let result = parse_job_view(
            json!({"schema_version": 1, "tenant_id": "tenant-a"}),
            json!([]),
        );
        assert_eq!(result, Err(JobStoreError::Internal));
        assert_eq!(
            JobStoreError::Internal.to_string(),
            "job store failed internally"
        );
    }

    #[test]
    fn temporary_post_query_io_failure_is_reported_as_safe_to_retry() {
        let error = sqlx::Error::Io(std::io::Error::other("connection state is unknown"));
        assert_eq!(database_failure(error), JobStoreError::Unavailable);
    }
}
