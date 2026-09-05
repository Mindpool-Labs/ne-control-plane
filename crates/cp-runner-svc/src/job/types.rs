use chrono::DateTime;
use ne_protocol::{
    fleet::JobContract,
    profile::{ExecutionProfile, WorkspaceOperation},
};
use serde::{Deserialize, Serialize};

const INTAKE_VERSION_V1: u16 = 1;
const MAX_ATTEMPTS: u8 = 16;
const MAX_SCOPED_ID_BYTES: usize = 64;
const MAX_CANCELLATION_REASON_BYTES: usize = 256;

/// A version-one job-intake document before domain validation.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobEnvelopeV1 {
    /// The intake document version. Version one is the only accepted value.
    pub intake_version: u16,
    /// The tenant-scoped durable job identifier.
    pub job_id: String,
    /// The runner contract required by the work.
    pub contract: JobContract,
    /// The lowercase SHA-256 digest for the out-of-band payload.
    pub payload_sha256: String,
    /// The execution profile required by the work.
    pub required_profile: ExecutionProfile,
    /// The workspace operation required by the work.
    pub required_operation: WorkspaceOperation,
    /// The signed dispatch priority.
    pub priority: i32,
    /// An optional RFC 3339 eligibility time.
    pub not_before: Option<String>,
    /// The total permitted attempt count.
    pub max_attempts: u8,
}

/// A fully validated and normalized version-one job-intake document.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatedJobEnvelopeV1 {
    /// The tenant-scoped durable job identifier.
    pub job_id: JobId,
    /// The runner contract required by the work.
    pub contract: JobContract,
    /// The binary SHA-256 digest for the out-of-band payload.
    pub payload_sha256: [u8; 32],
    /// The execution profile required by the work.
    pub required_profile: ExecutionProfile,
    /// The workspace operation required by the work.
    pub required_operation: WorkspaceOperation,
    /// The signed dispatch priority.
    pub priority: i32,
    /// The optional eligibility time as UTC epoch microseconds.
    pub requested_not_before_unix_us: Option<i64>,
    /// The total permitted attempt count.
    pub max_attempts: u8,
}

impl TryFrom<JobEnvelopeV1> for ValidatedJobEnvelopeV1 {
    type Error = JobInputError;

    fn try_from(raw: JobEnvelopeV1) -> Result<Self, Self::Error> {
        if raw.intake_version != INTAKE_VERSION_V1 {
            return Err(JobInputError::UnsupportedIntakeVersion);
        }
        let job_id = JobId::try_from(raw.job_id)?;
        raw.contract
            .validate()
            .map_err(|_| JobInputError::InvalidContract)?;
        let payload_sha256 = parse_sha256(&raw.payload_sha256)?;
        if !raw.required_profile.supports(raw.required_operation) {
            return Err(JobInputError::UnsupportedProfileOperation);
        }
        let requested_not_before_unix_us = raw
            .not_before
            .as_deref()
            .map(parse_rfc3339_unix_us)
            .transpose()?;
        if !(1..=MAX_ATTEMPTS).contains(&raw.max_attempts) {
            return Err(JobInputError::InvalidMaxAttempts);
        }

        Ok(Self {
            job_id,
            contract: raw.contract,
            payload_sha256,
            required_profile: raw.required_profile,
            required_operation: raw.required_operation,
            priority: raw.priority,
            requested_not_before_unix_us,
            max_attempts: raw.max_attempts,
        })
    }
}

/// A validated tenant identifier.
#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize)]
#[serde(transparent)]
pub struct TenantId(String);

impl TenantId {
    /// Return the validated identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for TenantId {
    type Error = JobInputError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if valid_scoped_id(&value) {
            Ok(Self(value))
        } else {
            Err(JobInputError::InvalidTenantId)
        }
    }
}

/// A validated tenant-scoped job identifier.
#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize)]
#[serde(transparent)]
pub struct JobId(String);

impl JobId {
    /// Return the validated identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for JobId {
    type Error = JobInputError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if valid_scoped_id(&value) {
            Ok(Self(value))
        } else {
            Err(JobInputError::InvalidJobId)
        }
    }
}

/// A validated operator cancellation reason.
#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct CancellationReason(String);

impl CancellationReason {
    /// Return the trimmed validated reason.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for CancellationReason {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("CancellationReason([REDACTED])")
    }
}

impl TryFrom<String> for CancellationReason {
    type Error = JobInputError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let trimmed = value.trim();
        if trimmed.is_empty()
            || trimmed.len() > MAX_CANCELLATION_REASON_BYTES
            || trimmed.chars().any(char::is_control)
        {
            return Err(JobInputError::InvalidCancellationReason);
        }
        Ok(Self(trimmed.to_owned()))
    }
}

/// A database-session operator context limited to one tenant.
#[derive(Clone, Eq, PartialEq)]
pub struct OperatorContext {
    tenant_id: TenantId,
}

impl OperatorContext {
    /// Create a tenant-scoped context for the local database adapter.
    #[must_use]
    pub fn database_session(tenant_id: TenantId) -> Self {
        Self { tenant_id }
    }

    /// Return the sole tenant scope for this context.
    #[must_use]
    pub fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }
}

impl std::fmt::Debug for OperatorContext {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OperatorContext")
            .field("tenant_id", &self.tenant_id)
            .field("authentication", &"database-session")
            .finish()
    }
}

/// A durable job lifecycle state.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    /// The job can be assigned.
    Ready,
    /// One current attempt holds the job.
    Leased,
    /// The job completed successfully.
    Succeeded,
    /// The job ended with a terminal failure.
    FailedTerminal,
    /// The job exhausted its attempt limit.
    DeadLetter,
    /// An operator cancelled the ready job.
    Cancelled,
}

/// A closed reason for the current job state.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStateReason {
    /// The job was submitted.
    Submitted,
    /// A runner received the job.
    Assigned,
    /// The runner released the job.
    Released,
    /// The current lease expired.
    LeaseExpired,
    /// An attempt failed and can retry.
    RetryableFailure,
    /// An attempt succeeded.
    Succeeded,
    /// An attempt failed permanently.
    TerminalFailure,
    /// The attempt limit was reached.
    AttemptLimit,
    /// An operator cancelled the job.
    OperatorCancelled,
    /// The row predates intake version one.
    LegacyMigration,
}

/// A closed state for a durable job attempt.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum JobAttemptState {
    /// The attempt has a current lease.
    Leased,
    /// The runner released the attempt.
    Released,
    /// The attempt succeeded.
    Succeeded,
    /// The attempt failed and can retry.
    FailedRetryable,
    /// The attempt failed permanently.
    FailedTerminal,
    /// The attempt lease expired.
    Expired,
}

/// A durable attempt returned with a job query.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct JobAttemptView {
    /// The one-based attempt generation.
    pub attempt_generation: u32,
    /// The runner that received the attempt.
    pub runner_id: String,
    /// The runner session that received the attempt.
    pub session_id: String,
    /// The unique lease identifier.
    pub lease_id: String,
    /// The attempt state.
    pub state: JobAttemptState,
    /// Lease creation time as UTC epoch microseconds.
    pub leased_at_unix_us: i64,
    /// Lease expiry time as UTC epoch microseconds.
    pub lease_expires_at_unix_us: i64,
    /// Attempt close time as UTC epoch microseconds.
    pub closed_at_unix_us: Option<i64>,
    /// A bounded terminal result token.
    pub terminal_result_code: Option<String>,
    /// Reported CPU use.
    pub cpu_milliseconds: Option<u64>,
    /// Reported output size.
    pub output_bytes: Option<u64>,
}

/// A tenant-scoped job and its ordered retained attempts.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct JobView {
    /// Query document schema version.
    pub schema_version: u16,
    /// The tenant scope.
    pub tenant_id: TenantId,
    /// The job identifier.
    pub job_id: JobId,
    /// The intake version. Zero identifies a migrated legacy row.
    pub intake_version: u16,
    /// The required runner contract.
    pub contract: JobContract,
    /// The payload digest, when the row has version-one intake metadata.
    pub payload_sha256: Option<[u8; 32]>,
    /// The required profile, when known.
    pub required_profile: Option<ExecutionProfile>,
    /// The required operation, when known.
    pub required_operation: Option<WorkspaceOperation>,
    /// Required capacity slots. Version one always uses one.
    pub required_slots: u32,
    /// Dispatch priority.
    pub priority: i32,
    /// Requested eligibility time as UTC epoch microseconds.
    pub requested_not_before_unix_us: Option<i64>,
    /// Effective eligibility time as UTC epoch microseconds.
    pub ready_at_unix_us: i64,
    /// The total permitted attempt count.
    pub max_attempts: u8,
    /// Current lifecycle state.
    pub state: JobState,
    /// The closed reason for the current state.
    pub state_reason: JobStateReason,
    /// Initial submission time as UTC epoch microseconds.
    pub submitted_at_unix_us: Option<i64>,
    /// Initial database actor.
    pub submitted_by: Option<String>,
    /// Last state-change time as UTC epoch microseconds.
    pub state_changed_at_unix_us: i64,
    /// Terminal close time as UTC epoch microseconds.
    pub closed_at_unix_us: Option<i64>,
    /// First cancellation actor.
    pub cancelled_by: Option<String>,
    /// First cancellation reason.
    pub cancellation_reason: Option<String>,
    /// Retained attempts in generation order.
    pub attempts: Vec<JobAttemptView>,
}

/// A successful job submission result.
#[derive(Clone, Eq, PartialEq)]
pub enum SubmitJobOutcome {
    /// The store created a new job.
    Created(JobView),
    /// The store found the exact durable submission.
    Replayed(JobView),
}

impl std::fmt::Debug for SubmitJobOutcome {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Created(_) => "SubmitJobOutcome::Created([REDACTED])",
            Self::Replayed(_) => "SubmitJobOutcome::Replayed([REDACTED])",
        })
    }
}

/// A successful job cancellation result.
#[derive(Clone, Eq, PartialEq)]
pub enum CancelJobOutcome {
    /// The store cancelled ready work.
    Cancelled(JobView),
    /// The store found the same job already cancelled.
    AlreadyCancelled(JobView),
}

impl std::fmt::Debug for CancelJobOutcome {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Cancelled(_) => "CancelJobOutcome::Cancelled([REDACTED])",
            Self::AlreadyCancelled(_) => "CancelJobOutcome::AlreadyCancelled([REDACTED])",
        })
    }
}

/// A stable validation error for local job-management input.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum JobInputError {
    /// The tenant identifier did not meet the durable identifier grammar.
    #[error("invalid tenant identifier")]
    InvalidTenantId,
    /// The intake version is not supported.
    #[error("unsupported job intake version")]
    UnsupportedIntakeVersion,
    /// The job identifier did not meet the durable identifier grammar.
    #[error("invalid job identifier")]
    InvalidJobId,
    /// The contract did not meet the pinned runtime protocol rules.
    #[error("invalid job contract")]
    InvalidContract,
    /// The payload digest was not lowercase hexadecimal SHA-256.
    #[error("invalid payload digest")]
    InvalidPayloadDigest,
    /// The profile does not support the requested operation.
    #[error("unsupported profile and operation pair")]
    UnsupportedProfileOperation,
    /// The requested eligibility time was not valid RFC 3339 text.
    #[error("invalid not-before time")]
    InvalidNotBefore,
    /// The maximum attempt count was outside the supported range.
    #[error("invalid maximum attempts")]
    InvalidMaxAttempts,
    /// The cancellation reason was empty, too large, or contained control text.
    #[error("invalid cancellation reason")]
    InvalidCancellationReason,
}

fn valid_scoped_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    (1..=MAX_SCOPED_ID_BYTES).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes[1..]
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'))
}

fn parse_sha256(value: &str) -> Result<[u8; 32], JobInputError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(JobInputError::InvalidPayloadDigest);
    }
    let mut output = [0_u8; 32];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        let high = lowercase_hex_value(pair[0]).ok_or(JobInputError::InvalidPayloadDigest)?;
        let low = lowercase_hex_value(pair[1]).ok_or(JobInputError::InvalidPayloadDigest)?;
        output[index] = (high << 4) | low;
    }
    Ok(output)
}

fn lowercase_hex_value(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        _ => None,
    }
}

fn parse_rfc3339_unix_us(value: &str) -> Result<i64, JobInputError> {
    DateTime::parse_from_rfc3339(value)
        .map(|timestamp| timestamp.timestamp_micros())
        .map_err(|_| JobInputError::InvalidNotBefore)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::{CancellationReason, JobEnvelopeV1, JobInputError, ValidatedJobEnvelopeV1};
    use serde_json::{Value, json};

    fn valid_raw_envelope() -> JobEnvelopeV1 {
        serde_json::from_value(valid_envelope_json()).expect("fixture must deserialize")
    }

    fn valid_envelope_json() -> Value {
        json!({
            "intake_version": 1,
            "job_id": "job-2026-0001",
            "contract": { "id": "agent-run", "version": "1" },
            "payload_sha256": "0123456789abcdef".repeat(4),
            "required_profile": "standard",
            "required_operation": "execute",
            "priority": 0,
            "not_before": null,
            "max_attempts": 3
        })
    }

    #[test]
    fn valid_envelope_is_normalized() {
        let mut raw = valid_raw_envelope();
        raw.not_before = Some("2026-09-03T12:34:56.123456789-04:00".to_owned());

        let validated = ValidatedJobEnvelopeV1::try_from(raw).expect("fixture must validate");

        assert_eq!(validated.job_id.as_str(), "job-2026-0001");
        assert_eq!(
            validated.requested_not_before_unix_us,
            Some(1_788_453_296_123_456)
        );
        assert_eq!(validated.max_attempts, 3);
    }

    #[test]
    fn envelope_validation_rejects_each_invalid_field_class() {
        let cases = [
            (
                "intake_version",
                json!(2),
                JobInputError::UnsupportedIntakeVersion,
            ),
            ("job_id", json!("bad job"), JobInputError::InvalidJobId),
            (
                "payload_sha256",
                json!("a".repeat(63)),
                JobInputError::InvalidPayloadDigest,
            ),
            (
                "payload_sha256",
                json!("AA".repeat(32)),
                JobInputError::InvalidPayloadDigest,
            ),
            (
                "not_before",
                json!("not-a-timestamp"),
                JobInputError::InvalidNotBefore,
            ),
            ("max_attempts", json!(0), JobInputError::InvalidMaxAttempts),
            ("max_attempts", json!(17), JobInputError::InvalidMaxAttempts),
        ];

        for (field, value, expected) in cases {
            let mut input = valid_envelope_json();
            input[field] = value;
            let raw: JobEnvelopeV1 =
                serde_json::from_value(input).expect("case must reach domain validation");
            assert_eq!(
                ValidatedJobEnvelopeV1::try_from(raw).expect_err("case must be rejected"),
                expected,
                "field {field}"
            );
        }
    }

    #[test]
    fn envelope_rejects_invalid_contract() {
        let mut input = valid_envelope_json();
        input["contract"]["version"] = json!("");

        assert!(serde_json::from_value::<JobEnvelopeV1>(input).is_err());
    }

    #[test]
    fn envelope_rejects_confidential_snapshot() {
        let mut input = valid_envelope_json();
        input["required_profile"] = json!("confidential-azure");
        input["required_operation"] = json!("snapshot");
        let raw: JobEnvelopeV1 = serde_json::from_value(input).expect("case must deserialize");

        let error = ValidatedJobEnvelopeV1::try_from(raw).expect_err("must reject");

        assert_eq!(error, JobInputError::UnsupportedProfileOperation);
    }

    #[test]
    fn envelope_rejects_unknown_json_fields() {
        let mut input = valid_envelope_json();
        input["required_slots"] = json!(2);

        assert!(serde_json::from_value::<JobEnvelopeV1>(input).is_err());
    }

    #[test]
    fn cancellation_reason_is_trimmed_once_and_preserves_content() {
        let reason = CancellationReason::try_from("  operator requested  retry  ".to_owned())
            .expect("reason must validate");

        assert_eq!(reason.as_str(), "operator requested  retry");
    }

    #[test]
    fn cancellation_reason_rejects_empty_and_oversized_values() {
        assert_eq!(
            CancellationReason::try_from(" \n\t ".to_owned()).expect_err("must reject"),
            JobInputError::InvalidCancellationReason
        );
        assert_eq!(
            CancellationReason::try_from("é".repeat(129)).expect_err("must reject"),
            JobInputError::InvalidCancellationReason
        );
    }

    #[test]
    fn cancellation_reason_rejects_every_control_character() {
        for character in char::from_u32(0)
            .into_iter()
            .chain((1..=char::MAX as u32).filter_map(char::from_u32))
        {
            if !character.is_control() {
                continue;
            }
            let input = format!("valid{character}reason");
            assert_eq!(
                CancellationReason::try_from(input).expect_err("control must be rejected"),
                JobInputError::InvalidCancellationReason,
                "U+{:04X}",
                character as u32
            );
        }
    }
}
