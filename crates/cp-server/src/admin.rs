//! Verified enrollment and lifecycle administration.

use std::{
    path::Path,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Result, anyhow, bail};
use base64::Engine as _;
use chrono::{DateTime, SecondsFormat, Utc};
use cp_api::{
    authorization::{
        AttestationBindingSelector, CertificateFingerprint, GrantId, RunnerId, SnapshotId,
        TenantId, WorkspaceId,
    },
    seal::{policy_sha256, replay_expires_at},
};
use cp_attestation::{
    Evidence, Measurement, Nonce, ProviderType, SealingPolicy, verify_runner_evidence,
};
use cp_kms::BindingContext;
use cp_postgres::{BindAttestationError, PostgresAuthorizationStore, PostgresJobStore};
use cp_runner_svc::job::{
    CancelJobOutcome, CancellationReason, JobAttemptView, JobEnvelopeV1, JobId, JobService,
    JobServiceError, JobState, JobStoreError, JobView, OperatorContext, SubmitJobOutcome,
    TenantId as JobTenantId, ValidatedJobEnvelopeV1,
};
use serde::{Deserialize, Serialize};

use crate::{
    config::{
        AdminConfig, BindingAction, CertificateAction, Command, GrantAction, JobAction, JobArgs,
        RunnerAction, TenantAction,
    },
    tls::{leaf_certificate_fingerprint, validated_runner_certificate_fingerprint},
};

const POLICY_HASH_SNAPSHOT: &str = "enrollment-policy";
const POLICY_HASH_MANIFEST: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Apply one local, non-listening administrative action.
///
/// # Errors
///
/// Returns only stable error classes. It never include raw evidence, a nonce,
/// PEM input, a secret URL, or a full certificate fingerprint.
pub async fn run(config: AdminConfig) -> Result<()> {
    let prepared_submit = match &config.command {
        Command::Job(arguments) => match &arguments.action {
            JobAction::Submit { input_file, .. } => Some(read_validated_job_input(input_file)?),
            JobAction::Show { .. } | JobAction::Cancel { .. } => None,
        },
        _ => return run_non_job(config).await,
    };
    let database_url = config.database_url()?;
    let Command::Job(arguments) = config.command else {
        unreachable!("job preparation only accepts a job command")
    };
    run_job(&database_url, arguments, prepared_submit).await
}

async fn run_non_job(config: AdminConfig) -> Result<()> {
    let database_url = config.database_url()?;
    let command = config.command;
    let Command::Job(_) = command else {
        let store = PostgresAuthorizationStore::connect(&database_url)
            .await
            .map_err(store_error)?;
        let now = unix_now()?;
        return match command {
            Command::Tenant(arguments) => match arguments.action {
                TenantAction::Create { tenant_id } => reported(
                    store
                        .create_tenant(&tenant(&tenant_id)?, now)
                        .await
                        .map_err(store_error),
                    &tenant_id,
                    "active",
                ),
                TenantAction::Disable { tenant_id } => reported(
                    store
                        .disable_tenant(&tenant(&tenant_id)?, now)
                        .await
                        .map_err(store_error),
                    &tenant_id,
                    "disabled",
                ),
            },
            Command::Runner(arguments) => match arguments.action {
                RunnerAction::Enroll(arguments) => enroll(&store, arguments, now).await,
                RunnerAction::Attestation(arguments) => match arguments.action {
                    crate::config::RunnerAttestationAction::Bind(arguments) => {
                        bind_attestation(&store, arguments, now).await
                    }
                },
                RunnerAction::Drain {
                    tenant_id,
                    runner_id,
                } => reported_runner(
                    store
                        .drain_runner(&tenant(&tenant_id)?, &runner(&runner_id)?, now)
                        .await
                        .map_err(store_error),
                    &tenant_id,
                    &runner_id,
                    "drain",
                ),
                RunnerAction::Suspend { runner_id } => reported(
                    store
                        .suspend_runner(&runner(&runner_id)?, now)
                        .await
                        .map_err(store_error),
                    &runner_id,
                    "suspended",
                ),
                RunnerAction::Activate { runner_id } => reported(
                    store
                        .activate_runner(&runner(&runner_id)?, now)
                        .await
                        .map_err(store_error),
                    &runner_id,
                    "active",
                ),
                RunnerAction::Revoke { runner_id } => reported(
                    store
                        .revoke_runner(&runner(&runner_id)?, now)
                        .await
                        .map_err(store_error),
                    &runner_id,
                    "revoked",
                ),
            },
            Command::Certificate(arguments) => match arguments.action {
                CertificateAction::Rotate {
                    tenant_id,
                    runner_id,
                    certificate_file,
                    runner_ca_file,
                } => reported(
                    store
                        .add_certificate(
                            &tenant(&tenant_id)?,
                            &runner(&runner_id)?,
                            validated_runner_certificate_fingerprint(
                                &certificate_file,
                                &runner_ca_file,
                            )?,
                            now,
                        )
                        .await
                        .map_err(store_error),
                    &runner_id,
                    "certificate_active",
                ),
                CertificateAction::Revoke { certificate_file } => {
                    let fingerprint = leaf_certificate_fingerprint(&certificate_file)?;
                    let identifier = certificate_success_identifier(&fingerprint);
                    reported(
                        store
                            .revoke_certificate(fingerprint, now)
                            .await
                            .map_err(store_error),
                        &identifier,
                        "revoked",
                    )
                }
            },
            Command::Binding(arguments) => match arguments.action {
                BindingAction::Revoke {
                    tenant_id,
                    runner_id,
                    policy_file,
                    provider,
                    identity_sha256,
                } => {
                    let policy = read_policy(&policy_file)?;
                    let digest = policy_digest(&policy)?;
                    reported(
                        store
                            .revoke_attestation_binding(
                                &tenant(&tenant_id)?,
                                &runner(&runner_id)?,
                                &digest,
                                &AttestationBindingSelector::new(
                                    parse_provider(&provider)?,
                                    parse_digest(&identity_sha256)?,
                                )
                                .map_err(store_error)?,
                                now,
                            )
                            .await
                            .map_err(store_error),
                        &runner_id,
                        "binding_revoked",
                    )
                }
            },
            Command::Grant(arguments) => match arguments.action {
                GrantAction::Create(arguments) => {
                    let grant_id = arguments.grant_id.clone();
                    reported(
                        store
                            .issue_grant(
                                &grant(&arguments.grant_id)?,
                                &tenant(&arguments.tenant_id)?,
                                &runner(&arguments.runner_id)?,
                                &snapshot(&arguments.snapshot_id)?,
                                &workspace(&arguments.destination_workspace_id)?,
                                arguments.not_before,
                                arguments.expires_at,
                                now,
                            )
                            .await
                            .map_err(store_error),
                        &grant_id,
                        "active",
                    )
                }
                GrantAction::Revoke { grant_id } => reported(
                    store
                        .revoke_grant(&grant(&grant_id)?, now)
                        .await
                        .map_err(store_error),
                    &grant_id,
                    "revoked",
                ),
            },
            Command::Job(_) | Command::Migrate(_) | Command::Serve(_) => {
                bail!("administrative command was invalid")
            }
        };
    };
    bail!("administrative command was invalid")
}

fn read_validated_job_input(input_file: &Path) -> Result<JobEnvelopeV1> {
    let input = std::fs::read(input_file).map_err(|_| anyhow!("job input file was unavailable"))?;
    let input = std::str::from_utf8(&input).map_err(|_| anyhow!("job input was invalid"))?;
    let envelope = ne_protocol::fleet::from_json_no_duplicate_keys::<JobEnvelopeV1>(input)
        .map_err(|_| anyhow!("job input was invalid"))?;
    ValidatedJobEnvelopeV1::try_from(envelope.clone())
        .map_err(|_| anyhow!("job input was invalid"))?;
    Ok(envelope)
}

async fn run_job(
    database_url: &str,
    arguments: JobArgs,
    prepared_submit: Option<JobEnvelopeV1>,
) -> Result<()> {
    let store = Arc::new(
        PostgresJobStore::connect(database_url)
            .await
            .map_err(job_store_error)?,
    );
    let service = JobService::new(store);
    match arguments.action {
        JobAction::Submit {
            tenant_id,
            input_file: _,
        } => {
            let envelope = prepared_submit.ok_or_else(|| anyhow!("job input was invalid"))?;
            let context = job_context(&tenant_id)?;
            let outcome = service
                .submit(&context, envelope)
                .await
                .map_err(job_service_error)?;
            let (intake, view) = match outcome {
                SubmitJobOutcome::Created(view) => ("created", view),
                SubmitJobOutcome::Replayed(view) => ("replayed", view),
            };
            print_job_submit(&view, intake);
            Ok(())
        }
        JobAction::Show { tenant_id, job_id } => {
            let context = job_context(&tenant_id)?;
            let job_id = job_identifier(job_id)?;
            let view = service
                .get(&context, &job_id)
                .await
                .map_err(job_service_error)?;
            print_job_view(view)
        }
        JobAction::Cancel {
            tenant_id,
            job_id,
            reason,
        } => {
            let context = job_context(&tenant_id)?;
            let job_id = job_identifier(job_id)?;
            let reason = CancellationReason::try_from(reason)
                .map_err(|_| anyhow!("job input was invalid"))?;
            let outcome = service
                .cancel(&context, &job_id, reason)
                .await
                .map_err(job_service_error)?;
            let (cancellation, view) = match outcome {
                CancelJobOutcome::Cancelled(view) => ("cancelled", view),
                CancelJobOutcome::AlreadyCancelled(view) => ("already_cancelled", view),
            };
            print_job_cancel(&view, cancellation);
            Ok(())
        }
    }
}

fn job_context(tenant_id: &str) -> Result<OperatorContext> {
    let tenant_id = JobTenantId::try_from(tenant_id.to_owned())
        .map_err(|_| anyhow!("job input was invalid"))?;
    Ok(OperatorContext::database_session(tenant_id))
}

fn job_identifier(job_id: String) -> Result<JobId> {
    JobId::try_from(job_id).map_err(|_| anyhow!("job input was invalid"))
}

#[allow(clippy::print_stdout)] // The local job CLI must report its stable outcome.
fn print_job_submit(view: &JobView, intake: &str) {
    println!(
        "tenant={} job={} state={} intake={intake}",
        view.tenant_id.as_str(),
        view.job_id.as_str(),
        job_state_wire(view.state),
    );
}

#[allow(clippy::print_stdout)] // The local job CLI must report its stable outcome.
fn print_job_cancel(view: &JobView, cancellation: &str) {
    println!(
        "tenant={} job={} state=cancelled cancellation={cancellation}",
        view.tenant_id.as_str(),
        view.job_id.as_str(),
    );
}

#[allow(clippy::print_stdout)] // The local job CLI must report deterministic JSON.
fn print_job_view(view: JobView) -> Result<()> {
    let output = JobQueryOutput::try_from(view)?;
    let json =
        serde_json::to_string_pretty(&output).map_err(|_| anyhow!("job operation failed"))?;
    println!("{json}");
    Ok(())
}

#[derive(Serialize)]
struct JobQueryOutput {
    schema_version: u16,
    tenant_id: String,
    job: JobOutput,
    attempts: Vec<JobAttemptOutput>,
}

#[derive(Serialize)]
struct JobOutput {
    job_id: String,
    intake_version: u16,
    contract: ne_protocol::fleet::JobContract,
    payload_sha256: Option<String>,
    required_profile: Option<ne_protocol::profile::ExecutionProfile>,
    required_operation: Option<ne_protocol::profile::WorkspaceOperation>,
    required_slots: u32,
    priority: i32,
    requested_not_before: Option<String>,
    ready_at: String,
    max_attempts: u8,
    state: JobState,
    state_reason: cp_runner_svc::job::JobStateReason,
    submitted_at: Option<String>,
    submitted_by: Option<String>,
    state_changed_at: String,
    closed_at: Option<String>,
    cancelled_by: Option<String>,
    cancellation_reason: Option<String>,
}

#[derive(Serialize)]
struct JobAttemptOutput {
    attempt_generation: u32,
    runner_id: String,
    session_id: String,
    lease_id: String,
    state: cp_runner_svc::job::JobAttemptState,
    leased_at: String,
    lease_expires_at: String,
    closed_at: Option<String>,
    terminal_result_code: Option<String>,
    cpu_milliseconds: Option<u64>,
    output_bytes: Option<u64>,
}

impl TryFrom<JobView> for JobQueryOutput {
    type Error = anyhow::Error;

    fn try_from(view: JobView) -> Result<Self> {
        let job = JobOutput {
            job_id: view.job_id.as_str().to_owned(),
            intake_version: view.intake_version,
            contract: view.contract,
            payload_sha256: view.payload_sha256.map(digest_hex),
            required_profile: view.required_profile,
            required_operation: view.required_operation,
            required_slots: view.required_slots,
            priority: view.priority,
            requested_not_before: optional_timestamp(view.requested_not_before_unix_us)?,
            ready_at: timestamp(view.ready_at_unix_us)?,
            max_attempts: view.max_attempts,
            state: view.state,
            state_reason: view.state_reason,
            submitted_at: optional_timestamp(view.submitted_at_unix_us)?,
            submitted_by: view.submitted_by,
            state_changed_at: timestamp(view.state_changed_at_unix_us)?,
            closed_at: optional_timestamp(view.closed_at_unix_us)?,
            cancelled_by: view.cancelled_by,
            cancellation_reason: view.cancellation_reason,
        };
        let attempts = view
            .attempts
            .into_iter()
            .map(JobAttemptOutput::try_from)
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            schema_version: view.schema_version,
            tenant_id: view.tenant_id.as_str().to_owned(),
            job,
            attempts,
        })
    }
}

impl TryFrom<JobAttemptView> for JobAttemptOutput {
    type Error = anyhow::Error;

    fn try_from(view: JobAttemptView) -> Result<Self> {
        Ok(Self {
            attempt_generation: view.attempt_generation,
            runner_id: view.runner_id,
            session_id: view.session_id,
            lease_id: view.lease_id,
            state: view.state,
            leased_at: timestamp(view.leased_at_unix_us)?,
            lease_expires_at: timestamp(view.lease_expires_at_unix_us)?,
            closed_at: optional_timestamp(view.closed_at_unix_us)?,
            terminal_result_code: view.terminal_result_code,
            cpu_milliseconds: view.cpu_milliseconds,
            output_bytes: view.output_bytes,
        })
    }
}

fn timestamp(unix_us: i64) -> Result<String> {
    DateTime::<Utc>::from_timestamp_micros(unix_us)
        .map(|value| value.to_rfc3339_opts(SecondsFormat::Micros, true))
        .ok_or_else(|| anyhow!("job operation failed"))
}

fn optional_timestamp(unix_us: Option<i64>) -> Result<Option<String>> {
    unix_us.map(timestamp).transpose()
}

fn digest_hex(digest: [u8; 32]) -> String {
    use std::fmt::Write as _;

    let mut output = String::with_capacity(64);
    for byte in digest {
        let _ = write!(output, "{byte:02x}");
    }
    output
}

const fn job_state_wire(state: JobState) -> &'static str {
    match state {
        JobState::Ready => "ready",
        JobState::Leased => "leased",
        JobState::Succeeded => "succeeded",
        JobState::FailedTerminal => "failed_terminal",
        JobState::DeadLetter => "dead_letter",
        JobState::Cancelled => "cancelled",
    }
}

fn job_store_error(error: JobStoreError) -> anyhow::Error {
    match error {
        JobStoreError::AuthorizationDenied => anyhow!("job operation was not authorized"),
        JobStoreError::Unavailable => anyhow!("job store was unavailable"),
        JobStoreError::Internal => anyhow!("job operation failed"),
    }
}

fn job_service_error(error: JobServiceError) -> anyhow::Error {
    match error {
        JobServiceError::InvalidInput(_) => anyhow!("job input was invalid"),
        JobServiceError::JobRetired => anyhow!("job identifier is retired"),
        JobServiceError::Conflict => anyhow!("job identifier conflicts with existing intake"),
        JobServiceError::NotFound => anyhow!("job was not found"),
        JobServiceError::NotCancellable { state } => anyhow!(
            "job is not cancellable from state {}",
            job_state_wire(state)
        ),
        JobServiceError::AuthorizationDenied => anyhow!("job operation was not authorized"),
        JobServiceError::Unavailable => anyhow!("job store was unavailable"),
        JobServiceError::Internal => anyhow!("job operation failed"),
    }
}

async fn bind_attestation(
    store: &PostgresAuthorizationStore,
    arguments: crate::config::BindAttestationArgs,
    now: i64,
) -> Result<()> {
    let policy = read_policy(&arguments.policy_file)?;
    let nonce = Nonce::new(read_input(&arguments.nonce_file)?)
        .ok_or_else(|| anyhow!("attestation bind nonce was invalid"))?;
    let evidence = strict_evidence(&read_input(&arguments.evidence_file)?)?;
    let identity = verify_runner_evidence(&policy, &evidence, &nonce, now)
        .map_err(|_| anyhow!("attestation bind evidence was denied"))?;
    let digest = policy_digest(&policy)?;
    let fingerprint = validated_runner_certificate_fingerprint(
        &arguments.certificate_file,
        &arguments.runner_ca_file,
    )?;
    let expires_at = replay_expires_at(evidence.issued_at, policy.freshness_seconds);
    let runner_id = arguments.runner_id.clone();
    reported(
        store
            .bind_verified_attestation(
                &tenant(&arguments.tenant_id)?,
                &runner(&arguments.runner_id)?,
                fingerprint,
                &digest,
                &identity,
                nonce.as_bytes(),
                expires_at,
                now,
            )
            .await
            .map_err(bind_error),
        &runner_id,
        "attestation_bound",
    )
}

fn bind_error(error: BindAttestationError) -> anyhow::Error {
    match error {
        BindAttestationError::Replay => anyhow!("attestation bind evidence was replayed"),
        BindAttestationError::Authorization(error) => store_error(error),
    }
}

async fn enroll(
    store: &PostgresAuthorizationStore,
    arguments: crate::config::EnrollArgs,
    now: i64,
) -> Result<()> {
    let policy = read_policy(&arguments.policy_file)?;
    let nonce = Nonce::new(read_input(&arguments.nonce_file)?)
        .ok_or_else(|| anyhow!("enrollment nonce was invalid"))?;
    let evidence = strict_evidence(&read_input(&arguments.evidence_file)?)?;
    let identity = verify_runner_evidence(&policy, &evidence, &nonce, now)
        .map_err(|_| anyhow!("enrollment evidence was denied"))?;
    let fingerprint = validated_runner_certificate_fingerprint(
        &arguments.certificate_file,
        &arguments.runner_ca_file,
    )?;
    let runner_id = arguments.runner_id.clone();
    reported(
        store
            .enroll_verified_runner(
                &tenant(&arguments.tenant_id)?,
                &runner(&arguments.runner_id)?,
                fingerprint,
                &policy_digest(&policy)?,
                &identity,
                now,
            )
            .await
            .map_err(store_error),
        &runner_id,
        "active",
    )
}

#[allow(clippy::print_stdout)] // The local administrative CLI must report its stable outcome.
fn reported(result: Result<()>, identifier: &str, state: &str) -> Result<()> {
    result?;
    println!("{}", stable_success_output(identifier, state));
    Ok(())
}

fn stable_success_output(identifier: &str, state: &str) -> String {
    format!("{identifier} {state}")
}

fn stable_runner_success_output(tenant_id: &str, runner_id: &str, action: &str) -> String {
    format!("tenant={tenant_id} runner={runner_id} action={action}")
}

#[allow(clippy::print_stdout)] // The local administrative CLI must report its stable outcome.
fn reported_runner(
    result: Result<()>,
    tenant_id: &str,
    runner_id: &str,
    action: &str,
) -> Result<()> {
    result?;
    println!(
        "{}",
        stable_runner_success_output(tenant_id, runner_id, action)
    );
    Ok(())
}

fn certificate_success_identifier(fingerprint: &CertificateFingerprint) -> String {
    let bytes = fingerprint.as_bytes();
    format!(
        "certificate:{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3]
    )
}

fn read_policy(path: &Path) -> Result<SealingPolicy> {
    serde_json::from_slice(&read_input(path)?).map_err(|_| anyhow!("enrollment policy was invalid"))
}

fn read_input(path: &Path) -> Result<Vec<u8>> {
    std::fs::read(path).map_err(|_| anyhow!("administrative input file was unavailable"))
}

/// Strict, duplicate-rejecting evidence at the administrative boundary.
///
/// The dependency evidence type is intentionally not deserialized directly.
/// In particular, `serde_json::Value` would collapse a repeated object key
/// before validation could reject it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StrictEvidenceWire {
    provider_type: ProviderType,
    workspace_id: String,
    measurement: Measurement,
    #[serde(deserialize_with = "decode_base64")]
    nonce: Vec<u8>,
    issued_at: i64,
    #[serde(deserialize_with = "decode_base64")]
    report_data: Vec<u8>,
    proof: StrictProofWire,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum StrictProofWire {
    Software {
        #[serde(deserialize_with = "decode_base64")]
        signature: Vec<u8>,
        #[serde(deserialize_with = "decode_base64")]
        signer_pubkey: Vec<u8>,
    },
    SevSnp {
        #[serde(deserialize_with = "decode_base64")]
        report: Vec<u8>,
        #[serde(deserialize_with = "decode_base64")]
        vcek_cert_chain: Vec<u8>,
    },
    SevSnpAzure {
        #[serde(deserialize_with = "decode_base64")]
        report: Vec<u8>,
        #[serde(deserialize_with = "decode_base64")]
        vcek_cert_chain: Vec<u8>,
        #[serde(deserialize_with = "decode_base64")]
        var_data: Vec<u8>,
        #[serde(deserialize_with = "decode_base64")]
        ak_pub_tpm2b: Vec<u8>,
        #[serde(deserialize_with = "decode_base64")]
        quote_msg: Vec<u8>,
        #[serde(deserialize_with = "decode_base64")]
        quote_sig: Vec<u8>,
    },
}

fn decode_base64<'de, D>(deserializer: D) -> std::result::Result<Vec<u8>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let encoded = String::deserialize(deserializer)?;
    base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(serde::de::Error::custom)
}

impl StrictEvidenceWire {
    fn into_evidence(self) -> Result<Evidence> {
        let proof = match self.proof {
            StrictProofWire::Software {
                signature,
                signer_pubkey,
            } => cp_attestation::Proof::Software {
                signature: signature
                    .try_into()
                    .map_err(|_| anyhow!("enrollment evidence was invalid"))?,
                signer_pubkey: signer_pubkey
                    .try_into()
                    .map_err(|_| anyhow!("enrollment evidence was invalid"))?,
            },
            StrictProofWire::SevSnp {
                report,
                vcek_cert_chain,
            } => cp_attestation::Proof::SevSnp {
                report,
                vcek_cert_chain,
            },
            StrictProofWire::SevSnpAzure {
                report,
                vcek_cert_chain,
                var_data,
                ak_pub_tpm2b,
                quote_msg,
                quote_sig,
            } => cp_attestation::Proof::SevSnpAzure {
                report,
                vcek_cert_chain,
                var_data,
                ak_pub_tpm2b,
                quote_msg,
                quote_sig,
            },
        };
        Ok(Evidence {
            provider_type: self.provider_type,
            workspace_id: self.workspace_id,
            measurement: self.measurement,
            nonce: self.nonce,
            issued_at: self.issued_at,
            report_data: self.report_data,
            proof,
        })
    }
}

/// Parse untrusted evidence before invoking the verifier.
fn strict_evidence(bytes: &[u8]) -> Result<Evidence> {
    let evidence = serde_json::from_slice::<StrictEvidenceWire>(bytes)
        .map_err(|_| anyhow!("enrollment evidence was invalid"))?
        .into_evidence()?;
    let compatible = matches!(
        (&evidence.provider_type, &evidence.proof),
        (
            ProviderType::Software,
            cp_attestation::Proof::Software { .. }
        ) | (
            ProviderType::SevSnp,
            cp_attestation::Proof::SevSnp { .. } | cp_attestation::Proof::SevSnpAzure { .. }
        )
    );
    if compatible {
        Ok(evidence)
    } else {
        bail!("enrollment evidence was invalid")
    }
}

/// Former Value-first parser retained only to prove the duplicate-key RED.
#[cfg(test)]
/// Parse the untrusted enrollment-evidence wire format with exact object
/// fields before converting it to the permissive dependency type.
///
/// `ne-attestation` owns proof verification, but its serde derives accept
/// unknown JSON keys. The administrative boundary must reject misspelled
/// security inputs rather than silently omit them.
fn value_first_parser_for_red_test(bytes: &[u8]) -> Result<Evidence> {
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| anyhow!("enrollment evidence was invalid"))?;
    let envelope = value
        .as_object()
        .ok_or_else(|| anyhow!("enrollment evidence was invalid"))?;
    exact_fields(
        envelope,
        &[
            "provider_type",
            "workspace_id",
            "measurement",
            "nonce",
            "issued_at",
            "report_data",
            "proof",
        ],
    )?;
    let proof = envelope
        .get("proof")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| anyhow!("enrollment evidence was invalid"))?;
    let kind = proof
        .get("kind")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| anyhow!("enrollment evidence was invalid"))?;
    match kind {
        "software" => exact_fields(proof, &["kind", "signature", "signer_pubkey"])?,
        "sev_snp" => exact_fields(proof, &["kind", "report", "vcek_cert_chain"])?,
        "sev_snp_azure" => exact_fields(
            proof,
            &[
                "kind",
                "report",
                "vcek_cert_chain",
                "var_data",
                "ak_pub_tpm2b",
                "quote_msg",
                "quote_sig",
            ],
        )?,
        _ => bail!("enrollment evidence was invalid"),
    }
    let evidence: Evidence =
        serde_json::from_value(value).map_err(|_| anyhow!("enrollment evidence was invalid"))?;
    let compatible = matches!(
        (&evidence.provider_type, &evidence.proof),
        (
            ProviderType::Software,
            cp_attestation::Proof::Software { .. }
        ) | (
            ProviderType::SevSnp,
            cp_attestation::Proof::SevSnp { .. } | cp_attestation::Proof::SevSnpAzure { .. }
        )
    );
    if compatible {
        Ok(evidence)
    } else {
        bail!("enrollment evidence was invalid")
    }
}

#[cfg(test)]
fn exact_fields(
    object: &serde_json::Map<String, serde_json::Value>,
    expected: &[&str],
) -> Result<()> {
    if object.len() != expected.len()
        || expected.iter().any(|field| !object.contains_key(*field))
        || object
            .keys()
            .any(|field| !expected.contains(&field.as_str()))
    {
        bail!("enrollment evidence was invalid");
    }
    Ok(())
}

fn policy_digest(policy: &SealingPolicy) -> Result<[u8; 32]> {
    cp_attestation::validate_sealing_policy(policy)
        .map_err(|_| anyhow!("enrollment policy was invalid"))?;
    let context = BindingContext::new(POLICY_HASH_SNAPSHOT, POLICY_HASH_MANIFEST, policy)
        .map_err(|_| anyhow!("enrollment policy was invalid"))?;
    policy_sha256(&context).map_err(|_| anyhow!("enrollment policy was invalid"))
}

fn parse_provider(value: &str) -> Result<ProviderType> {
    match value {
        "software" => Ok(ProviderType::Software),
        "sev-snp" => Ok(ProviderType::SevSnp),
        _ => bail!("attestation provider was invalid"),
    }
}

fn parse_digest(value: &str) -> Result<[u8; 32]> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        bail!("identity digest was invalid");
    }
    let mut digest = [0_u8; 32];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        let pair = std::str::from_utf8(pair).map_err(|_| anyhow!("identity digest was invalid"))?;
        digest[index] =
            u8::from_str_radix(pair, 16).map_err(|_| anyhow!("identity digest was invalid"))?;
    }
    Ok(digest)
}

fn unix_now() -> Result<i64> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| anyhow!("system clock was invalid"))?
        .as_secs();
    i64::try_from(seconds).map_err(|_| anyhow!("system clock was invalid"))
}

fn tenant(value: &str) -> Result<TenantId> {
    TenantId::new(value).map_err(store_error)
}
fn runner(value: &str) -> Result<RunnerId> {
    RunnerId::new(value).map_err(store_error)
}
fn grant(value: &str) -> Result<GrantId> {
    GrantId::new(value).map_err(store_error)
}
fn snapshot(value: &str) -> Result<SnapshotId> {
    SnapshotId::new(value).map_err(store_error)
}
fn workspace(value: &str) -> Result<WorkspaceId> {
    WorkspaceId::new(value).map_err(store_error)
}

fn store_error(error: cp_api::authorization::AuthorizationError) -> anyhow::Error {
    match error {
        cp_api::authorization::AuthorizationError::InvalidInput => {
            anyhow!("administrative input was invalid")
        }
        cp_api::authorization::AuthorizationError::Unavailable => {
            anyhow!("authorization store was unavailable")
        }
        _ => anyhow!("administrative lifecycle transition was not authorized"),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use base64::Engine as _;
    use cp_attestation::{
        Evidence, EvidenceRequest, Measurement, Nonce, Proof, ProviderType, SealingPolicy,
        SealingTrustAnchor, verify_runner_evidence,
    };
    use ed25519_dalek::SigningKey;
    use ne_attestation::{AttestationProvider, SoftwareProvider};
    use p384::ecdsa::signature::RandomizedSigner as _;
    use p384::ecdsa::{Signature as P384Signature, SigningKey as P384SigningKey};
    use p384::pkcs8::DecodePrivateKey as _;
    use rand::rngs::OsRng;
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair,
        KeyUsagePurpose, PKCS_ECDSA_P384_SHA384,
    };
    use rsa::signature::SignatureEncoding as _;
    use rsa::traits::PublicKeyParts as _;
    use serde_json::Value;
    use sha2::{Digest as _, Sha256, Sha512};
    use sqlx::PgPool;
    use tempfile::TempDir;

    const ISSUED_AT: i64 = 1_700_000_000;

    fn evidence(kind: &str) -> Value {
        let proof = match kind {
            "software" => Proof::Software {
                signature: [0x11; 64],
                signer_pubkey: [0x12; 32],
            },
            "sev_snp" => Proof::SevSnp {
                report: vec![0x13; 1_184],
                vcek_cert_chain: vec![0x14; 64],
            },
            "sev_snp_azure" => Proof::SevSnpAzure {
                report: vec![0x15; 1_184],
                vcek_cert_chain: vec![0x16; 64],
                var_data: vec![0x17; 16],
                ak_pub_tpm2b: vec![0x18; 16],
                quote_msg: vec![0x19; 16],
                quote_sig: vec![0x1a; 256],
            },
            _ => return Value::Null,
        };
        let provider_type = if kind == "software" {
            ProviderType::Software
        } else {
            ProviderType::SevSnp
        };
        serde_json::to_value(Evidence {
            provider_type,
            workspace_id: "workspace-evidence".to_owned(),
            measurement: Measurement([0x21; 32]),
            nonce: vec![0x22; 32],
            issued_at: 1_700_000_000,
            report_data: vec![0x23; 64],
            proof,
        })
        .unwrap()
    }

    fn request(nonce_byte: u8) -> EvidenceRequest {
        EvidenceRequest {
            workspace_id: "workspace-evidence".to_owned(),
            measurement: Measurement([0x21; 32]),
            nonce: Nonce::new(vec![nonce_byte; 32]).unwrap(),
        }
    }

    fn software_policy(key: &SigningKey) -> SealingPolicy {
        SealingPolicy {
            accept_provider_types: vec![ProviderType::Software],
            freshness_seconds: 300,
            trust_anchor: SealingTrustAnchor::Software {
                expected_signer: key.verifying_key().to_bytes(),
            },
            expected_measurement: None,
        }
    }

    struct SyntheticSnpChain {
        vcek_signing_key: P384SigningKey,
        vcek_chain: Vec<u8>,
        ark_der: Vec<u8>,
    }

    fn synthetic_snp_chain() -> SyntheticSnpChain {
        let root_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let mut root_params = CertificateParams::new(vec!["ne-test-ark".to_owned()]).unwrap();
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let root = root_params.self_signed(&root_key).unwrap();
        let intermediate_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let mut intermediate_params =
            CertificateParams::new(vec!["ne-test-ask".to_owned()]).unwrap();
        intermediate_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let intermediate = intermediate_params
            .signed_by(&intermediate_key, &root, &root_key)
            .unwrap();
        let vcek_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let vcek = CertificateParams::new(vec!["ne-test-vcek".to_owned()])
            .unwrap()
            .signed_by(&vcek_key, &intermediate, &intermediate_key)
            .unwrap();
        SyntheticSnpChain {
            vcek_signing_key: P384SigningKey::from_pkcs8_der(&vcek_key.serialize_der()).unwrap(),
            vcek_chain: [vcek.der().as_ref(), intermediate.der().as_ref()].concat(),
            ark_der: root.der().to_vec(),
        }
    }

    fn snp_policy(chain: &SyntheticSnpChain) -> SealingPolicy {
        SealingPolicy {
            accept_provider_types: vec![ProviderType::SevSnp],
            freshness_seconds: 300,
            trust_anchor: SealingTrustAnchor::SevSnp {
                amd_product_root_der: chain.ark_der.clone(),
                expected_host_cvm_meas: None,
                min_tcb: 0,
                guest_policy: 0,
            },
            expected_measurement: None,
        }
    }

    fn sign_snp_report(report: &mut [u8], key: &P384SigningKey) {
        let signature: P384Signature = key.sign_with_rng(
            &mut OsRng,
            ne_attestation::snp_report::signed_bytes(report).unwrap(),
        );
        let bytes = signature.to_bytes();
        let (r, s) = bytes.split_at(48);
        let mut amd_signature = [0u8; 512];
        let mut field = [0u8; 72];
        field[24..].copy_from_slice(r);
        field.reverse();
        amd_signature[..72].copy_from_slice(&field);
        field = [0u8; 72];
        field[24..].copy_from_slice(s);
        field.reverse();
        amd_signature[72..144].copy_from_slice(&field);
        report[ne_attestation::snp_report::SIGNED_LEN..].copy_from_slice(&amd_signature);
    }

    fn direct_snp_evidence(chain: &SyntheticSnpChain, nonce: Nonce) -> Evidence {
        let request = request(nonce.as_bytes()[0]);
        let report_data =
            ne_attestation::canonical_report_data(ProviderType::SevSnp, &request, ISSUED_AT);
        let mut report = vec![0u8; ne_attestation::snp_report::REPORT_SIZE];
        report[0x50..0x90].copy_from_slice(&Sha512::digest(&report_data));
        report[0x140..0x160].copy_from_slice(&[0x25; 32]);
        report[0x1A0..0x1E0].copy_from_slice(&[0x26; 64]);
        sign_snp_report(&mut report, &chain.vcek_signing_key);
        Evidence {
            provider_type: ProviderType::SevSnp,
            workspace_id: request.workspace_id,
            measurement: request.measurement,
            nonce: nonce.as_bytes().to_vec(),
            issued_at: ISSUED_AT,
            report_data,
            proof: Proof::SevSnp {
                report,
                vcek_cert_chain: chain.vcek_chain.clone(),
            },
        }
    }

    fn azure_snp_evidence(chain: &SyntheticSnpChain, nonce: Nonce) -> Evidence {
        let ak = rsa::RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
        let public = ak.to_public_key();
        let modulus: [u8; 256] = public.n().to_bytes_be().try_into().unwrap();
        let var_data = format!(
            r#"{{"keys":[{{"kid":"HCLAkPub","kty":"RSA","e":"AQAB","n":"{}"}}]}}"#,
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(modulus),
        )
        .into_bytes();
        let request = request(nonce.as_bytes()[0]);
        let report_data =
            ne_attestation::canonical_report_data(ProviderType::SevSnp, &request, ISSUED_AT);
        let mut report = vec![0u8; ne_attestation::snp_report::REPORT_SIZE];
        report[0x50..0x70].copy_from_slice(&Sha256::digest(&var_data));
        report[0x140..0x160].copy_from_slice(&[0x27; 32]);
        report[0x1A0..0x1E0].copy_from_slice(&[0x28; 64]);
        sign_snp_report(&mut report, &chain.vcek_signing_key);
        let mut quote_msg = Vec::new();
        quote_msg.extend_from_slice(&0xFF54_4347u32.to_be_bytes());
        quote_msg.extend_from_slice(&0x8018u16.to_be_bytes());
        quote_msg.extend_from_slice(&34u16.to_be_bytes());
        quote_msg.extend_from_slice(&[0u8; 34]);
        quote_msg.extend_from_slice(&32u16.to_be_bytes());
        quote_msg.extend_from_slice(&Sha256::digest(&report_data));
        let quote_sig = rsa::pkcs1v15::SigningKey::<Sha256>::new(ak)
            .sign_with_rng(&mut rand::thread_rng(), &quote_msg)
            .to_bytes()
            .to_vec();
        let mut tpm_public = Vec::new();
        tpm_public.extend_from_slice(&0x0001u16.to_be_bytes());
        tpm_public.extend_from_slice(&0x000Bu16.to_be_bytes());
        tpm_public.extend_from_slice(&0x0005_0472u32.to_be_bytes());
        tpm_public.extend_from_slice(&0u16.to_be_bytes());
        tpm_public.extend_from_slice(&0x0010u16.to_be_bytes());
        tpm_public.extend_from_slice(&0x0014u16.to_be_bytes());
        tpm_public.extend_from_slice(&0x000Bu16.to_be_bytes());
        tpm_public.extend_from_slice(&2048u16.to_be_bytes());
        tpm_public.extend_from_slice(&0u32.to_be_bytes());
        tpm_public.extend_from_slice(&256u16.to_be_bytes());
        tpm_public.extend_from_slice(&modulus);
        let mut ak_pub_tpm2b = u16::try_from(tpm_public.len())
            .unwrap()
            .to_be_bytes()
            .to_vec();
        ak_pub_tpm2b.extend_from_slice(&tpm_public);
        Evidence {
            provider_type: ProviderType::SevSnp,
            workspace_id: request.workspace_id,
            measurement: request.measurement,
            nonce: nonce.as_bytes().to_vec(),
            issued_at: ISSUED_AT,
            report_data,
            proof: Proof::SevSnpAzure {
                report,
                vcek_cert_chain: chain.vcek_chain.clone(),
                var_data,
                ak_pub_tpm2b,
                quote_msg,
                quote_sig,
            },
        }
    }

    enum EnrollmentBoundary {
        NonceMismatch,
        StaleEvidence,
        InvalidTenantId,
        MissingPolicyFile,
        MalformedPolicy,
        MalformedEvidence,
        MalformedNonce,
        MalformedCertificate,
    }

    struct EnrollmentBoundaryCase {
        _directory: TempDir,
        arguments: crate::config::EnrollArgs,
        forbidden: Vec<String>,
    }

    fn lazy_store() -> cp_postgres::PostgresAuthorizationStore {
        cp_postgres::PostgresAuthorizationStore::new(
            PgPool::connect_lazy("postgresql://127.0.0.1:1/not-used").unwrap(),
        )
    }

    fn enrollment_boundary_case(boundary: EnrollmentBoundary) -> EnrollmentBoundaryCase {
        let directory = TempDir::new().unwrap();
        let policy_file = directory.path().join("policy-secret.json");
        let evidence_file = directory.path().join("evidence-secret.json");
        let nonce_file = directory.path().join("nonce-secret.bin");
        let certificate_file = directory.path().join("certificate-secret.pem");
        let runner_ca_file = directory.path().join("runner-ca-secret.pem");
        let signing_key = SigningKey::from_bytes(&[0x41; 32]);
        let request = request(0x42);
        let evidence = SoftwareProvider::new(signing_key.clone())
            .generate(&request, ISSUED_AT)
            .unwrap();
        std::fs::write(
            &policy_file,
            serde_json::to_vec(&software_policy(&signing_key)).unwrap(),
        )
        .unwrap();
        std::fs::write(&evidence_file, serde_json::to_vec(&evidence).unwrap()).unwrap();
        std::fs::write(&nonce_file, request.nonce.as_bytes()).unwrap();

        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_key = KeyPair::generate().unwrap();
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let mut leaf_params =
            CertificateParams::new(vec!["runner.example.test".to_owned()]).unwrap();
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let leaf_key = KeyPair::generate().unwrap();
        let leaf = leaf_params.signed_by(&leaf_key, &ca, &ca_key).unwrap();
        std::fs::write(&certificate_file, leaf.pem()).unwrap();
        std::fs::write(&runner_ca_file, ca.pem()).unwrap();

        let mut arguments = crate::config::EnrollArgs {
            tenant_id: "tenant-boundary".to_owned(),
            runner_id: "runner-boundary".to_owned(),
            certificate_file,
            runner_ca_file,
            policy_file,
            evidence_file,
            nonce_file,
        };
        match boundary {
            EnrollmentBoundary::NonceMismatch => {
                std::fs::write(&arguments.nonce_file, [0x43; 32]).unwrap();
            }
            EnrollmentBoundary::StaleEvidence => {}
            EnrollmentBoundary::InvalidTenantId => {
                arguments.tenant_id = "tenant with spaces".to_owned();
            }
            EnrollmentBoundary::MissingPolicyFile => {
                arguments.policy_file = directory.path().join("missing-policy-secret.json");
            }
            EnrollmentBoundary::MalformedPolicy => {
                std::fs::write(&arguments.policy_file, b"{").unwrap();
            }
            EnrollmentBoundary::MalformedEvidence => {
                std::fs::write(&arguments.evidence_file, b"{").unwrap();
            }
            EnrollmentBoundary::MalformedNonce => {
                std::fs::write(&arguments.nonce_file, [0x42; 15]).unwrap();
            }
            EnrollmentBoundary::MalformedCertificate => {
                std::fs::write(&arguments.certificate_file, b"not a certificate").unwrap();
            }
        }
        let forbidden = vec![directory.path().display().to_string(), "AAAA".to_owned()];
        EnrollmentBoundaryCase {
            _directory: directory,
            arguments,
            forbidden,
        }
    }

    fn assert_boundary_error(error: anyhow::Error, expected: &str, forbidden: &[String]) {
        assert_eq!(error.to_string(), expected);
        let rendered = format!("{error:?}");
        for value in forbidden {
            assert!(!rendered.contains(value), "error leaked input material");
        }
    }

    fn render_object_with_duplicate(
        object: &serde_json::Map<String, Value>,
        duplicate: Option<&str>,
    ) -> String {
        let mut fields = Vec::new();
        for (key, value) in object {
            let field = format!("{}:{}", serde_json::to_string(key).unwrap(), value);
            fields.push(field.clone());
            if duplicate.is_some_and(|duplicate| duplicate == key) {
                fields.push(field);
            }
        }
        format!("{{{}}}", fields.join(","))
    }

    fn duplicate_wire(
        kind: &str,
        envelope_field: Option<&str>,
        proof_field: Option<&str>,
    ) -> Vec<u8> {
        let wire = evidence(kind);
        let envelope = wire.as_object().unwrap();
        let proof = envelope.get("proof").and_then(Value::as_object).unwrap();
        let proof_json = render_object_with_duplicate(proof, proof_field);
        let mut fields = Vec::new();
        for (key, value) in envelope {
            let encoded = if key == "proof" {
                proof_json.clone()
            } else {
                value.to_string()
            };
            let field = format!("{}:{encoded}", serde_json::to_string(key).unwrap());
            fields.push(field.clone());
            if envelope_field.is_some_and(|duplicate| duplicate == key) {
                fields.push(field);
            }
        }
        format!("{{{}}}", fields.join(",")).into_bytes()
    }

    #[test]
    fn strict_evidence_rejects_unknown_fields_at_each_boundary_independently() {
        let mut envelope = evidence("software");
        envelope["unexpected_envelope"] = Value::Bool(true);
        assert!(super::strict_evidence(&serde_json::to_vec(&envelope).unwrap()).is_err());
        for (kind, field) in [
            ("software", "signatre"),
            ("sev_snp", "vcek_cert_chaine"),
            ("sev_snp_azure", "quote_sgi"),
        ] {
            let mut value = evidence(kind);
            value["proof"][field] = Value::Bool(true);
            assert!(
                super::strict_evidence(&serde_json::to_vec(&value).unwrap()).is_err(),
                "strict parser accepted unknown fields for {kind}"
            );
        }
    }

    #[test]
    fn strict_evidence_rejects_a_provider_proof_mismatch() {
        let mut value = evidence("software");
        value["provider_type"] = serde_json::json!("sev_snp");
        assert!(super::strict_evidence(&serde_json::to_vec(&value).unwrap()).is_err());
    }

    /// `serde_json::Value` accepts repeated keys by keeping only the last
    /// value. The boundary must reject the raw duplicate before that collapse.
    #[test]
    fn strict_evidence_rejects_every_duplicate_envelope_and_proof_field() {
        let envelope_fields = [
            "provider_type",
            "workspace_id",
            "measurement",
            "nonce",
            "issued_at",
            "report_data",
            "proof",
        ];
        for kind in ["software", "sev_snp", "sev_snp_azure"] {
            for field in envelope_fields {
                assert!(
                    super::strict_evidence(&duplicate_wire(kind, Some(field), None)).is_err(),
                    "accepted duplicate envelope {field} for {kind}"
                );
            }
            let proof = evidence(kind);
            for field in proof["proof"].as_object().unwrap().keys() {
                assert!(
                    super::strict_evidence(&duplicate_wire(kind, None, Some(field))).is_err(),
                    "accepted duplicate proof {field} for {kind}"
                );
            }
        }
    }

    /// Characterizes the former implementation so this test demonstrates why
    /// the production boundary cannot deserialize through `Value` first.
    #[test]
    fn value_first_parser_would_collapse_a_duplicate_security_field() {
        assert!(
            super::value_first_parser_for_red_test(&duplicate_wire(
                "software",
                Some("provider_type"),
                None,
            ))
            .is_ok()
        );
    }

    #[test]
    fn strict_evidence_preserves_every_supported_proof_shape() {
        for kind in ["software", "sev_snp", "sev_snp_azure"] {
            let wire = serde_json::to_vec(&evidence(kind)).unwrap();
            assert!(super::strict_evidence(&wire).is_ok(), "{kind}");
        }
    }

    /// The strict JSON boundary accepts every evidence form only when the
    /// resulting trusted value still verifies against its real policy.
    #[test]
    fn strict_evidence_preserves_real_verifiable_supported_forms() {
        let software_key = SigningKey::from_bytes(&[0x31; 32]);
        let software_request = request(0x32);
        let software = SoftwareProvider::new(software_key.clone())
            .generate(&software_request, ISSUED_AT)
            .unwrap();
        let parsed = super::strict_evidence(&serde_json::to_vec(&software).unwrap()).unwrap();
        assert!(
            verify_runner_evidence(
                &software_policy(&software_key),
                &parsed,
                &software_request.nonce,
                ISSUED_AT,
            )
            .is_ok()
        );

        let chain = synthetic_snp_chain();
        let direct_nonce = Nonce::new(vec![0x33; 32]).unwrap();
        let direct = direct_snp_evidence(&chain, direct_nonce.clone());
        let parsed = super::strict_evidence(&serde_json::to_vec(&direct).unwrap()).unwrap();
        assert!(
            verify_runner_evidence(&snp_policy(&chain), &parsed, &direct_nonce, ISSUED_AT).is_ok()
        );

        let azure_nonce = Nonce::new(vec![0x34; 32]).unwrap();
        let azure = azure_snp_evidence(&chain, azure_nonce.clone());
        let parsed = super::strict_evidence(&serde_json::to_vec(&azure).unwrap()).unwrap();
        assert!(
            verify_runner_evidence(&snp_policy(&chain), &parsed, &azure_nonce, ISSUED_AT).is_ok()
        );
    }

    #[test]
    fn identity_selector_requires_lowercase_hex() {
        assert!(super::parse_digest(&"ab".repeat(32)).is_ok());
        assert!(super::parse_digest(&"AB".repeat(32)).is_err());
        assert!(super::parse_digest("not-a-digest").is_err());
    }

    #[test]
    fn administrative_success_output_is_stable_and_secret_free() {
        let output = super::stable_success_output("runner-example", "active");
        assert_eq!(output, "runner-example active");
        assert!(!output.contains("fingerprint"));
        assert!(!output.contains("nonce"));
        assert!(!output.contains("token"));

        let drain =
            super::stable_runner_success_output("tenant-example", "runner-example", "drain");
        assert_eq!(
            drain,
            "tenant=tenant-example runner=runner-example action=drain"
        );
        for forbidden in ["certificate", "postgres", "database", "pem"] {
            assert!(!drain.contains(forbidden), "{drain}");
        }
    }

    #[test]
    fn certificate_success_identifier_is_stable_without_full_fingerprint() {
        let identifier = super::certificate_success_identifier(
            &cp_api::authorization::CertificateFingerprint::new([0xab; 32]),
        );
        assert_eq!(identifier, "certificate:abababab");
        assert!(!identifier.contains(&"ab".repeat(32)));
    }

    #[tokio::test]
    async fn enroll_rejects_nonce_mismatch_and_stale_evidence_before_store_access() {
        let mismatch = enrollment_boundary_case(EnrollmentBoundary::NonceMismatch);
        assert_boundary_error(
            super::enroll(&lazy_store(), mismatch.arguments, ISSUED_AT)
                .await
                .unwrap_err(),
            "enrollment evidence was denied",
            &mismatch.forbidden,
        );
        let stale = enrollment_boundary_case(EnrollmentBoundary::StaleEvidence);
        assert_boundary_error(
            super::enroll(&lazy_store(), stale.arguments, ISSUED_AT + 301)
                .await
                .unwrap_err(),
            "enrollment evidence was denied",
            &stale.forbidden,
        );
    }

    #[tokio::test]
    async fn enroll_rejects_invalid_ids_and_missing_or_malformed_files_with_safe_errors() {
        for (boundary, expected) in [
            (
                EnrollmentBoundary::InvalidTenantId,
                "administrative input was invalid",
            ),
            (
                EnrollmentBoundary::MissingPolicyFile,
                "administrative input file was unavailable",
            ),
            (
                EnrollmentBoundary::MalformedPolicy,
                "enrollment policy was invalid",
            ),
            (
                EnrollmentBoundary::MalformedEvidence,
                "enrollment evidence was invalid",
            ),
            (
                EnrollmentBoundary::MalformedNonce,
                "enrollment nonce was invalid",
            ),
            (
                EnrollmentBoundary::MalformedCertificate,
                "TLS configuration was invalid",
            ),
        ] {
            let case = enrollment_boundary_case(boundary);
            assert_boundary_error(
                super::enroll(&lazy_store(), case.arguments, ISSUED_AT)
                    .await
                    .unwrap_err(),
                expected,
                &case.forbidden,
            );
        }
    }

    #[test]
    fn job_failures_have_stable_operator_messages() {
        use cp_runner_svc::job::{JobInputError, JobServiceError, JobState, JobStoreError};

        for (error, expected) in [
            (
                JobServiceError::InvalidInput(JobInputError::InvalidJobId),
                "job input was invalid",
            ),
            (JobServiceError::JobRetired, "job identifier is retired"),
            (
                JobServiceError::Conflict,
                "job identifier conflicts with existing intake",
            ),
            (JobServiceError::NotFound, "job was not found"),
            (
                JobServiceError::NotCancellable {
                    state: JobState::Leased,
                },
                "job is not cancellable from state leased",
            ),
            (
                JobServiceError::AuthorizationDenied,
                "job operation was not authorized",
            ),
            (JobServiceError::Unavailable, "job store was unavailable"),
            (JobServiceError::Internal, "job operation failed"),
        ] {
            assert_eq!(super::job_service_error(error).to_string(), expected);
        }

        for (error, expected) in [
            (
                JobStoreError::AuthorizationDenied,
                "job operation was not authorized",
            ),
            (JobStoreError::Unavailable, "job store was unavailable"),
            (JobStoreError::Internal, "job operation failed"),
        ] {
            assert_eq!(super::job_store_error(error).to_string(), expected);
        }
    }
}
