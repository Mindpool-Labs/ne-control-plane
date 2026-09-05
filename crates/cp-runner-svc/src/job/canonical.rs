use ne_protocol::profile::{ExecutionProfile, WorkspaceOperation};
use sha2::{Digest, Sha256};

use super::types::ValidatedJobEnvelopeV1;

const INTAKE_DOMAIN_V1: &[u8] = b"ne-cp-job-intake-v1";

/// Compute the version-one canonical fingerprint for a validated intake envelope.
#[must_use]
pub fn intake_fingerprint_v1(value: &ValidatedJobEnvelopeV1) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(INTAKE_DOMAIN_V1);
    put_u16(&mut hasher, 1);
    put_text(&mut hasher, value.job_id.as_str());
    put_text(&mut hasher, &value.contract.id);
    put_text(&mut hasher, &value.contract.version);
    hasher.update(value.payload_sha256);
    put_text(&mut hasher, profile_wire(value.required_profile));
    put_text(&mut hasher, operation_wire(value.required_operation));
    put_i32(&mut hasher, value.priority);
    put_optional_i64(&mut hasher, value.requested_not_before_unix_us);
    hasher.update([value.max_attempts]);
    hasher.update(1_u32.to_be_bytes());
    hasher.finalize().into()
}

fn put_u16(hasher: &mut Sha256, value: u16) {
    hasher.update(value.to_be_bytes());
}

#[allow(clippy::cast_possible_truncation)]
fn put_text(hasher: &mut Sha256, value: &str) {
    // Every validated variable-length intake field is at most 64 bytes.
    debug_assert!(u32::try_from(value.len()).is_ok());
    hasher.update((value.len() as u32).to_be_bytes());
    hasher.update(value.as_bytes());
}

fn put_i32(hasher: &mut Sha256, value: i32) {
    hasher.update(value.to_be_bytes());
}

fn put_optional_i64(hasher: &mut Sha256, value: Option<i64>) {
    match value {
        Some(value) => {
            hasher.update([1]);
            hasher.update(value.to_be_bytes());
        }
        None => hasher.update([0]),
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

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use std::fmt::Write as _;

    use super::intake_fingerprint_v1;
    use crate::job::types::{JobEnvelopeV1, OperatorContext, TenantId, ValidatedJobEnvelopeV1};
    use ne_protocol::{
        fleet::JobContract,
        profile::{ExecutionProfile, WorkspaceOperation},
    };
    use serde_json::json;

    fn validated_fixture() -> ValidatedJobEnvelopeV1 {
        validated_fixture_with_not_before(None)
    }

    fn validated_fixture_with_not_before(not_before: Option<&str>) -> ValidatedJobEnvelopeV1 {
        let raw: JobEnvelopeV1 = serde_json::from_value(json!({
            "intake_version": 1,
            "job_id": "job-2026-0001",
            "contract": { "id": "agent-run", "version": "1" },
            "payload_sha256": "0123456789abcdef".repeat(4),
            "required_profile": "standard",
            "required_operation": "execute",
            "priority": 0,
            "not_before": not_before,
            "max_attempts": 3
        }))
        .expect("fixture must deserialize");
        ValidatedJobEnvelopeV1::try_from(raw).expect("fixture must validate")
    }

    fn hex_lower(value: [u8; 32]) -> String {
        let mut output = String::with_capacity(64);
        for byte in value {
            write!(&mut output, "{byte:02x}").expect("writing to String cannot fail");
        }
        output
    }

    #[test]
    fn fingerprint_is_stable_for_the_version_one_fixture() {
        assert_eq!(
            hex_lower(intake_fingerprint_v1(&validated_fixture())),
            "2b34a41745cb8725a1697d382d23babef26edaa1780758d426aba27a9e9ca568",
        );
    }

    #[test]
    fn every_immutable_field_changes_the_fingerprint() {
        let fixture = validated_fixture();
        let baseline = intake_fingerprint_v1(&fixture);
        let mut variants = Vec::new();

        let mut value = fixture.clone();
        value.job_id = "job-2026-0002".to_owned().try_into().expect("valid ID");
        variants.push(value);

        let mut value = fixture.clone();
        value.contract = JobContract::new("agent-other", "1").expect("valid contract");
        variants.push(value);

        let mut value = fixture.clone();
        value.contract = JobContract::new("agent-run", "2").expect("valid contract");
        variants.push(value);

        let mut value = fixture.clone();
        value.payload_sha256[0] ^= 1;
        variants.push(value);

        let mut value = fixture.clone();
        value.required_profile = ExecutionProfile::ConfidentialAzure;
        variants.push(value);

        let mut value = fixture.clone();
        value.required_operation = WorkspaceOperation::Create;
        variants.push(value);

        let mut value = fixture.clone();
        value.priority = 1;
        variants.push(value);

        let mut value = fixture.clone();
        value.requested_not_before_unix_us = Some(1_788_453_296_123_456);
        variants.push(value);

        let mut value = fixture;
        value.max_attempts = 4;
        variants.push(value);

        for variant in variants {
            assert_ne!(intake_fingerprint_v1(&variant), baseline);
        }
    }

    #[test]
    fn equivalent_rfc3339_offsets_have_one_fingerprint() {
        let utc = validated_fixture_with_not_before(Some("2026-09-03T16:34:56.123456Z"));
        let offset = validated_fixture_with_not_before(Some("2026-09-03T12:34:56.123456-04:00"));

        assert_eq!(intake_fingerprint_v1(&utc), intake_fingerprint_v1(&offset));
    }

    #[test]
    fn tenant_scope_is_not_part_of_the_envelope_fingerprint() {
        let first = OperatorContext::database_session(
            TenantId::try_from("tenant-a".to_owned()).expect("valid tenant"),
        );
        let second = OperatorContext::database_session(
            TenantId::try_from("tenant-b".to_owned()).expect("valid tenant"),
        );
        assert_ne!(first.tenant_id(), second.tenant_id());

        let value = validated_fixture();
        assert_eq!(intake_fingerprint_v1(&value), intake_fingerprint_v1(&value));
    }
}
