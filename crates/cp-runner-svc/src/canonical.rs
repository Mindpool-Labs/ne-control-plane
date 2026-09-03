use ne_protocol::fleet::{
    FleetJsonError, FleetPollRequest, FleetProtocolRange, FleetSession, JobContract, LeaseRelease,
    LeaseRenewal, RunnerCapacity, TerminalReport, from_json_no_duplicate_keys,
};
use ne_protocol::profile::{ExecutionProfile, WorkspaceOperation};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::FleetServiceError;

const DIGEST_PREFIX: &[u8] = b"ne-cp-fleet-poll-digest-v1\0";

/// A fleet-poll request that passed the strict public wire decoder.
#[derive(Clone, Debug)]
pub struct ValidatedFleetPoll {
    request: FleetPollRequest,
    known_json: Value,
    canonical_bytes: Vec<u8>,
}

impl ValidatedFleetPoll {
    /// Return the validated public fleet-poll request.
    #[must_use]
    pub const fn request(&self) -> &FleetPollRequest {
        &self.request
    }

    /// Return only the decoded public wire fields, without unknown JSON data.
    #[must_use]
    pub const fn known_json(&self) -> &Value {
        &self.known_json
    }

    /// Return the domain-separated SHA-256 digest of the canonical request.
    #[must_use]
    pub fn request_sha256(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(DIGEST_PREFIX);
        hash.update(&self.canonical_bytes);
        hash.finalize().into()
    }

    #[cfg(test)]
    fn canonical_bytes(&self) -> &[u8] {
        &self.canonical_bytes
    }
}

/// Decode one raw fleet-poll body after rejecting duplicate JSON object keys.
///
/// # Errors
///
/// Returns the public wire error when the body is not valid fleet-poll JSON.
pub fn parse_poll_body(body: &[u8]) -> Result<ValidatedFleetPoll, FleetServiceError> {
    let body = std::str::from_utf8(body).map_err(|_| FleetServiceError::MalformedRequest)?;
    let request = from_json_no_duplicate_keys(body).map_err(classify_wire_error)?;
    let known_json =
        serde_json::to_value(&request).map_err(|_| FleetServiceError::ValidationFailed)?;
    let canonical_bytes = serde_json::to_vec(&canonical_request(&request)?)
        .map_err(|_| FleetServiceError::ValidationFailed)?;
    Ok(ValidatedFleetPoll {
        request,
        known_json,
        canonical_bytes,
    })
}

fn classify_wire_error(error: FleetJsonError) -> FleetServiceError {
    match error {
        FleetJsonError::MalformedJson | FleetJsonError::DuplicateKey => {
            FleetServiceError::MalformedRequest
        }
        FleetJsonError::InvalidValue => FleetServiceError::ValidationFailed,
    }
}

#[derive(Serialize)]
struct CanonicalFleetPollV1 {
    canonical_version: u8,
    protocol: FleetProtocolRange,
    process_instance_id: ne_protocol::fleet::FleetUuid,
    session: Option<FleetSession>,
    request_id: ne_protocol::fleet::FleetUuid,
    sequence: u64,
    capacity: CanonicalCapacity,
    supported_contracts: Vec<JobContract>,
    renewals: Vec<LeaseRenewal>,
    releases: Vec<LeaseRelease>,
    terminal_reports: Vec<TerminalReport>,
}

#[derive(Serialize)]
struct CanonicalCapacity {
    revision: u64,
    configured_workspace_ceiling: u32,
    registered_workspaces: u32,
    resident_workspaces: u32,
    runnable_workspaces: u32,
    allocated_cpu_millicores: u64,
    allocated_memory_bytes: u64,
    warm_pool_reserved_slots: u32,
    profiles: Vec<ExecutionProfile>,
    operations: Vec<WorkspaceOperation>,
}

fn canonical_request(
    request: &FleetPollRequest,
) -> Result<CanonicalFleetPollV1, FleetServiceError> {
    Ok(CanonicalFleetPollV1 {
        canonical_version: 1,
        protocol: request.protocol,
        process_instance_id: request.process_instance_id,
        session: request.session.clone(),
        request_id: request.request_id,
        sequence: request.sequence,
        capacity: canonical_capacity(&request.capacity)?,
        supported_contracts: sorted_contracts(&request.supported_contracts),
        renewals: sorted_renewals(&request.renewals)?,
        releases: sorted_releases(&request.releases)?,
        terminal_reports: sorted_reports(&request.terminal_reports)?,
    })
}

fn canonical_capacity(capacity: &RunnerCapacity) -> Result<CanonicalCapacity, FleetServiceError> {
    Ok(CanonicalCapacity {
        revision: capacity.revision,
        configured_workspace_ceiling: capacity.configured_workspace_ceiling,
        registered_workspaces: capacity.registered_workspaces,
        resident_workspaces: capacity.resident_workspaces,
        runnable_workspaces: capacity.runnable_workspaces,
        allocated_cpu_millicores: capacity.allocated_cpu_millicores,
        allocated_memory_bytes: capacity.allocated_memory_bytes,
        warm_pool_reserved_slots: capacity.warm_pool_reserved_slots,
        profiles: sorted_enum_ids(&capacity.profiles)?,
        operations: sorted_enum_ids(&capacity.operations)?,
    })
}

fn sorted_contracts(contracts: &[JobContract]) -> Vec<JobContract> {
    let mut contracts = contracts.to_vec();
    contracts.sort_unstable_by(|left, right| {
        left.id
            .cmp(&right.id)
            .then_with(|| left.version.cmp(&right.version))
    });
    contracts
}

fn sorted_enum_ids<T>(values: &[T]) -> Result<Vec<T>, FleetServiceError>
where
    T: Clone + Serialize,
{
    let mut values = values
        .iter()
        .cloned()
        .map(|value| Ok((stable_json_id(&value)?, value)))
        .collect::<Result<Vec<_>, FleetServiceError>>()?;
    values.sort_unstable_by(|left, right| left.0.cmp(&right.0));
    Ok(values.into_iter().map(|(_, value)| value).collect())
}

fn sorted_renewals(values: &[LeaseRenewal]) -> Result<Vec<LeaseRenewal>, FleetServiceError> {
    sorted_attempts(values, |value| (value.lease_id, value.attempt_generation))
}

fn sorted_releases(values: &[LeaseRelease]) -> Result<Vec<LeaseRelease>, FleetServiceError> {
    sorted_attempts(values, |value| (value.lease_id, value.attempt_generation))
}

fn sorted_reports(values: &[TerminalReport]) -> Result<Vec<TerminalReport>, FleetServiceError> {
    sorted_attempts(values, |value| (value.lease_id, value.attempt_generation))
}

fn sorted_attempts<T, F>(values: &[T], key: F) -> Result<Vec<T>, FleetServiceError>
where
    T: Clone,
    F: Fn(&T) -> (ne_protocol::fleet::FleetUuid, u32),
{
    let mut values = values
        .iter()
        .cloned()
        .map(|value| {
            let (lease_id, generation) = key(&value);
            Ok((stable_json_id(&lease_id)?, generation, value))
        })
        .collect::<Result<Vec<_>, FleetServiceError>>()?;
    values.sort_unstable_by(|left, right| left.0.cmp(&right.0).then(left.1.cmp(&right.1)));
    Ok(values.into_iter().map(|(_, _, value)| value).collect())
}

fn stable_json_id<T>(value: &T) -> Result<String, FleetServiceError>
where
    T: Serialize,
{
    serde_json::to_string(value).map_err(|_| FleetServiceError::ValidationFailed)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

    use serde_json::json;
    use std::fmt::Write as _;

    fn sample_poll_json() -> serde_json::Value {
        json!({
            "protocol": { "min_version": 1, "max_version": 2 },
            "process_instance_id": "550e8400-e29b-41d4-a716-446655440000",
            "session": {
                "session_id": "550e8400-e29b-41d4-a716-446655440004",
                "generation": 1
            },
            "request_id": "550e8400-e29b-41d4-a716-446655440001",
            "sequence": 2,
            "capacity": {
                "revision": 1,
                "configured_workspace_ceiling": 10,
                "registered_workspaces": 2,
                "resident_workspaces": 3,
                "runnable_workspaces": 1,
                "allocated_cpu_millicores": 0,
                "allocated_memory_bytes": 0,
                "warm_pool_reserved_slots": 1,
                "profiles": ["standard", "confidential-azure"],
                "operations": ["create", "destroy"]
            },
            "supported_contracts": [
                { "id": "ne.test.zeta", "version": "v2" },
                { "id": "ne.test.alpha", "version": "v1" }
            ],
            "renewals": [],
            "releases": [],
            "terminal_reports": []
        })
    }

    fn parse_value(value: &serde_json::Value) -> super::ValidatedFleetPoll {
        super::parse_poll_body(&serde_json::to_vec(value).unwrap()).unwrap()
    }

    /// This test must fail if the parser accepts an object with duplicate
    /// keys. The duplicate detector is a public protocol dependency, not a
    /// private reimplementation.
    #[test]
    fn parser_rejects_duplicate_keys_before_typed_validation() {
        let body = br#"{
            "protocol":{"min_version":1,"max_version":1},
            "process_instance_id":"550e8400-e29b-41d4-a716-446655440000",
            "session":null,
            "request_id":"550e8400-e29b-41d4-a716-446655440001",
            "sequence":1,
            "capacity":{
                "revision":1,
                "configured_workspace_ceiling":1,
                "registered_workspaces":0,
                "resident_workspaces":0,
                "runnable_workspaces":0,
                "allocated_cpu_millicores":0,
                "allocated_memory_bytes":0,
                "warm_pool_reserved_slots":0,
                "profiles":["standard"],
                "operations":["create"]
            },
            "supported_contracts":[],
            "renewals":[],
            "releases":[],
            "terminal_reports":[],
            "future":{"nested":1,"nested":2}
        }"#;

        assert!(super::parse_poll_body(body).is_err());
    }

    /// This test fails if the private boundary skips public fleet validation.
    #[test]
    fn parser_preserves_forward_compatibility_but_enforces_public_fleet_bounds() {
        let mut unknown = sample_poll_json();
        unknown["future_request_field"] = json!({ "enabled": true });
        assert!(super::parse_poll_body(&serde_json::to_vec(&unknown).unwrap()).is_ok());

        let mut duplicate_contracts = sample_poll_json();
        duplicate_contracts["supported_contracts"] = json!([
            { "id": "ne.test.alpha", "version": "v1" },
            { "id": "ne.test.alpha", "version": "v1" }
        ]);
        assert!(
            super::parse_poll_body(&serde_json::to_vec(&duplicate_contracts).unwrap()).is_err()
        );

        let mut duplicate_profiles = sample_poll_json();
        duplicate_profiles["capacity"]["profiles"] = json!(["standard", "standard"]);
        assert!(super::parse_poll_body(&serde_json::to_vec(&duplicate_profiles).unwrap()).is_err());

        let mut duplicate_operations = sample_poll_json();
        duplicate_operations["capacity"]["operations"] = json!(["create", "create"]);
        assert!(
            super::parse_poll_body(&serde_json::to_vec(&duplicate_operations).unwrap()).is_err()
        );

        let mut conflicting_attempts = sample_poll_json();
        conflicting_attempts["renewals"] = json!([{
            "job_id": "job-1",
            "lease_id": "550e8400-e29b-41d4-a716-446655440009",
            "attempt_generation": 1
        }]);
        conflicting_attempts["releases"] = json!([{
            "job_id": "job-1",
            "lease_id": "550e8400-e29b-41d4-a716-446655440009",
            "attempt_generation": 1
        }]);
        assert!(
            super::parse_poll_body(&serde_json::to_vec(&conflicting_attempts).unwrap()).is_err()
        );

        let mut too_many_contracts = sample_poll_json();
        too_many_contracts["supported_contracts"] = serde_json::Value::Array(
            (0..33)
                .map(|index| json!({ "id": format!("ne.test.{index}"), "version": "v1" }))
                .collect(),
        );
        assert!(super::parse_poll_body(&serde_json::to_vec(&too_many_contracts).unwrap()).is_err());
    }

    /// This test fails if a known field is omitted from canonical bytes, or if
    /// future data becomes part of the idempotency key.
    #[test]
    fn canonical_digest_commits_to_each_known_field_but_not_unknown_data() {
        let original = sample_poll_json();
        let original_digest = parse_value(&original).request_sha256();

        let mutations = [
            ("protocol.min_version", json!(2)),
            ("protocol.max_version", json!(3)),
            (
                "process_instance_id",
                json!("550e8400-e29b-41d4-a716-446655440002"),
            ),
            ("request_id", json!("550e8400-e29b-41d4-a716-446655440003")),
            ("sequence", json!(3)),
            ("capacity.revision", json!(2)),
            ("capacity.configured_workspace_ceiling", json!(11)),
            ("capacity.registered_workspaces", json!(3)),
            ("capacity.resident_workspaces", json!(4)),
            ("capacity.runnable_workspaces", json!(2)),
            ("capacity.allocated_cpu_millicores", json!(1)),
            ("capacity.allocated_memory_bytes", json!(1)),
            ("capacity.warm_pool_reserved_slots", json!(2)),
            ("supported_contracts.0.version", json!("v3")),
        ];

        for (path, value) in mutations {
            let mut changed = original.clone();
            set_known_field(&mut changed, path, value);
            let parsed = super::parse_poll_body(&serde_json::to_vec(&changed).unwrap())
                .unwrap_or_else(|error| panic!("{path} was not a valid mutation: {error:?}"));
            assert_ne!(parsed.request_sha256(), original_digest, "{path}");
        }

        let mut with_unknown = original;
        with_unknown["future"] = json!({ "enabled": true });
        assert_eq!(parse_value(&with_unknown).request_sha256(), original_digest);
        assert!(
            parse_value(&with_unknown)
                .known_json()
                .get("future")
                .is_none()
        );
    }

    /// This test fails if field order or the order of set-like arrays changes
    /// the idempotency digest.
    #[test]
    fn canonical_digest_ignores_object_and_set_member_order() {
        let first = parse_value(&sample_poll_json());
        let reordered = br#"{
            "terminal_reports":[],
            "releases":[],
            "renewals":[],
            "supported_contracts":[
                {"version":"v1","id":"ne.test.alpha"},
                {"version":"v2","id":"ne.test.zeta"}
            ],
            "capacity":{
                "operations":["destroy","create"],
                "profiles":["confidential-azure","standard"],
                "warm_pool_reserved_slots":1,
                "allocated_memory_bytes":0,
                "allocated_cpu_millicores":0,
                "runnable_workspaces":1,
                "resident_workspaces":3,
                "registered_workspaces":2,
                "configured_workspace_ceiling":10,
                "revision":1
            },
            "sequence":2,
            "request_id":"550e8400-e29b-41d4-a716-446655440001",
            "session":{"generation":1,"session_id":"550e8400-e29b-41d4-a716-446655440004"},
            "process_instance_id":"550e8400-e29b-41d4-a716-446655440000",
            "protocol":{"max_version":2,"min_version":1}
        }"#;

        assert_eq!(
            first.request_sha256(),
            super::parse_poll_body(reordered).unwrap().request_sha256()
        );
    }

    /// This is a fixed fleet-poll digest fixture. It guards the private
    /// versioned canonical byte representation against accidental drift.
    #[test]
    fn canonical_digest_matches_the_version_one_fixture() {
        assert_eq!(
            hex(&parse_value(&sample_poll_json()).request_sha256()),
            "239bdb3df59740a99b72cadc51a1b6c4a94a03a5f76d34c407d7344ae80b85b0"
        );
    }

    /// This test fails if canonical bytes omit a known field, if a set is
    /// sorted by unrelated payload values, or if an unknown field is retained.
    #[test]
    fn nonempty_request_has_exact_typed_canonical_bytes_and_digest() {
        let request = parse_value(&nonempty_poll_json());
        let expected = br#"{"canonical_version":1,"protocol":{"min_version":1,"max_version":2},"process_instance_id":"550e8400-e29b-41d4-a716-446655440000","session":{"session_id":"550e8400-e29b-41d4-a716-446655440004","generation":1},"request_id":"550e8400-e29b-41d4-a716-446655440001","sequence":2,"capacity":{"revision":1,"configured_workspace_ceiling":10,"registered_workspaces":2,"resident_workspaces":3,"runnable_workspaces":1,"allocated_cpu_millicores":0,"allocated_memory_bytes":0,"warm_pool_reserved_slots":1,"profiles":["confidential-azure","standard"],"operations":["create","destroy"]},"supported_contracts":[{"id":"ne.test.alpha","version":"v1"},{"id":"ne.test.zeta","version":"v2"}],"renewals":[{"job_id":"z-renew","lease_id":"550e8400-e29b-41d4-a716-446655440009","attempt_generation":1}],"releases":[{"job_id":"a-release","lease_id":"550e8400-e29b-41d4-a716-44665544000a","attempt_generation":2}],"terminal_reports":[{"job_id":"report-job","lease_id":"550e8400-e29b-41d4-a716-44665544000b","attempt_generation":3,"outcome":"failed_retryable","result_code":"RETRYABLE","cpu_milliseconds":1,"output_bytes":2}]}"#;

        assert_eq!(request.canonical_bytes(), expected);
        assert_eq!(
            hex(&request.request_sha256()),
            "30226ccbc7f24ff91f2fc305c9001a473f150934cc453d33cdaf5bcf4cc8688b"
        );
    }

    /// This test fails if any known non-empty request field is omitted from
    /// the typed canonical representation.
    #[test]
    fn every_known_nonempty_field_changes_the_canonical_bytes_and_digest() {
        let original = nonempty_poll_json();
        let original_request = parse_value(&original);
        let original_bytes = original_request.canonical_bytes().to_vec();
        let original_digest = original_request.request_sha256();
        let mutations = [
            ("protocol.min_version", json!(2)),
            ("protocol.max_version", json!(3)),
            (
                "process_instance_id",
                json!("550e8400-e29b-41d4-a716-44665544000c"),
            ),
            (
                "session.session_id",
                json!("550e8400-e29b-41d4-a716-44665544000d"),
            ),
            ("session.generation", json!(2)),
            ("request_id", json!("550e8400-e29b-41d4-a716-44665544000e")),
            ("sequence", json!(3)),
            ("capacity.revision", json!(2)),
            ("capacity.configured_workspace_ceiling", json!(11)),
            ("capacity.registered_workspaces", json!(3)),
            ("capacity.resident_workspaces", json!(4)),
            ("capacity.runnable_workspaces", json!(2)),
            ("capacity.allocated_cpu_millicores", json!(1)),
            ("capacity.allocated_memory_bytes", json!(1)),
            ("capacity.warm_pool_reserved_slots", json!(2)),
            ("capacity.profiles", json!(["standard"])),
            ("capacity.operations", json!(["create", "execute"])),
            ("supported_contracts.0.id", json!("ne.test.omega")),
            ("supported_contracts.0.version", json!("v3")),
            ("renewals.0.job_id", json!("renew-other")),
            (
                "renewals.0.lease_id",
                json!("550e8400-e29b-41d4-a716-44665544000f"),
            ),
            ("renewals.0.attempt_generation", json!(4)),
            ("releases.0.job_id", json!("release-other")),
            (
                "releases.0.lease_id",
                json!("550e8400-e29b-41d4-a716-446655440010"),
            ),
            ("releases.0.attempt_generation", json!(4)),
            ("terminal_reports.0.job_id", json!("report-other")),
            (
                "terminal_reports.0.lease_id",
                json!("550e8400-e29b-41d4-a716-446655440011"),
            ),
            ("terminal_reports.0.attempt_generation", json!(4)),
            ("terminal_reports.0.outcome", json!("succeeded")),
            ("terminal_reports.0.result_code", json!("SUCCESS")),
            ("terminal_reports.0.cpu_milliseconds", json!(3)),
            ("terminal_reports.0.output_bytes", json!(4)),
        ];

        for (path, replacement) in mutations {
            let mut changed = original.clone();
            set_known_field(&mut changed, path, replacement);
            let changed = parse_value(&changed);
            assert_ne!(changed.canonical_bytes(), original_bytes, "{path}");
            assert_ne!(changed.request_sha256(), original_digest, "{path}");
        }

        let mut unknown = original;
        unknown["future"] = json!({"ignored": true});
        let unknown = parse_value(&unknown);
        assert_eq!(unknown.canonical_bytes(), original_bytes);
        assert_eq!(unknown.request_sha256(), original_digest);
    }

    /// Attempt arrays use their public attempt identity, not unrelated job
    /// fields that happen to precede it in JSON encoding.
    #[test]
    fn attempts_sort_by_lease_identifier_then_generation() {
        let mut first = nonempty_poll_json();
        first["renewals"] = json!([
            {"job_id":"z-first","lease_id":"550e8400-e29b-41d4-a716-446655440009","attempt_generation":1},
            {"job_id":"a-second","lease_id":"550e8400-e29b-41d4-a716-446655440012","attempt_generation":1}
        ]);
        let mut second = first.clone();
        second["renewals"].as_array_mut().unwrap().reverse();

        let first = parse_value(&first);
        let second = parse_value(&second);
        assert_eq!(first.canonical_bytes(), second.canonical_bytes());
        let bytes = std::str::from_utf8(first.canonical_bytes()).unwrap();
        assert!(
            bytes.find("440009").unwrap() < bytes.find("440012").unwrap(),
            "renewals must sort by lease identifier before job identifier"
        );
    }

    fn nonempty_poll_json() -> serde_json::Value {
        let mut request = sample_poll_json();
        request["renewals"] = json!([{
            "job_id":"z-renew", "lease_id":"550e8400-e29b-41d4-a716-446655440009", "attempt_generation":1
        }]);
        request["releases"] = json!([{
            "job_id":"a-release", "lease_id":"550e8400-e29b-41d4-a716-44665544000a", "attempt_generation":2
        }]);
        request["terminal_reports"] = json!([{
            "job_id":"report-job", "lease_id":"550e8400-e29b-41d4-a716-44665544000b", "attempt_generation":3,
            "outcome":"failed_retryable", "result_code":"RETRYABLE", "cpu_milliseconds":1, "output_bytes":2
        }]);
        request
    }

    fn set_known_field(value: &mut serde_json::Value, path: &str, replacement: serde_json::Value) {
        let mut segments = path.split('.').peekable();
        let mut current = value;
        while let Some(segment) = segments.next() {
            if segments.peek().is_none() {
                if let Ok(index) = segment.parse::<usize>() {
                    current.as_array_mut().unwrap()[index] = replacement;
                } else {
                    current[segment] = replacement;
                }
                return;
            }
            current = if let Ok(index) = segment.parse::<usize>() {
                &mut current.as_array_mut().unwrap()[index]
            } else {
                &mut current[segment]
            };
        }
        unreachable!("a non-empty test path has a final segment");
    }

    fn hex(bytes: &[u8; 32]) -> String {
        let mut result = String::with_capacity(64);
        for byte in bytes {
            write!(&mut result, "{byte:02x}").expect("writing to String cannot fail");
        }
        result
    }
}
