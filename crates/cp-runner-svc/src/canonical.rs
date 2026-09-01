use ne_protocol::fleet::{FleetJsonError, FleetPollRequest, from_json_no_duplicate_keys};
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
    let canonical_bytes = canonical_json(&known_json, "")?;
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

fn canonical_json(value: &Value, path: &str) -> Result<Vec<u8>, FleetServiceError> {
    match value {
        Value::Array(values) => {
            let mut values = values
                .iter()
                .map(|value| canonical_json(value, path))
                .collect::<Result<Vec<_>, _>>()?;
            if is_set_array(path) {
                values.sort_unstable();
            }
            let mut bytes = Vec::new();
            bytes.push(b'[');
            append_joined(&mut bytes, values);
            bytes.push(b']');
            Ok(bytes)
        }
        Value::Object(values) => {
            let mut entries = values.iter().collect::<Vec<_>>();
            entries.sort_unstable_by_key(|(key, _)| *key);
            let mut bytes = Vec::new();
            bytes.push(b'{');
            for (index, (key, value)) in entries.into_iter().enumerate() {
                if index != 0 {
                    bytes.push(b',');
                }
                let key_bytes =
                    serde_json::to_vec(key).map_err(|_| FleetServiceError::ValidationFailed)?;
                bytes.extend(key_bytes);
                bytes.push(b':');
                let child_path = if path.is_empty() {
                    (*key).clone()
                } else {
                    format!("{path}.{key}")
                };
                bytes.extend(canonical_json(value, &child_path)?);
            }
            bytes.push(b'}');
            Ok(bytes)
        }
        _ => serde_json::to_vec(value).map_err(|_| FleetServiceError::ValidationFailed),
    }
}

fn is_set_array(path: &str) -> bool {
    matches!(
        path,
        "capacity.profiles"
            | "capacity.operations"
            | "supported_contracts"
            | "renewals"
            | "releases"
            | "terminal_reports"
    )
}

fn append_joined(destination: &mut Vec<u8>, values: Vec<Vec<u8>>) {
    for (index, value) in values.into_iter().enumerate() {
        if index != 0 {
            destination.push(b',');
        }
        destination.extend(value);
    }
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
            "8bd65886b4bb8350931732165e3ca5464b6861d36c2c225878060d5098263265"
        );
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
