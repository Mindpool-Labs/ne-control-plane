//! PostgreSQL implementation of the private fleet-poll store port.

use cp_runner_svc::{
    FleetPollEffects, FleetPollStore, FleetPollSuccess, FleetPrincipal, FleetStoreError,
    FleetStoreOutcome, FleetStoreRejection, FleetStoreSettings, MaintenanceLimits,
    MaintenanceResult, ValidatedFleetPoll,
};
use serde_json::{Map, Value};
use sqlx::{PgPool, types::Json};

/// Durable PostgreSQL-backed fleet lifecycle and lease store.
#[derive(Clone, Debug)]
pub struct PostgresFleetStore {
    pool: PgPool,
    settings: FleetStoreSettings,
}

impl PostgresFleetStore {
    /// Construct a store from an existing pool and already validated settings.
    #[must_use]
    pub const fn new(pool: PgPool, settings: FleetStoreSettings) -> Self {
        Self { pool, settings }
    }
}

#[async_trait::async_trait]
impl FleetPollStore for PostgresFleetStore {
    async fn poll(
        &self,
        principal: FleetPrincipal,
        request: &ValidatedFleetPoll,
    ) -> Result<FleetStoreOutcome, FleetStoreError> {
        let result: Json<Value> =
            sqlx::query_scalar("SELECT cp_fleet_poll($1, $2, $3, $4, $5, $6)")
                .bind(principal.certificate_sha256().to_vec())
                .bind(request.request_sha256().to_vec())
                .bind(Json(request.known_json().clone()))
                .bind(
                    i32::try_from(self.settings.poll_interval_ms)
                        .map_err(|_| FleetStoreError::Internal)?,
                )
                .bind(
                    i32::try_from(self.settings.lease_duration_ms)
                        .map_err(|_| FleetStoreError::Internal)?,
                )
                .bind(self.settings.receipt_retention_seconds)
                .fetch_one(&self.pool)
                .await
                .map_err(database_failure)?;

        parse_poll_outcome(result.0, self.settings.poll_interval_ms)
    }

    async fn maintain(
        &self,
        limits: MaintenanceLimits,
    ) -> Result<MaintenanceResult, FleetStoreError> {
        let result: Json<Value> = sqlx::query_scalar("SELECT cp_fleet_maintain($1, $2, $3, $4)")
            .bind(i32::try_from(limits.receipt_rows).map_err(|_| FleetStoreError::Internal)?)
            .bind(i32::try_from(limits.other_rows).map_err(|_| FleetStoreError::Internal)?)
            .bind(self.settings.attempt_retention_seconds)
            .bind(
                self.settings
                    .stale_capacity_after_seconds()
                    .map_err(|_| FleetStoreError::Internal)?,
            )
            .fetch_one(&self.pool)
            .await
            .map_err(database_failure)?;

        parse_maintenance_result(result.0)
    }
}

fn database_failure(error: sqlx::Error) -> FleetStoreError {
    if let sqlx::Error::Database(database_error) = &error
        && let Some("40001" | "40P01" | "55P03" | "57014") = database_error.code().as_deref()
    {
        return FleetStoreError::Unavailable;
    }
    match error {
        sqlx::Error::Tls(_)
        | sqlx::Error::PoolTimedOut
        | sqlx::Error::PoolClosed
        | sqlx::Error::WorkerCrashed => FleetStoreError::Unavailable,
        _ => FleetStoreError::Internal,
    }
}

fn parse_poll_outcome(
    result: Value,
    poll_after_ms: u32,
) -> Result<FleetStoreOutcome, FleetStoreError> {
    let mut object = result
        .as_object()
        .cloned()
        .ok_or(FleetStoreError::Internal)?;
    let status = object
        .remove("status")
        .and_then(|value| value.as_str().map(ToOwned::to_owned))
        .ok_or(FleetStoreError::Internal)?;
    match status.as_str() {
        "accepted" => parse_accepted_response(object).map(FleetStoreOutcome::Accepted),
        "sequence_gap" => {
            let expected_sequence = required_u64(&object, "expected_sequence")?;
            if expected_sequence == 0 {
                return Err(FleetStoreError::Internal);
            }
            Ok(FleetStoreOutcome::Rejected(
                FleetStoreRejection::SequenceGap {
                    expected_sequence,
                    retry_after_ms: poll_after_ms,
                },
            ))
        }
        "takeover_rate_limited" => Ok(FleetStoreOutcome::Rejected(
            FleetStoreRejection::RateLimited {
                retry_after_ms: poll_after_ms,
            },
        )),
        "protocol_incompatible" => Ok(FleetStoreOutcome::Rejected(
            FleetStoreRejection::ProtocolIncompatible,
        )),
        "request_conflict" => Ok(FleetStoreOutcome::Rejected(
            FleetStoreRejection::RequestConflict,
        )),
        "session_fenced" => Ok(FleetStoreOutcome::Rejected(
            FleetStoreRejection::SessionFenced,
        )),
        "lifecycle_denied" => Ok(FleetStoreOutcome::Rejected(
            FleetStoreRejection::LifecycleDenied,
        )),
        "unavailable" => Ok(FleetStoreOutcome::Rejected(
            FleetStoreRejection::Unavailable,
        )),
        _ => Err(FleetStoreError::Internal),
    }
}

fn parse_accepted_response(
    mut object: Map<String, Value>,
) -> Result<FleetPollSuccess, FleetStoreError> {
    let is_fresh = object
        .get("replay_status")
        .and_then(Value::as_str)
        .is_some_and(|status| status == "fresh");
    let expired_leases = match (is_fresh, object.remove("_expired_leases")) {
        (true, Some(value)) => u8::try_from(
            value
                .as_u64()
                .filter(|count| *count <= 32)
                .ok_or(FleetStoreError::Internal)?,
        )
        .map_err(|_| FleetStoreError::Internal)?,
        (false, None) => 0,
        _ => return Err(FleetStoreError::Internal),
    };
    let response =
        serde_json::from_value(Value::Object(object)).map_err(|_| FleetStoreError::Internal)?;
    Ok(FleetPollSuccess::with_effects(
        response,
        FleetPollEffects::with_expired_leases(expired_leases),
    ))
}

fn parse_maintenance_result(result: Value) -> Result<MaintenanceResult, FleetStoreError> {
    let object = result.as_object().ok_or(FleetStoreError::Internal)?;
    Ok(MaintenanceResult {
        receipts_deleted: required_u32(object, "receipts_deleted")?,
        attempts_deleted: required_u32(object, "attempts_deleted")?,
        jobs_deleted: required_u32(object, "jobs_deleted")?,
        sessions_deleted: required_u32(object, "sessions_deleted")?,
        active_sessions: required_u64(object, "active_sessions")?,
        stale_capacity_rows: required_u64(object, "stale_capacity_rows")?,
        current_leases: required_u64(object, "current_leases")?,
        dead_letter_jobs: required_u64(object, "dead_letter_jobs")?,
    })
}

fn required_u64(object: &Map<String, Value>, key: &str) -> Result<u64, FleetStoreError> {
    object
        .get(key)
        .and_then(Value::as_u64)
        .ok_or(FleetStoreError::Internal)
}

fn required_u32(object: &Map<String, Value>, key: &str) -> Result<u32, FleetStoreError> {
    u32::try_from(required_u64(object, key)?).map_err(|_| FleetStoreError::Internal)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::{FleetStoreError, FleetStoreOutcome, database_failure, parse_poll_outcome};
    use serde_json::json;

    /// This catches classifying an I/O failure after the authoritative poll
    /// call as retryable availability even though its commit state is unknown.
    #[test]
    fn post_query_io_failure_is_an_internal_store_fault() {
        let error = sqlx::Error::Io(std::io::Error::other("connection lost after query"));

        assert_eq!(database_failure(error), FleetStoreError::Internal);
    }

    #[test]
    fn malformed_private_expiry_effect_is_an_internal_store_fault() {
        let result = json!({
            "status": "accepted",
            "_expired_leases": "not-a-count",
            "protocol_version": 1,
            "session": {
                "session_id": "550e8400-e29b-41d4-a716-446655440002",
                "generation": 1
            },
            "request_id": "550e8400-e29b-41d4-a716-446655440001",
            "accepted_sequence": 1,
            "server_time_unix_ms": 1_700_000_010_000_i64,
            "poll_after_ms": 5_000,
            "replay_status": "fresh",
            "leases": []
        });

        assert_eq!(
            parse_poll_outcome(result, 5_000),
            Err(FleetStoreError::Internal)
        );
    }

    #[test]
    fn private_expiry_effect_is_bounded_fresh_only_and_not_protocol_json() {
        for (replay_status, private_count, expected) in [
            ("fresh", Some(0_u64), 0_u8),
            ("fresh", Some(7_u64), 7_u8),
            ("replayed", None, 0_u8),
        ] {
            let mut result = json!({
                "status": "accepted",
                "protocol_version": 1,
                "session": {
                    "session_id": "550e8400-e29b-41d4-a716-446655440002",
                    "generation": 1
                },
                "request_id": "550e8400-e29b-41d4-a716-446655440001",
                "accepted_sequence": 1,
                "server_time_unix_ms": 1_700_000_010_000_i64,
                "poll_after_ms": 5_000,
                "replay_status": replay_status,
                "leases": []
            });
            if let Some(private_count) = private_count {
                result
                    .as_object_mut()
                    .expect("test response is an object")
                    .insert("_expired_leases".to_owned(), json!(private_count));
            }
            let FleetStoreOutcome::Accepted(success) =
                parse_poll_outcome(result, 5_000).expect("private result parses")
            else {
                unreachable!("fixture is accepted")
            };
            assert_eq!(success.effects().expired_leases(), expected);
            assert!(
                serde_json::to_value(success)
                    .expect("protocol serialization succeeds")
                    .get("_expired_leases")
                    .is_none()
            );
        }
    }

    #[test]
    fn overflow_private_expiry_effect_is_an_internal_store_fault() {
        let result = json!({
            "status": "accepted",
            "_expired_leases": 33,
            "protocol_version": 1,
            "session": {
                "session_id": "550e8400-e29b-41d4-a716-446655440002",
                "generation": 1
            },
            "request_id": "550e8400-e29b-41d4-a716-446655440001",
            "accepted_sequence": 1,
            "server_time_unix_ms": 1_700_000_010_000_i64,
            "poll_after_ms": 5_000,
            "replay_status": "fresh",
            "leases": []
        });

        assert_eq!(
            parse_poll_outcome(result, 5_000),
            Err(FleetStoreError::Internal)
        );
    }
}
