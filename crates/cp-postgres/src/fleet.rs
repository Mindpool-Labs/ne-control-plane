//! PostgreSQL implementation of the private fleet-poll store port.

use cp_runner_svc::{
    FleetPollEffects, FleetPollStore, FleetPollSuccess, FleetPrincipal, FleetStoreError,
    FleetStoreOutcome, FleetStoreRejection, FleetStoreSettings, MaintenanceLimits,
    MaintenanceResult, ValidatedFleetPoll,
};
use serde_json::{Map, Value};
use sqlx::{Acquire as _, PgPool, types::Json};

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
        let mut connection = self.pool.acquire().await.map_err(database_failure)?;
        let mut transaction = connection.begin().await.map_err(database_failure)?;
        sqlx::raw_sql("SET LOCAL statement_timeout = '5s'")
            .execute(&mut *transaction)
            .await
            .map_err(database_failure)?;
        let result: Json<Value> = sqlx::query_scalar("SELECT cp_fleet_maintain($1, $2, $3, $4)")
            .bind(i32::try_from(limits.receipt_rows).map_err(|_| FleetStoreError::Internal)?)
            .bind(i32::try_from(limits.other_rows).map_err(|_| FleetStoreError::Internal)?)
            .bind(self.settings.attempt_retention_seconds)
            .bind(
                self.settings
                    .stale_capacity_after_seconds()
                    .map_err(|_| FleetStoreError::Internal)?,
            )
            .fetch_one(&mut *transaction)
            .await
            .map_err(database_failure)?;

        let result = parse_maintenance_result(result.0)?;
        transaction.commit().await.map_err(database_failure)?;
        Ok(result)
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
    let effects = if is_fresh {
        FleetPollEffects::new(
            required_bounded_u8(&mut object, "_assigned_leases", 16)?,
            required_bounded_u8(&mut object, "_renewed_leases", 64)?,
            required_bounded_u8(&mut object, "_released_leases", 64)?,
            required_bounded_u8(&mut object, "_completed_leases", 64)?,
            required_bounded_u8(&mut object, "_expired_leases", 32)?,
        )
    } else {
        for key in [
            "_assigned_leases",
            "_renewed_leases",
            "_released_leases",
            "_completed_leases",
            "_expired_leases",
        ] {
            if object.remove(key).is_some() {
                return Err(FleetStoreError::Internal);
            }
        }
        FleetPollEffects::default()
    };
    let response =
        serde_json::from_value(Value::Object(object)).map_err(|_| FleetStoreError::Internal)?;
    Ok(FleetPollSuccess::with_effects(response, effects))
}

fn required_bounded_u8(
    object: &mut Map<String, Value>,
    key: &str,
    maximum: u64,
) -> Result<u8, FleetStoreError> {
    u8::try_from(
        object
            .remove(key)
            .and_then(|value| value.as_u64())
            .filter(|count| *count <= maximum)
            .ok_or(FleetStoreError::Internal)?,
    )
    .map_err(|_| FleetStoreError::Internal)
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
            "_assigned_leases": 0,
            "_renewed_leases": 0,
            "_released_leases": 0,
            "_completed_leases": 0,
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
    fn private_effects_are_bounded_fresh_only_and_not_protocol_json() {
        for (replay_status, effects) in [
            ("fresh", Some((0_u8, 0_u8, 0_u8, 0_u8, 0_u8))),
            ("fresh", Some((2_u8, 3_u8, 4_u8, 5_u8, 7_u8))),
            ("replayed", None),
        ] {
            let mut result = json!({
                "status": "accepted",
                "_assigned_leases": 0,
                "_renewed_leases": 0,
                "_released_leases": 0,
                "_completed_leases": 0,
                "_expired_leases": 0,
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
            if let Some((assigned, renewed, released, completed, expired)) = effects {
                let object = result.as_object_mut().expect("test response is an object");
                object.insert("_assigned_leases".to_owned(), json!(assigned));
                object.insert("_renewed_leases".to_owned(), json!(renewed));
                object.insert("_released_leases".to_owned(), json!(released));
                object.insert("_completed_leases".to_owned(), json!(completed));
                object.insert("_expired_leases".to_owned(), json!(expired));
            } else {
                for key in [
                    "_assigned_leases",
                    "_renewed_leases",
                    "_released_leases",
                    "_completed_leases",
                    "_expired_leases",
                ] {
                    result
                        .as_object_mut()
                        .expect("test response is an object")
                        .remove(key);
                }
            }
            let FleetStoreOutcome::Accepted(success) =
                parse_poll_outcome(result, 5_000).expect("private result parses")
            else {
                unreachable!("fixture is accepted")
            };
            let expected = effects.unwrap_or((0, 0, 0, 0, 0));
            assert_eq!(success.effects().assigned_leases(), expected.0);
            assert_eq!(success.effects().renewed_leases(), expected.1);
            assert_eq!(success.effects().released_leases(), expected.2);
            assert_eq!(success.effects().completed_leases(), expected.3);
            assert_eq!(success.effects().expired_leases(), expected.4);
            let protocol = serde_json::to_value(success).expect("protocol serialization succeeds");
            for key in [
                "_assigned_leases",
                "_renewed_leases",
                "_released_leases",
                "_completed_leases",
                "_expired_leases",
            ] {
                assert!(protocol.get(key).is_none(), "{key} stays private");
            }
        }
    }

    #[test]
    fn overflow_private_effect_is_an_internal_store_fault() {
        for (key, overflow) in [
            ("_assigned_leases", 17_u64),
            ("_renewed_leases", 65_u64),
            ("_released_leases", 65_u64),
            ("_completed_leases", 65_u64),
            ("_expired_leases", 33_u64),
        ] {
            let mut result = json!({
                "status": "accepted",
                "_assigned_leases": 0,
                "_renewed_leases": 0,
                "_released_leases": 0,
                "_completed_leases": 0,
                "_expired_leases": 0,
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
            result
                .as_object_mut()
                .expect("test response is an object")
                .insert(key.to_owned(), json!(overflow));

            assert_eq!(
                parse_poll_outcome(result, 5_000),
                Err(FleetStoreError::Internal),
                "{key} overflow must fail closed"
            );
        }
    }
}
