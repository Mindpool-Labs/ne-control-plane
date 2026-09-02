//! PostgreSQL implementation of the private fleet-poll store port.

use cp_runner_svc::{
    FleetPollStore, FleetPrincipal, FleetStoreError, FleetStoreOutcome, FleetStoreRejection,
    FleetStoreSettings, MaintenanceLimits, MaintenanceResult, ValidatedFleetPoll,
};
use ne_protocol::fleet::FleetPollResponse;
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
    object: Map<String, Value>,
) -> Result<FleetPollResponse, FleetStoreError> {
    serde_json::from_value(Value::Object(object)).map_err(|_| FleetStoreError::Internal)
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
    use super::{FleetStoreError, database_failure};

    /// This catches classifying an I/O failure after the authoritative poll
    /// call as retryable availability even though its commit state is unknown.
    #[test]
    fn post_query_io_failure_is_an_internal_store_fault() {
        let error = sqlx::Error::Io(std::io::Error::other("connection lost after query"));

        assert_eq!(database_failure(error), FleetStoreError::Internal);
    }
}
