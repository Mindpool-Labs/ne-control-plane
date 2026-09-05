//! Live PostgreSQL tests for tenant-scoped job intake and lifecycle storage.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use std::env;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use cp_postgres::{PostgresAuthorizationStore, PostgresFleetStore, PostgresJobStore};
use cp_runner_svc::{
    FleetPollStore, FleetPrincipal, FleetStoreOutcome, FleetStoreSettings,
    job::{
        CancellationReason, JobCancelStoreOutcome, JobEnvelopeV1, JobId, JobState, JobStore,
        JobStoreError, JobSubmitStoreOutcome, OperatorContext, TenantId, ValidatedJobEnvelopeV1,
        intake_fingerprint_v1,
    },
    parse_poll_body,
};
use serde_json::json;
use sqlx::{Connection, PgConnection, PgPool, postgres::PgPoolOptions};
use tokio::sync::Barrier;

static NEXT_VALUE: AtomicU64 = AtomicU64::new(0);

fn assert_job_store<T: JobStore + Send + Sync>() {}

#[test]
fn postgres_job_store_implements_the_private_store_port() {
    assert_job_store::<PostgresJobStore>();
}

fn test_database_url() -> String {
    env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must point to a disposable PostgreSQL cluster")
}

fn unique_schema() -> String {
    let unique = NEXT_VALUE.fetch_add(1, Ordering::Relaxed);
    let started_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is after the Unix epoch")
        .as_nanos();
    format!("cp_job_store_{started_at}_{unique}")
}

fn context(tenant_id: &str) -> OperatorContext {
    OperatorContext::database_session(
        TenantId::try_from(tenant_id.to_owned()).expect("valid tenant ID"),
    )
}

fn job_id(value: &str) -> JobId {
    JobId::try_from(value.to_owned()).expect("valid job ID")
}

fn job(value: &str, priority: i32) -> ValidatedJobEnvelopeV1 {
    let raw: JobEnvelopeV1 = serde_json::from_value(json!({
        "intake_version": 1,
        "job_id": value,
        "contract": { "id": "agent-run", "version": "1" },
        "payload_sha256": "0123456789abcdef".repeat(4),
        "required_profile": "standard",
        "required_operation": "execute",
        "priority": priority,
        "not_before": "2026-09-03T16:34:56.123456Z",
        "max_attempts": 3
    }))
    .expect("job fixture deserializes");
    ValidatedJobEnvelopeV1::try_from(raw).expect("job fixture validates")
}

fn fleet_settings() -> FleetStoreSettings {
    FleetStoreSettings {
        poll_interval_ms: 5_000,
        lease_duration_ms: 15_000,
        receipt_retention_seconds: 600,
        attempt_retention_seconds: 900,
        stale_capacity_after_seconds: 30,
    }
}

fn fleet_poll(
    sequence: u64,
    request_id: &str,
    session_id: Option<&str>,
    advertise_work: bool,
) -> cp_runner_svc::ValidatedFleetPoll {
    let session = session_id.map_or_else(
        || json!(null),
        |session_id| json!({"session_id": session_id, "generation": 1}),
    );
    let contracts = if advertise_work {
        json!([{"id": "agent-run", "version": "1"}])
    } else {
        json!([])
    };
    let request = json!({
        "protocol": {"min_version": 1, "max_version": 1},
        "process_instance_id": "550e8400-e29b-41d4-a716-446655440100",
        "session": session,
        "request_id": request_id,
        "sequence": sequence,
        "capacity": {
            "revision": sequence,
            "configured_workspace_ceiling": 1,
            "registered_workspaces": 0,
            "resident_workspaces": 0,
            "runnable_workspaces": 0,
            "allocated_cpu_millicores": 0,
            "allocated_memory_bytes": 0,
            "warm_pool_reserved_slots": 0,
            "profiles": ["standard"],
            "operations": ["execute"]
        },
        "supported_contracts": contracts,
        "renewals": [],
        "releases": [],
        "terminal_reports": []
    });
    parse_poll_body(&serde_json::to_vec(&request).expect("serialize fleet request"))
        .expect("valid fleet request")
}

async fn migrated_store() -> (PostgresJobStore, PgPool, PgPool, String) {
    let schema = unique_schema();
    let admin = PgPool::connect(&test_database_url())
        .await
        .expect("connect test database");
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA \"{schema}\"")))
        .execute(&admin)
        .await
        .expect("create schema");
    let separator = if test_database_url().contains('?') {
        '&'
    } else {
        '?'
    };
    let pool = PgPoolOptions::new()
        .max_connections(8)
        .connect(&format!(
            "{}{}options%5Bsearch_path%5D={schema}",
            test_database_url(),
            separator
        ))
        .await
        .expect("connect scoped pool");
    PostgresAuthorizationStore::new(pool.clone())
        .migrate()
        .await
        .expect("migrate schema");
    sqlx::raw_sql(
        "INSERT INTO tenants (tenant_id,state,created_at,disabled_at) VALUES \
             ('tenant-a','active',1,NULL), \
             ('tenant-b','active',1,NULL), \
             ('tenant-disabled','disabled',1,2)",
    )
    .execute(&pool)
    .await
    .expect("create tenant fixtures");
    (PostgresJobStore::new(pool.clone()), pool, admin, schema)
}

async fn drop_schema(pool: PgPool, admin: PgPool, schema: &str) {
    pool.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP SCHEMA \"{schema}\" CASCADE"
    )))
    .execute(&admin)
    .await
    .expect("drop schema");
    admin.close().await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn submission_is_tenant_scoped_permanent_and_exactly_idempotent() {
    let (store, pool, admin, schema) = migrated_store().await;
    let tenant_a = context("tenant-a");
    let tenant_b = context("tenant-b");
    let value = job("job-idempotent", 7);
    let fingerprint = intake_fingerprint_v1(&value);

    let JobSubmitStoreOutcome::Created(created) = store
        .submit(&tenant_a, &value, fingerprint)
        .await
        .expect("first submission succeeds")
    else {
        panic!("first submission must create")
    };
    assert_eq!(created.tenant_id.as_str(), "tenant-a");
    assert_eq!(created.job_id.as_str(), "job-idempotent");
    assert_eq!(created.state, JobState::Ready);
    assert_eq!(created.priority, 7);
    assert!(created.attempts.is_empty());

    assert!(matches!(
        store.submit(&tenant_a, &value, fingerprint).await,
        Ok(JobSubmitStoreOutcome::Replayed(_))
    ));

    let changed = job("job-idempotent", 8);
    assert_eq!(
        store
            .submit(&tenant_a, &changed, intake_fingerprint_v1(&changed))
            .await,
        Ok(JobSubmitStoreOutcome::Conflict)
    );

    assert!(matches!(
        store.submit(&tenant_b, &value, fingerprint).await,
        Ok(JobSubmitStoreOutcome::Created(_))
    ));

    assert_eq!(
        store
            .submit(&context("tenant-disabled"), &value, fingerprint)
            .await,
        Err(JobStoreError::AuthorizationDenied)
    );
    assert_eq!(
        store
            .submit(&context("tenant-missing"), &value, fingerprint)
            .await,
        Ok(JobSubmitStoreOutcome::NotFound)
    );

    sqlx::raw_sql(
        "BEGIN; SET LOCAL ROLE cp_control_plane_owner; \
         DELETE FROM jobs WHERE tenant_id = 'tenant-a' AND job_id = 'job-idempotent'; \
         COMMIT",
    )
    .execute(&pool)
    .await
    .expect("retire job fixture");

    assert_eq!(
        store.submit(&tenant_a, &value, fingerprint).await,
        Ok(JobSubmitStoreOutcome::JobRetired)
    );
    assert_eq!(
        store
            .submit(&tenant_a, &changed, intake_fingerprint_v1(&changed))
            .await,
        Ok(JobSubmitStoreOutcome::Conflict)
    );

    drop_schema(pool, admin, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn legacy_query_preserves_the_retained_payload_digest() {
    let (store, pool, admin, schema) = migrated_store().await;
    sqlx::raw_sql(
        "SET ROLE cp_control_plane_owner; \
         INSERT INTO job_intake_keys \
             (tenant_id,job_id,intake_version,intake_fingerprint_sha256,first_submitted_at,retired_at) \
         VALUES ('tenant-a','legacy-digest',0,NULL,clock_timestamp(),NULL); \
         INSERT INTO jobs \
             (tenant_id,job_id,contract_id,contract_version,payload_sha256,required_slots,priority,ready_at,max_attempts,state,closed_at, \
              intake_version,required_profile,required_operation,requested_not_before,intake_fingerprint_sha256,submitted_at,submitted_by, \
              state_changed_at,state_reason,cancelled_by,cancellation_reason) \
         VALUES ('tenant-a','legacy-digest','agent-run','1',decode(repeat('42',32),'hex'),1,0,clock_timestamp(),1,'succeeded',clock_timestamp(), \
                 0,NULL,NULL,NULL,NULL,NULL,NULL,clock_timestamp(),'legacy_migration',NULL,NULL); \
         RESET ROLE",
    )
    .execute(&pool)
    .await
    .expect("create retained legacy digest fixture");

    let view = store
        .get(&context("tenant-a"), &job_id("legacy-digest"))
        .await
        .expect("query legacy job")
        .expect("legacy job exists");
    assert_eq!(view.intake_version, 0);
    assert_eq!(view.payload_sha256, Some([0x42; 32]));

    drop_schema(pool, admin, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn submit_serializes_with_tenant_disable_before_creating_work() {
    let (_store, pool, admin, schema) = migrated_store().await;
    let mut intake_blocker = PgConnection::connect(&test_database_url())
        .await
        .expect("connect intake-table lock holder");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "BEGIN; SET LOCAL search_path TO \"{schema}\"; SET LOCAL ROLE cp_control_plane_owner; \
         LOCK TABLE job_intake_keys IN ACCESS EXCLUSIVE MODE"
    )))
    .execute(&mut intake_blocker)
    .await
    .expect("hold job-intake table lock after submit locks the tenant");

    let mut submitter = PgConnection::connect(&test_database_url())
        .await
        .expect("connect submitter");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SET search_path TO \"{schema}\"; SET ROLE cp_job_management"
    )))
    .execute(&mut submitter)
    .await
    .expect("configure submitter role");
    let submitter_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut submitter)
        .await
        .expect("read submitter backend ID");
    let submit = tokio::spawn(async move {
        sqlx::query_scalar::<_, serde_json::Value>(
            "SELECT cp_job_submit_v1($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
        )
        .bind("tenant-a")
        .bind("job-disable-race")
        .bind("agent-run")
        .bind("1")
        .bind(vec![0x12_u8; 32])
        .bind("standard")
        .bind("execute")
        .bind(0_i32)
        .bind(Option::<i64>::None)
        .bind(3_i32)
        .bind(vec![0x34_u8; 32])
        .fetch_one(&mut submitter)
        .await
    });
    let mut submit_waiting = false;
    for _ in 0..100 {
        submit_waiting = sqlx::query_scalar(
            "SELECT COALESCE((SELECT wait_event_type = 'Lock' FROM pg_stat_activity WHERE pid = $1), false)",
        )
        .bind(submitter_pid)
        .fetch_one(&pool)
        .await
        .expect("inspect submitter lock wait");
        if submit_waiting {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(
        submit_waiting,
        "submitter must wait after it has locked the tenant"
    );

    let mut disabler = PgConnection::connect(&test_database_url())
        .await
        .expect("connect tenant disabler");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SET search_path TO \"{schema}\"; SET ROLE cp_control_plane_owner"
    )))
    .execute(&mut disabler)
    .await
    .expect("configure tenant disabler role");
    let disabler_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut disabler)
        .await
        .expect("read disabler backend ID");
    let disable = tokio::spawn(async move {
        sqlx::raw_sql("BEGIN; UPDATE tenants SET state='disabled', disabled_at=2 WHERE tenant_id='tenant-a'; COMMIT")
            .execute(&mut disabler)
            .await
    });
    let mut disable_waiting = false;
    for _ in 0..100 {
        disable_waiting = sqlx::query_scalar(
            "SELECT COALESCE((SELECT wait_event_type = 'Lock' FROM pg_stat_activity WHERE pid = $1), false)",
        )
        .bind(disabler_pid)
        .fetch_one(&pool)
        .await
        .expect("inspect tenant-disable lock wait");
        if disable_waiting {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    sqlx::raw_sql("COMMIT")
        .execute(&mut intake_blocker)
        .await
        .expect("release intake-table lock");
    let submit_result = submit
        .await
        .expect("join submit")
        .expect("submit completes");
    disable
        .await
        .expect("join tenant disable")
        .expect("disable completes");
    assert!(
        disable_waiting,
        "tenant disable must wait for the active submit"
    );
    assert_eq!(submit_result["status"], "created");

    drop_schema(pool, admin, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn query_returns_ordered_attempts_and_allows_disabled_tenant_operations() {
    let (store, pool, admin, schema) = migrated_store().await;
    let tenant = context("tenant-a");
    let value = job("job-history", 0);
    store
        .submit(&tenant, &value, intake_fingerprint_v1(&value))
        .await
        .expect("create job");

    sqlx::raw_sql(
        "BEGIN; \
         INSERT INTO runners (runner_id,tenant_id,state,created_at,updated_at,revoked_at) \
             VALUES ('runner-a','tenant-a','active',1,1,NULL); \
         SET LOCAL ROLE cp_control_plane_owner; \
         INSERT INTO runner_process_instances VALUES \
             ('tenant-a','runner-a','550e8400-e29b-41d4-a716-446655440001',clock_timestamp(),1,1,clock_timestamp()); \
         INSERT INTO runner_sessions VALUES \
             ('tenant-a','runner-a','550e8400-e29b-41d4-a716-446655440001','550e8400-e29b-41d4-a716-446655440002',1,1,clock_timestamp(),clock_timestamp(),'closed'); \
         INSERT INTO job_attempts VALUES \
             ('tenant-a','job-history','550e8400-e29b-41d4-a716-446655440002','runner-a','550e8400-e29b-41d4-a716-446655440011',1,clock_timestamp()-interval '4 seconds',clock_timestamp()-interval '3 seconds','released',clock_timestamp()-interval '3 seconds',NULL,NULL,NULL); \
         INSERT INTO job_attempts VALUES \
             ('tenant-a','job-history','550e8400-e29b-41d4-a716-446655440002','runner-a','550e8400-e29b-41d4-a716-446655440012',2,clock_timestamp()-interval '2 seconds',clock_timestamp()-interval '1 second','succeeded',clock_timestamp()-interval '1 second','OK',10,20); \
         UPDATE jobs SET state='succeeded', state_reason='succeeded', \
             state_changed_at=clock_timestamp(), closed_at=clock_timestamp() \
             WHERE tenant_id='tenant-a' AND job_id='job-history'; \
         RESET ROLE; \
         UPDATE tenants SET state='disabled', disabled_at=2 WHERE tenant_id='tenant-a'; \
         COMMIT",
    )
    .execute(&pool)
    .await
    .expect("create ordered attempt history");

    let view = store
        .get(&tenant, &job_id("job-history"))
        .await
        .expect("disabled-tenant query is allowed")
        .expect("job exists");
    assert_eq!(view.state, JobState::Succeeded);
    assert_eq!(view.attempts.len(), 2);
    assert_eq!(view.attempts[0].attempt_generation, 1);
    assert_eq!(view.attempts[1].attempt_generation, 2);
    assert_eq!(view.attempts[1].terminal_result_code.as_deref(), Some("OK"));
    assert_eq!(view.attempts[1].cpu_milliseconds, Some(10));
    assert_eq!(view.attempts[1].output_bytes, Some(20));

    assert_eq!(
        store
            .cancel(
                &tenant,
                &job_id("job-history"),
                &CancellationReason::try_from("operator request".to_owned()).expect("valid reason"),
            )
            .await,
        Ok(JobCancelStoreOutcome::NotCancellable {
            state: JobState::Succeeded,
        })
    );
    assert_eq!(store.get(&tenant, &job_id("job-missing")).await, Ok(None));

    drop_schema(pool, admin, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn cancellation_is_ready_only_and_preserves_the_first_reason() {
    let (store, pool, admin, schema) = migrated_store().await;
    let tenant = context("tenant-a");
    let value = job("job-cancel", 0);
    store
        .submit(&tenant, &value, intake_fingerprint_v1(&value))
        .await
        .expect("create cancellable job");
    let first_reason =
        CancellationReason::try_from("first reason".to_owned()).expect("valid reason");
    let second_reason =
        CancellationReason::try_from("second reason".to_owned()).expect("valid reason");

    let JobCancelStoreOutcome::Cancelled(cancelled) = store
        .cancel(&tenant, &job_id("job-cancel"), &first_reason)
        .await
        .expect("cancel ready job")
    else {
        panic!("ready job must be cancelled")
    };
    assert_eq!(cancelled.state, JobState::Cancelled);
    assert_eq!(
        cancelled.cancellation_reason.as_deref(),
        Some("first reason")
    );
    assert!(
        cancelled
            .cancelled_by
            .as_deref()
            .is_some_and(|value| value.starts_with("db:"))
    );

    let JobCancelStoreOutcome::AlreadyCancelled(replayed) = store
        .cancel(&tenant, &job_id("job-cancel"), &second_reason)
        .await
        .expect("repeat cancellation is idempotent")
    else {
        panic!("repeat cancellation must be stable")
    };
    assert_eq!(
        replayed.cancellation_reason.as_deref(),
        Some("first reason")
    );
    assert_eq!(replayed.cancelled_by, cancelled.cancelled_by);
    assert_eq!(replayed.closed_at_unix_us, cancelled.closed_at_unix_us);

    for (suffix, state, reason) in [
        ("leased", "leased", "assigned"),
        ("succeeded", "succeeded", "succeeded"),
        ("failed", "failed_terminal", "terminal_failure"),
        ("dead", "dead_letter", "attempt_limit"),
    ] {
        let value = job(&format!("job-{suffix}"), 0);
        store
            .submit(&tenant, &value, intake_fingerprint_v1(&value))
            .await
            .expect("create state fixture");
        sqlx::query(
            "UPDATE jobs SET state=$1, state_reason=$2, state_changed_at=clock_timestamp(), \
             closed_at=CASE WHEN $1='leased' THEN NULL ELSE clock_timestamp() END \
             WHERE tenant_id='tenant-a' AND job_id=$3",
        )
        .bind(state)
        .bind(reason)
        .bind(value.job_id.as_str())
        .execute(&pool)
        .await
        .expect("set state fixture");
        assert!(matches!(
            store.cancel(&tenant, &value.job_id, &first_reason).await,
            Ok(JobCancelStoreOutcome::NotCancellable { .. })
        ));
    }

    assert_eq!(
        store
            .cancel(&tenant, &job_id("job-missing"), &first_reason)
            .await,
        Ok(JobCancelStoreOutcome::NotFound)
    );

    drop_schema(pool, admin, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn concurrent_submissions_have_one_authoritative_outcome() {
    let (store, pool, admin, schema) = migrated_store().await;

    for (job_name, second_priority, expected_second) in [
        ("job-concurrent-same", 0, "replayed"),
        ("job-concurrent-different", 1, "conflict"),
    ] {
        let first = job(job_name, 0);
        let second = job(job_name, second_priority);
        let barrier = Arc::new(Barrier::new(3));
        let first_store = store.clone();
        let first_barrier = Arc::clone(&barrier);
        let first_task = tokio::spawn(async move {
            first_barrier.wait().await;
            first_store
                .submit(&context("tenant-a"), &first, intake_fingerprint_v1(&first))
                .await
        });
        let second_store = store.clone();
        let second_barrier = Arc::clone(&barrier);
        let second_task = tokio::spawn(async move {
            second_barrier.wait().await;
            second_store
                .submit(
                    &context("tenant-a"),
                    &second,
                    intake_fingerprint_v1(&second),
                )
                .await
        });
        barrier.wait().await;
        let outcomes = [
            first_task
                .await
                .expect("first task joins")
                .expect("first result"),
            second_task
                .await
                .expect("second task joins")
                .expect("second result"),
        ];
        assert_eq!(
            outcomes
                .iter()
                .filter(|outcome| matches!(outcome, JobSubmitStoreOutcome::Created(_)))
                .count(),
            1
        );
        let observed_second = if outcomes
            .iter()
            .any(|outcome| matches!(outcome, JobSubmitStoreOutcome::Replayed(_)))
        {
            "replayed"
        } else {
            "conflict"
        };
        assert_eq!(observed_second, expected_second);
    }

    drop_schema(pool, admin, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn cancellation_and_assignment_have_one_locked_winner() {
    let (job_store, pool, admin, schema) = migrated_store().await;
    sqlx::raw_sql(
        "INSERT INTO runners (runner_id,tenant_id,state,created_at,updated_at,revoked_at) \
             VALUES ('runner-a','tenant-a','active',1,1,NULL); \
         INSERT INTO runner_certificates \
             (certificate_sha256,runner_id,tenant_id,state,created_at,revoked_at) \
             VALUES (decode(repeat('ab',32),'hex'),'runner-a','tenant-a','active',1,NULL)",
    )
    .execute(&pool)
    .await
    .expect("authorize fleet runner");
    let fleet_store = PostgresFleetStore::new(pool.clone(), fleet_settings());
    let principal = FleetPrincipal::from_certificate_sha256([0xab; 32]);
    let FleetStoreOutcome::Accepted(first) = fleet_store
        .poll(
            principal,
            &fleet_poll(1, "550e8400-e29b-41d4-a716-446655440101", None, false),
        )
        .await
        .expect("open runner session")
    else {
        panic!("first poll must open a session")
    };
    let session_id =
        serde_json::to_value(first.session.clone()).expect("serialize session")["session_id"]
            .as_str()
            .expect("session ID")
            .to_owned();

    let tenant = context("tenant-a");
    let value = job("job-cancel-race", 0);
    job_store
        .submit(&tenant, &value, intake_fingerprint_v1(&value))
        .await
        .expect("create race job");

    let barrier = Arc::new(Barrier::new(3));
    let cancel_store = job_store.clone();
    let cancel_barrier = Arc::clone(&barrier);
    let cancel_task = tokio::spawn(async move {
        cancel_barrier.wait().await;
        cancel_store
            .cancel(
                &context("tenant-a"),
                &job_id("job-cancel-race"),
                &CancellationReason::try_from("race cancellation".to_owned())
                    .expect("valid reason"),
            )
            .await
    });
    let assignment_store = fleet_store.clone();
    let assignment_barrier = Arc::clone(&barrier);
    let assignment_task = tokio::spawn(async move {
        let poll_request = fleet_poll(
            2,
            "550e8400-e29b-41d4-a716-446655440102",
            Some(&session_id),
            true,
        );
        assignment_barrier.wait().await;
        assignment_store.poll(principal, &poll_request).await
    });
    barrier.wait().await;

    let cancellation = cancel_task
        .await
        .expect("cancel task joins")
        .expect("cancel result");
    let FleetStoreOutcome::Accepted(assignment) = assignment_task
        .await
        .expect("assignment task joins")
        .expect("assignment result")
    else {
        panic!("assignment poll is accepted")
    };
    let live_attempts: i64 = sqlx::query_scalar(
        "SELECT count(*)::BIGINT FROM job_attempts \
         WHERE tenant_id='tenant-a' AND job_id='job-cancel-race' AND state='leased'",
    )
    .fetch_one(&pool)
    .await
    .expect("count live attempts");

    match cancellation {
        JobCancelStoreOutcome::Cancelled(_) => {
            assert!(assignment.leases.is_empty());
            assert_eq!(live_attempts, 0);
        }
        JobCancelStoreOutcome::NotCancellable {
            state: JobState::Leased,
        } => {
            assert_eq!(assignment.leases.len(), 1);
            assert_eq!(live_attempts, 1);
        }
        other => panic!("unexpected race outcome: {other:?}"),
    }

    drop_schema(pool, admin, &schema).await;
}
