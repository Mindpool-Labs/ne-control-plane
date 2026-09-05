//! Live PostgreSQL tests for the narrow fleet store adapter.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::env;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cp_postgres::{PostgresAuthorizationStore, PostgresFleetStore};
use cp_runner_svc::{
    FleetPollStore, FleetPrincipal, FleetStoreError, FleetStoreOutcome, FleetStoreRejection,
    FleetStoreSettings, MaintenanceLimits, parse_poll_body,
};
use serde_json::json;
use sqlx::{Connection, PgConnection, PgPool, postgres::PgPoolOptions};
use tokio::sync::Barrier;

static NEXT_VALUE: AtomicU64 = AtomicU64::new(0);

fn assert_fleet_store<T: FleetPollStore + Send + Sync>() {}

#[test]
fn postgres_fleet_store_implements_the_private_store_port() {
    assert_fleet_store::<PostgresFleetStore>();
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
    format!("cp_fleet_store_{started_at}_{unique}")
}

fn settings() -> FleetStoreSettings {
    FleetStoreSettings {
        poll_interval_ms: 5_000,
        lease_duration_ms: 15_000,
        receipt_retention_seconds: 600,
        attempt_retention_seconds: 900,
        stale_capacity_after_seconds: 30,
    }
}

fn request() -> cp_runner_svc::ValidatedFleetPoll {
    parse_poll_body(
        br#"{
            "protocol":{"min_version":1,"max_version":1},
            "process_instance_id":"550e8400-e29b-41d4-a716-446655440000",
            "session":null,
            "request_id":"550e8400-e29b-41d4-a716-446655440001",
            "sequence":1,
            "capacity":{"revision":1,"configured_workspace_ceiling":1,
                "registered_workspaces":0,"resident_workspaces":0,
                "runnable_workspaces":0,"allocated_cpu_millicores":0,
                "allocated_memory_bytes":0,"warm_pool_reserved_slots":0,
                "profiles":["standard"],"operations":["create"]},
            "supported_contracts":[],"renewals":[],"releases":[],"terminal_reports":[],
            "future":{"must_not_reach_storage":true}
        }"#,
    )
    .expect("valid public fleet request")
}

async fn fake_function_pool(result: serde_json::Value) -> (PgPool, String) {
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
        .connect(&format!(
            "{}{}options%5Bsearch_path%5D={schema}",
            test_database_url(),
            separator
        ))
        .await
        .expect("connect scoped pool");
    let function_result = serde_json::to_string(&result).expect("serialize fake database result");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE TABLE fleet_call_audit (certificate BYTEA NOT NULL, request_digest BYTEA NOT NULL, request JSONB NOT NULL, poll_delay INTEGER NOT NULL, lease_duration INTEGER NOT NULL, receipt_retention BIGINT NOT NULL); \
         CREATE FUNCTION cp_fleet_poll(BYTEA, BYTEA, JSONB, INTEGER, INTEGER, BIGINT) RETURNS JSONB LANGUAGE plpgsql AS $$ \
         BEGIN INSERT INTO fleet_call_audit VALUES ($1, $2, $3, $4, $5, $6); RETURN '{function_result}'::jsonb; END $$"
    )))
    .execute(&pool)
    .await
    .expect("install fake fleet function");
    (pool, schema)
}

async fn independent_scoped_pool(schema: &str) -> PgPool {
    let separator = if test_database_url().contains('?') {
        '&'
    } else {
        '?'
    };
    PgPoolOptions::new()
        .max_connections(2)
        .connect(&format!(
            "{}{}options%5Bsearch_path%5D={schema}",
            test_database_url(),
            separator
        ))
        .await
        .expect("connect independent pool scoped to the migrated schema")
}

async fn independent_scoped_pool_with_application_name(
    schema: &str,
    application_name: &str,
) -> PgPool {
    let separator = if test_database_url().contains('?') {
        '&'
    } else {
        '?'
    };
    PgPoolOptions::new()
        .max_connections(2)
        .connect(&format!(
            "{}{}options%5Bsearch_path%5D={schema}&application_name={application_name}",
            test_database_url(),
            separator
        ))
        .await
        .expect("connect named independent pool scoped to the migrated schema")
}

async fn drop_schema(pool: &PgPool, schema: &str) {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP SCHEMA \"{schema}\" CASCADE"
    )))
    .execute(pool)
    .await
    .expect("drop schema");
}

async fn wait_for_fleet_poll_lock(pool: &PgPool) {
    let mut observed = false;
    for _ in 0..1_000 {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS ( \
                 SELECT 1 FROM pg_stat_activity \
                 WHERE datname = current_database() \
                   AND wait_event_type = 'Lock' \
                   AND query LIKE 'SELECT cp_fleet_poll%' \
             )",
        )
        .fetch_one(pool)
        .await
        .expect("inspect real fleet poll lock wait");
        if waiting {
            observed = true;
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(
        observed,
        "fleet poll did not reach the expected database lock barrier"
    );
}

async fn wait_for_named_fleet_poll_lock(pool: &PgPool, application_name: &str) {
    let mut observed = false;
    for _ in 0..1_000 {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS ( \
                 SELECT 1 FROM pg_stat_activity \
                 WHERE datname = current_database() \
                   AND application_name = $1 \
                   AND wait_event_type = 'Lock' \
                   AND query LIKE 'SELECT cp_fleet_poll%' \
             )",
        )
        .bind(application_name)
        .fetch_one(pool)
        .await
        .expect("inspect named real fleet poll lock wait");
        if waiting {
            observed = true;
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(
        observed,
        "{application_name} fleet poll did not reach the expected database lock barrier"
    );
}

async fn migrated_store() -> (PostgresFleetStore, PgPool, String) {
    let schema = unique_schema();
    let admin = PgPool::connect(&test_database_url())
        .await
        .expect("connect database");
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA \"{schema}\"")))
        .execute(&admin)
        .await
        .expect("create schema");
    let separator = if test_database_url().contains('?') {
        '&'
    } else {
        '?'
    };
    let pool = PgPool::connect(&format!(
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
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        "CREATE FUNCTION cp_test_complete_job_fixture() RETURNS trigger \
         LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $fixture$ \
         DECLARE v_fingerprint BYTEA; v_now TIMESTAMPTZ := clock_timestamp(); \
         BEGIN \
             IF NEW.intake_version IS NULL THEN \
                 v_fingerprint := decode(md5(NEW.tenant_id || ':' || NEW.job_id) || md5(NEW.job_id || ':' || NEW.tenant_id), 'hex'); \
                 NEW.intake_version := 1; NEW.required_profile := 'standard'; \
                 NEW.required_operation := 'create'; NEW.requested_not_before := NULL; \
                 NEW.intake_fingerprint_sha256 := v_fingerprint; NEW.submitted_at := v_now; \
                 NEW.submitted_by := 'test-fixture'; NEW.state_changed_at := v_now; \
                 NEW.state_reason := CASE NEW.state \
                     WHEN 'ready' THEN 'submitted' WHEN 'leased' THEN 'assigned' \
                     WHEN 'succeeded' THEN 'succeeded' WHEN 'failed_terminal' THEN 'terminal_failure' \
                     WHEN 'dead_letter' THEN 'attempt_limit' ELSE 'submitted' END; \
                 EXECUTE pg_catalog.format( \
                     'INSERT INTO %I.job_intake_keys VALUES ($1, $2, 1, $3, $4, NULL)', \
                     TG_TABLE_SCHEMA \
                 ) USING NEW.tenant_id, NEW.job_id, v_fingerprint, v_now; \
             END IF; \
             RETURN NEW; \
         END $fixture$"
            .to_owned(),
    ))
    .execute(&pool)
    .await
    .expect("create version-one job fixture adapter");
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        "CREATE TRIGGER cp_test_complete_job_fixture \
         BEFORE INSERT ON jobs FOR EACH ROW \
         EXECUTE FUNCTION cp_test_complete_job_fixture()"
            .to_owned(),
    ))
    .execute(&pool)
    .await
    .expect("install version-one job fixture adapter");
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        "INSERT INTO tenants (tenant_id,state,created_at,disabled_at) VALUES ('tenant-a','active',1,NULL); \
         INSERT INTO runners (runner_id,tenant_id,state,created_at,updated_at,revoked_at) VALUES ('runner-a','tenant-a','active',1,1,NULL); \
         INSERT INTO runner_certificates (certificate_sha256,runner_id,tenant_id,state,created_at,revoked_at) VALUES (decode(repeat('ab',32),'hex'),'runner-a','tenant-a','active',1,NULL)".to_owned(),
    ))
    .execute(&pool).await.expect("authorize runner");
    (
        PostgresFleetStore::new(pool.clone(), settings()),
        pool,
        schema,
    )
}

fn poll(
    sequence: u64,
    request_id: &str,
    session: Option<(&str, u64)>,
    future: bool,
) -> cp_runner_svc::ValidatedFleetPoll {
    poll_for_process(
        "550e8400-e29b-41d4-a716-446655440000",
        sequence,
        request_id,
        session,
        future,
    )
}

fn poll_for_process(
    process_instance_id: &str,
    sequence: u64,
    request_id: &str,
    session: Option<(&str, u64)>,
    future: bool,
) -> cp_runner_svc::ValidatedFleetPoll {
    poll_for_process_with_revision(
        process_instance_id,
        sequence,
        request_id,
        session,
        future,
        sequence,
    )
}

fn poll_for_process_with_revision(
    process_instance_id: &str,
    sequence: u64,
    request_id: &str,
    session: Option<(&str, u64)>,
    future: bool,
    capacity_revision: u64,
) -> cp_runner_svc::ValidatedFleetPoll {
    let session = session.map_or_else(
        || "null".to_owned(),
        |(id, generation)| format!(r#"{{"session_id":"{id}","generation":{generation}}}"#),
    );
    let future = if future {
        r#", "future":{"ignored":true}"#
    } else {
        ""
    };
    parse_poll_body(format!(r#"{{"protocol":{{"min_version":1,"max_version":1}},"process_instance_id":"{process_instance_id}","session":{session},"request_id":"{request_id}","sequence":{sequence},"capacity":{{"revision":{capacity_revision},"configured_workspace_ceiling":1,"registered_workspaces":0,"resident_workspaces":0,"runnable_workspaces":0,"allocated_cpu_millicores":0,"allocated_memory_bytes":0,"warm_pool_reserved_slots":0,"profiles":["standard"],"operations":["create"]}},"supported_contracts":[],"renewals":[],"releases":[],"terminal_reports":[] {future}}}"#).as_bytes()).expect("valid poll")
}

fn leased_poll(request_id: &str) -> cp_runner_svc::ValidatedFleetPoll {
    parse_poll_body(format!(r#"{{"protocol":{{"min_version":1,"max_version":1}},"process_instance_id":"550e8400-e29b-41d4-a716-446655440000","session":null,"request_id":"{request_id}","sequence":1,"capacity":{{"revision":1,"configured_workspace_ceiling":1,"registered_workspaces":0,"resident_workspaces":0,"runnable_workspaces":0,"allocated_cpu_millicores":0,"allocated_memory_bytes":0,"warm_pool_reserved_slots":0,"profiles":["standard"],"operations":["create"]}},"supported_contracts":[{{"id":"ne.test.job","version":"v1"}}],"renewals":[],"releases":[],"terminal_reports":[]}}"#).as_bytes()).expect("valid lease-capable poll")
}

fn contract_poll_for_process(
    process_instance_id: &str,
    sequence: u64,
    request_id: &str,
    session: Option<(&str, u64)>,
) -> cp_runner_svc::ValidatedFleetPoll {
    contract_poll_for_process_with_ceiling(process_instance_id, sequence, request_id, session, 1)
}

fn contract_poll_for_process_with_ceiling(
    process_instance_id: &str,
    sequence: u64,
    request_id: &str,
    session: Option<(&str, u64)>,
    configured_workspace_ceiling: u32,
) -> cp_runner_svc::ValidatedFleetPoll {
    let session = session.map_or_else(
        || "null".to_owned(),
        |(id, generation)| format!(r#"{{"session_id":"{id}","generation":{generation}}}"#),
    );
    parse_poll_body(format!(r#"{{"protocol":{{"min_version":1,"max_version":1}},"process_instance_id":"{process_instance_id}","session":{session},"request_id":"{request_id}","sequence":{sequence},"capacity":{{"revision":{sequence},"configured_workspace_ceiling":{configured_workspace_ceiling},"registered_workspaces":0,"resident_workspaces":0,"runnable_workspaces":0,"allocated_cpu_millicores":0,"allocated_memory_bytes":0,"warm_pool_reserved_slots":0,"profiles":["standard"],"operations":["create"]}},"supported_contracts":[{{"id":"ne.test.job","version":"v1"}}],"renewals":[],"releases":[],"terminal_reports":[]}}"#).as_bytes()).expect("valid lease-capable poll")
}

fn release_poll_for_process(
    process_instance_id: &str,
    request_id: &str,
    session_id: &str,
    job_id: &str,
    lease_id: &str,
) -> cp_runner_svc::ValidatedFleetPoll {
    parse_poll_body(format!(r#"{{"protocol":{{"min_version":1,"max_version":1}},"process_instance_id":"{process_instance_id}","session":{{"session_id":"{session_id}","generation":1}},"request_id":"{request_id}","sequence":2,"capacity":{{"revision":2,"configured_workspace_ceiling":1,"registered_workspaces":0,"resident_workspaces":0,"runnable_workspaces":0,"allocated_cpu_millicores":0,"allocated_memory_bytes":0,"warm_pool_reserved_slots":0,"profiles":["standard"],"operations":["create"]}},"supported_contracts":[{{"id":"ne.test.job","version":"v1"}}],"renewals":[],"releases":[{{"job_id":"{job_id}","lease_id":"{lease_id}","attempt_generation":1}}],"terminal_reports":[]}}"#).as_bytes()).expect("valid release poll")
}

fn lease_operation_poll_for_process(
    process_instance_id: &str,
    sequence: u64,
    request_id: &str,
    session_id: &str,
    renewals: &str,
    terminal_reports: &str,
) -> cp_runner_svc::ValidatedFleetPoll {
    lease_operation_poll_with_releases_for_process(
        process_instance_id,
        sequence,
        request_id,
        session_id,
        renewals,
        "[]",
        terminal_reports,
    )
}

fn lease_operation_poll_with_releases_for_process(
    process_instance_id: &str,
    sequence: u64,
    request_id: &str,
    session_id: &str,
    renewals: &str,
    releases: &str,
    terminal_reports: &str,
) -> cp_runner_svc::ValidatedFleetPoll {
    parse_poll_body(
        format!(
            r#"{{"protocol":{{"min_version":1,"max_version":1}},"process_instance_id":"{process_instance_id}","session":{{"session_id":"{session_id}","generation":1}},"request_id":"{request_id}","sequence":{sequence},"capacity":{{"revision":{sequence},"configured_workspace_ceiling":1,"registered_workspaces":0,"resident_workspaces":0,"runnable_workspaces":0,"allocated_cpu_millicores":0,"allocated_memory_bytes":0,"warm_pool_reserved_slots":0,"profiles":["standard"],"operations":["create"]}},"supported_contracts":[{{"id":"ne.test.job","version":"v1"}}],"renewals":{renewals},"releases":{releases},"terminal_reports":{terminal_reports}}}"#
        )
        .as_bytes(),
    )
    .expect("valid lease-operation poll")
}

fn response_identifier(value: serde_json::Value, field: &str) -> String {
    value[field]
        .as_str()
        .expect("database response has canonical identifier")
        .to_owned()
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn adapter_session_retry_and_gap_contracts_are_durable() {
    let (store, pool, schema) = migrated_store().await;
    let principal = FleetPrincipal::from_certificate_sha256([0xabu8; 32]);
    let first = poll(1, "550e8400-e29b-41d4-a716-446655440011", None, false);
    let first_outcome = store.poll(principal, &first).await.expect("first poll");
    let FleetStoreOutcome::Accepted(first_response) = first_outcome else {
        unreachable!("first poll accepted")
    };
    assert_eq!(first_response.session.generation, 1);
    assert_eq!(first_response.accepted_sequence, 1);
    let session_id = serde_json::to_value(first_response.session.clone())
        .expect("serialize database-authored session")["session_id"]
        .as_str()
        .expect("session contains canonical identifier")
        .to_owned();
    let before: i64 = sqlx::query_scalar("SELECT count(*)::BIGINT FROM runner_poll_receipts")
        .fetch_one(&pool)
        .await
        .unwrap();
    let replay_outcome = store.poll(principal, &first).await.expect("replay");
    let FleetStoreOutcome::Accepted(replay) = replay_outcome else {
        unreachable!("replay accepted")
    };
    assert_eq!(
        replay.replay_status,
        ne_protocol::fleet::FleetReplayStatus::Replayed
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*)::BIGINT FROM runner_poll_receipts")
            .fetch_one(&pool)
            .await
            .unwrap(),
        before
    );
    let gap = poll(
        3,
        "550e8400-e29b-41d4-a716-446655440013",
        Some((&session_id, 1)),
        false,
    );
    assert_eq!(
        store.poll(principal, &gap).await.unwrap(),
        FleetStoreOutcome::Rejected(FleetStoreRejection::SequenceGap {
            expected_sequence: 2,
            retry_after_ms: 5_000
        })
    );
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn adapter_exact_retry_after_closed_lease_is_obsolete_without_mutation() {
    let (store, pool, schema) = migrated_store().await;
    let principal = FleetPrincipal::from_certificate_sha256([0xabu8; 32]);
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        "SET ROLE cp_control_plane_owner; \
         INSERT INTO jobs VALUES ('tenant-a','job-obsolete','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),2,'ready',NULL); \
         RESET ROLE"
            .to_owned(),
    ))
    .execute(&pool)
    .await
    .expect("create ready compatible job fixture");
    let request = leased_poll("550e8400-e29b-41d4-a716-446655440021");

    let first_outcome = store.poll(principal, &request).await.expect("first poll");
    let FleetStoreOutcome::Accepted(first_response) = first_outcome else {
        unreachable!("first poll must receive the fixture job lease")
    };
    assert_eq!(
        first_response.replay_status,
        ne_protocol::fleet::FleetReplayStatus::Fresh
    );
    assert_eq!(first_response.leases.len(), 1);
    let lease_id = serde_json::to_value(&first_response.leases[0])
        .expect("serialize database-authored lease")
        .get("lease_id")
        .and_then(serde_json::Value::as_str)
        .expect("lease contains its canonical identifier")
        .to_owned();
    let receipt_before: (Vec<u8>, serde_json::Value) =
        sqlx::query_as("SELECT request_sha256, result_core FROM runner_poll_receipts")
            .fetch_one(&pool)
            .await
            .expect("read immutable receipt core before closing lease");

    // This is the production mutation that an exact retry must not repeat: only
    // the existing lease is closed; the receipt is deliberately left untouched.
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SET ROLE cp_control_plane_owner; \
         UPDATE job_attempts SET state = 'expired', closed_at = clock_timestamp(), \
             lease_expires_at = clock_timestamp() - interval '1 microsecond' \
         WHERE lease_id = '{lease_id}'::uuid; \
         UPDATE jobs SET state = 'ready', closed_at = NULL WHERE job_id = 'job-obsolete'; \
         RESET ROLE"
    )))
    .execute(&pool)
    .await
    .expect("deterministically close the stored lease");
    let state_before: (i64, String, String) = sqlx::query_as(
        "SELECT (SELECT count(*)::BIGINT FROM job_attempts), \
                (SELECT state FROM jobs WHERE tenant_id = 'tenant-a' AND job_id = 'job-obsolete'), \
                (SELECT state FROM job_attempts WHERE lease_id = $1::uuid)",
    )
    .bind(&lease_id)
    .fetch_one(&pool)
    .await
    .expect("capture durable state before obsolete retry");

    let retry_outcome = store.poll(principal, &request).await.expect("exact retry");
    let FleetStoreOutcome::Accepted(retry) = retry_outcome else {
        unreachable!("obsolete receipt is an accepted acknowledgement")
    };
    assert_eq!(
        retry.replay_status,
        ne_protocol::fleet::FleetReplayStatus::ReceiptObsolete
    );
    assert!(
        retry.leases.is_empty(),
        "obsolete acknowledgement returns no work"
    );
    assert_eq!(retry.session, first_response.session);
    assert_eq!(retry.request_id, first_response.request_id);
    assert_eq!(retry.accepted_sequence, first_response.accepted_sequence);
    assert_eq!(
        sqlx::query_as::<_, (Vec<u8>, serde_json::Value)>(
            "SELECT request_sha256, result_core FROM runner_poll_receipts",
        )
        .fetch_one(&pool)
        .await
        .expect("read immutable receipt core after retry"),
        receipt_before
    );
    assert_eq!(
        sqlx::query_as::<_, (i64, String, String)>(
            "SELECT (SELECT count(*)::BIGINT FROM job_attempts), \
                    (SELECT state FROM jobs WHERE tenant_id = 'tenant-a' AND job_id = 'job-obsolete'), \
                    (SELECT state FROM job_attempts WHERE lease_id = $1::uuid)",
        )
        .bind(&lease_id)
        .fetch_one(&pool)
        .await
        .expect("read durable state after retry"),
        state_before
    );
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn adapter_suspension_acknowledges_lost_response_then_allows_next_sequence() {
    let (store, pool, schema) = migrated_store().await;
    let principal = FleetPrincipal::from_certificate_sha256([0xabu8; 32]);
    let first = poll(1, "550e8400-e29b-41d4-a716-446655440031", None, false);
    let FleetStoreOutcome::Accepted(first_response) =
        store.poll(principal, &first).await.expect("first poll")
    else {
        unreachable!("first poll must accept a new session")
    };
    let session_id = serde_json::to_value(&first_response.session)
        .expect("serialize database-authored session")["session_id"]
        .as_str()
        .expect("session contains canonical identifier")
        .to_owned();
    let receipt_count: i64 =
        sqlx::query_scalar("SELECT count(*)::BIGINT FROM runner_poll_receipts")
            .fetch_one(&pool)
            .await
            .expect("count accepted receipts before suspension");

    // This is the production mutation the exact retry must not repeat: suspension
    // must acknowledge the accepted receipt, rather than disclose work or create
    // another receipt/session while the runner is suspended.
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        "SET ROLE cp_control_plane_owner; \
         UPDATE runners SET state = 'suspended' \
         WHERE tenant_id = 'tenant-a' AND runner_id = 'runner-a'; \
         RESET ROLE"
            .to_owned(),
    ))
    .execute(&pool)
    .await
    .expect("suspend runner through owner lifecycle fixture");
    let FleetStoreOutcome::Accepted(suspended) = store
        .poll(principal, &first)
        .await
        .expect("lost-response retry")
    else {
        unreachable!("suspension returns an accepted acknowledgement")
    };
    assert_eq!(
        suspended.replay_status,
        ne_protocol::fleet::FleetReplayStatus::SuspendedAcknowledgement
    );
    assert_eq!(suspended.session, first_response.session);
    assert_eq!(suspended.request_id, first_response.request_id);
    assert_eq!(suspended.accepted_sequence, 1);
    assert!(suspended.leases.is_empty(), "suspension reveals no work");
    let suspended_json = serde_json::to_value(&suspended).expect("serialize suspended response");
    assert!(suspended_json.get("job").is_none());
    assert!(suspended_json.get("terminal_reports").is_none());
    assert!(suspended_json.get("result").is_none());
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*)::BIGINT FROM runner_poll_receipts")
            .fetch_one(&pool)
            .await
            .expect("count receipts after suspended retry"),
        receipt_count
    );

    sqlx::raw_sql(sqlx::AssertSqlSafe(
        "SET ROLE cp_control_plane_owner; \
         UPDATE runners SET state = 'active' \
         WHERE tenant_id = 'tenant-a' AND runner_id = 'runner-a'; \
         RESET ROLE"
            .to_owned(),
    ))
    .execute(&pool)
    .await
    .expect("reactivate runner through owner lifecycle fixture");
    let next = poll(
        2,
        "550e8400-e29b-41d4-a716-446655440032",
        Some((&session_id, 1)),
        false,
    );
    let FleetStoreOutcome::Accepted(next_response) = store
        .poll(principal, &next)
        .await
        .expect("next contiguous poll")
    else {
        unreachable!("reactivated runner accepts the next sequence")
    };
    assert_eq!(
        next_response.replay_status,
        ne_protocol::fleet::FleetReplayStatus::Fresh
    );
    assert_eq!(next_response.session, first_response.session);
    assert_eq!(next_response.accepted_sequence, 2);
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT last_sequence FROM runner_sessions WHERE session_id = $1::uuid",
        )
        .bind(&session_id)
        .fetch_one(&pool)
        .await
        .expect("read durable next sequence"),
        2
    );
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn adapter_takeover_fences_tombstone_and_prevents_known_process_oscillation() {
    let (store, pool, schema) = migrated_store().await;
    let principal = FleetPrincipal::from_certificate_sha256([0xabu8; 32]);
    let first_process = "550e8400-e29b-41d4-a716-446655440041";
    let second_process = "550e8400-e29b-41d4-a716-446655440042";
    let first = poll_for_process(
        first_process,
        1,
        "550e8400-e29b-41d4-a716-446655440043",
        None,
        false,
    );
    let FleetStoreOutcome::Accepted(first_response) = store
        .poll(principal, &first)
        .await
        .expect("first process poll")
    else {
        unreachable!("first process opens generation one")
    };
    let first_session_id = serde_json::to_value(&first_response.session)
        .expect("serialize first session")["session_id"]
        .as_str()
        .expect("first session has canonical identifier")
        .to_owned();

    // This is the production mutation the second process must make atomically:
    // it closes the old process/session and becomes the only active owner after
    // the server-side five-second takeover boundary.
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SET ROLE cp_control_plane_owner; \
         UPDATE runner_sessions SET opened_at = clock_timestamp() - interval '5 seconds' \
         WHERE session_id = '{first_session_id}'::uuid; \
         RESET ROLE"
    )))
    .execute(&pool)
    .await
    .expect("make first session takeover-eligible at the exact boundary");
    let second = poll_for_process(
        second_process,
        1,
        "550e8400-e29b-41d4-a716-446655440044",
        None,
        false,
    );
    let FleetStoreOutcome::Accepted(second_response) = store
        .poll(principal, &second)
        .await
        .expect("second process takeover")
    else {
        unreachable!("second process takes over")
    };
    assert_eq!(second_response.session.generation, 2);
    let second_session_id = serde_json::to_value(&second_response.session)
        .expect("serialize second session")["session_id"]
        .as_str()
        .expect("second session has canonical identifier")
        .to_owned();
    assert_eq!(
        store
            .poll(
                principal,
                &poll_for_process(
                    first_process,
                    2,
                    "550e8400-e29b-41d4-a716-446655440045",
                    Some((&first_session_id, 1)),
                    false,
                ),
            )
            .await
            .expect("fenced first-process poll"),
        FleetStoreOutcome::Rejected(FleetStoreRejection::SessionFenced)
    );

    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SET ROLE cp_control_plane_owner; \
         UPDATE runner_sessions SET opened_at = clock_timestamp() - interval '2 days 1 second', \
             closed_at = clock_timestamp() - interval '2 days' WHERE session_id = '{first_session_id}'::uuid; \
         UPDATE runner_poll_receipts SET expires_at = clock_timestamp() - interval '1 microsecond' \
             WHERE process_instance_id = '550e8400-e29b-41d4-a716-446655440041'::uuid; \
         RESET ROLE"
    )))
    .execute(&pool)
    .await
    .expect("make old detail rows eligible for store maintenance");
    let maintenance = store
        .maintain(MaintenanceLimits {
            receipt_rows: 10,
            other_rows: 10,
        })
        .await
        .expect("maintain through production store");
    assert_eq!(maintenance.sessions_deleted, 1);
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*)::BIGINT FROM runner_sessions WHERE session_id = $1::uuid",
        )
        .bind(&first_session_id)
        .fetch_one(&pool)
        .await
        .expect("old detailed session is removed"),
        0
    );

    assert_eq!(
        store
            .poll(
                principal,
                &poll_for_process(
                    first_process,
                    1,
                    "550e8400-e29b-41d4-a716-446655440046",
                    None,
                    false,
                ),
            )
            .await
            .expect("closed process retry"),
        FleetStoreOutcome::Rejected(FleetStoreRejection::SessionFenced)
    );
    let FleetStoreOutcome::Accepted(second_next) = store
        .poll(
            principal,
            &poll_for_process(
                second_process,
                2,
                "550e8400-e29b-41d4-a716-446655440047",
                Some((&second_session_id, 2)),
                false,
            ),
        )
        .await
        .expect("current process next sequence")
    else {
        unreachable!("known current process remains the sole owner")
    };
    assert_eq!(second_next.session, second_response.session);
    assert_eq!(second_next.accepted_sequence, 2);
    let process_ranges: Vec<(String, i64, i64, bool)> = sqlx::query_as(
        "SELECT process_instance_id::TEXT, first_session_generation, last_session_generation, closed_at IS NOT NULL \
         FROM runner_process_instances ORDER BY process_instance_id",
    )
    .fetch_all(&pool)
    .await
    .expect("read durable process tombstone ranges");
    assert_eq!(
        process_ranges,
        vec![
            (first_process.to_owned(), 1, 1, true),
            (second_process.to_owned(), 2, 2, false),
        ]
    );
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn adapter_request_identity_conflicts_on_known_content_and_replays_unknown_content() {
    let (store, pool, schema) = migrated_store().await;
    let principal = FleetPrincipal::from_certificate_sha256([0xabu8; 32]);
    let request_id = "550e8400-e29b-41d4-a716-446655440051";
    let accepted = poll(1, request_id, None, false);
    let FleetStoreOutcome::Accepted(fresh) =
        store.poll(principal, &accepted).await.expect("first poll")
    else {
        unreachable!("first request is accepted")
    };
    let receipt_before: (i64, serde_json::Value) =
        sqlx::query_as("SELECT count(*)::BIGINT, (SELECT result_core FROM runner_poll_receipts)")
            .fetch_one(&pool)
            .await
            .expect("capture immutable accepted receipt");

    // This production mutation must be rejected: a reused request ID with a
    // changed known capacity revision must not replace its accepted receipt.
    let changed_known = poll_for_process_with_revision(
        "550e8400-e29b-41d4-a716-446655440000",
        1,
        request_id,
        None,
        false,
        2,
    );
    assert_ne!(accepted.request_sha256(), changed_known.request_sha256());
    assert_eq!(
        store
            .poll(principal, &changed_known)
            .await
            .expect("changed-known receipt identity"),
        FleetStoreOutcome::Rejected(FleetStoreRejection::RequestConflict)
    );

    // Unknown input is intentionally excluded from the canonical public request;
    // changing only it must replay the original immutable accepted response.
    let changed_unknown = poll(1, request_id, None, true);
    assert_eq!(accepted.known_json(), changed_unknown.known_json());
    assert_eq!(accepted.request_sha256(), changed_unknown.request_sha256());
    let FleetStoreOutcome::Accepted(replay) = store
        .poll(principal, &changed_unknown)
        .await
        .expect("changed-unknown replay")
    else {
        unreachable!("unknown-only variation replays")
    };
    assert_eq!(
        replay.replay_status,
        ne_protocol::fleet::FleetReplayStatus::Replayed
    );
    assert_eq!(replay.session, fresh.session);
    assert_eq!(replay.request_id, fresh.request_id);
    assert_eq!(replay.accepted_sequence, fresh.accepted_sequence);
    assert_eq!(replay.leases, fresh.leases);
    assert_eq!(
        sqlx::query_as::<_, (i64, serde_json::Value)>(
            "SELECT count(*)::BIGINT, (SELECT result_core FROM runner_poll_receipts)",
        )
        .fetch_one(&pool)
        .await
        .expect("receipt remains immutable after both retries"),
        receipt_before
    );
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn adapter_concurrent_same_sequence_replays_exact_identity_and_rejects_distinct_identity() {
    let (store, pool, schema) = migrated_store().await;
    let principal = FleetPrincipal::from_certificate_sha256([0xabu8; 32]);
    let process_id = "550e8400-e29b-41d4-a716-446655440061";
    let FleetStoreOutcome::Accepted(opened) = store
        .poll(
            principal,
            &poll_for_process(
                process_id,
                1,
                "550e8400-e29b-41d4-a716-446655440062",
                None,
                false,
            ),
        )
        .await
        .expect("open concurrent-race session")
    else {
        unreachable!("first process request opens a session")
    };
    let session_id =
        serde_json::to_value(&opened.session).expect("serialize opened session")["session_id"]
            .as_str()
            .expect("opened session has canonical identifier")
            .to_owned();
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        "SET ROLE cp_control_plane_owner; \
         INSERT INTO jobs VALUES \
         ('tenant-a','job-concurrent-a','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),2,'ready',NULL); \
         RESET ROLE"
            .to_owned(),
    ))
    .execute(&pool)
    .await
    .expect("create two compatible assignment fixtures");

    // The production mutation under test is an assignment plus receipt and
    // sequence advance. The barrier releases exact duplicate calls together;
    // only one may make that mutation and the other must replay it.
    let duplicate_a = contract_poll_for_process_with_ceiling(
        process_id,
        2,
        "550e8400-e29b-41d4-a716-446655440063",
        Some((&session_id, 1)),
        2,
    );
    let duplicate_b = contract_poll_for_process_with_ceiling(
        process_id,
        2,
        "550e8400-e29b-41d4-a716-446655440063",
        Some((&session_id, 1)),
        2,
    );
    let duplicate_barrier = Arc::new(Barrier::new(3));
    let duplicate_first_store = store.clone();
    let duplicate_first_barrier = duplicate_barrier.clone();
    let duplicate_first = tokio::spawn(async move {
        duplicate_first_barrier.wait().await;
        duplicate_first_store
            .poll(
                FleetPrincipal::from_certificate_sha256([0xabu8; 32]),
                &duplicate_a,
            )
            .await
    });
    let duplicate_second_store = store.clone();
    let duplicate_second_barrier = duplicate_barrier.clone();
    let duplicate_second = tokio::spawn(async move {
        duplicate_second_barrier.wait().await;
        duplicate_second_store
            .poll(
                FleetPrincipal::from_certificate_sha256([0xabu8; 32]),
                &duplicate_b,
            )
            .await
    });
    duplicate_barrier.wait().await;
    let duplicate_outcomes = [
        duplicate_first
            .await
            .expect("join first duplicate poll")
            .expect("first duplicate store poll"),
        duplicate_second
            .await
            .expect("join second duplicate poll")
            .expect("second duplicate store poll"),
    ];
    let mut fresh_leases = 0;
    let mut replay_leases = 0;
    for outcome in duplicate_outcomes {
        let FleetStoreOutcome::Accepted(response) = outcome else {
            unreachable!("same request identity never rejects")
        };
        match response.replay_status {
            ne_protocol::fleet::FleetReplayStatus::Fresh => fresh_leases += response.leases.len(),
            ne_protocol::fleet::FleetReplayStatus::Replayed => {
                replay_leases += response.leases.len();
            }
            other => unreachable!("unexpected duplicate replay class: {other:?}"),
        }
    }
    assert_eq!(fresh_leases, 1);
    assert_eq!(replay_leases, 1);
    assert_eq!(
        sqlx::query_as::<_, (i64, i64, i64, i64)>(
            "SELECT (SELECT count(*)::BIGINT FROM runner_poll_receipts), \
                    (SELECT count(*)::BIGINT FROM job_attempts), \
                    (SELECT last_sequence FROM runner_sessions WHERE session_id = $1::uuid), \
                    (SELECT count(*)::BIGINT FROM job_attempts WHERE terminal_result_code IS NOT NULL)",
        )
        .bind(&session_id)
        .fetch_one(&pool)
        .await
        .expect("read durable state after exact duplicate race"),
        (2, 1, 2, 0)
    );

    sqlx::raw_sql(sqlx::AssertSqlSafe(
        "SET ROLE cp_control_plane_owner; \
         INSERT INTO jobs VALUES \
         ('tenant-a','job-concurrent-b','ne.test.job','v1',decode(repeat('44',32),'hex'),1,0,clock_timestamp(),2,'ready',NULL); \
         RESET ROLE"
            .to_owned(),
    ))
    .execute(&pool)
    .await
    .expect("create the distinct-identity race assignment fixture");
    let distinct_a = contract_poll_for_process_with_ceiling(
        process_id,
        3,
        "550e8400-e29b-41d4-a716-446655440064",
        Some((&session_id, 1)),
        2,
    );
    let distinct_b = contract_poll_for_process_with_ceiling(
        process_id,
        3,
        "550e8400-e29b-41d4-a716-446655440065",
        Some((&session_id, 1)),
        2,
    );
    let distinct_barrier = Arc::new(Barrier::new(3));
    let distinct_first_store = store.clone();
    let distinct_first_barrier = distinct_barrier.clone();
    let distinct_first = tokio::spawn(async move {
        distinct_first_barrier.wait().await;
        distinct_first_store
            .poll(
                FleetPrincipal::from_certificate_sha256([0xabu8; 32]),
                &distinct_a,
            )
            .await
    });
    let distinct_second_store = store.clone();
    let distinct_second_barrier = distinct_barrier.clone();
    let distinct_second = tokio::spawn(async move {
        distinct_second_barrier.wait().await;
        distinct_second_store
            .poll(
                FleetPrincipal::from_certificate_sha256([0xabu8; 32]),
                &distinct_b,
            )
            .await
    });
    distinct_barrier.wait().await;
    let distinct_outcomes = [
        distinct_first
            .await
            .expect("join first distinct poll")
            .expect("first distinct store poll"),
        distinct_second
            .await
            .expect("join second distinct poll")
            .expect("second distinct store poll"),
    ];
    let mut distinct_fresh = 0;
    let mut distinct_gap = 0;
    for outcome in distinct_outcomes {
        match outcome {
            FleetStoreOutcome::Accepted(response)
                if response.replay_status == ne_protocol::fleet::FleetReplayStatus::Fresh =>
            {
                distinct_fresh += 1;
                assert_eq!(response.leases.len(), 1);
            }
            FleetStoreOutcome::Rejected(FleetStoreRejection::SequenceGap {
                expected_sequence: 4,
                retry_after_ms: 5_000,
            }) => distinct_gap += 1,
            other => unreachable!("unexpected distinct-identity race result: {other:?}"),
        }
    }
    assert_eq!(distinct_fresh, 1);
    assert_eq!(distinct_gap, 1);
    assert_eq!(
        sqlx::query_as::<_, (i64, i64, i64, i64)>(
            "SELECT (SELECT count(*)::BIGINT FROM runner_poll_receipts), \
                    (SELECT count(*)::BIGINT FROM job_attempts), \
                    (SELECT last_sequence FROM runner_sessions WHERE session_id = $1::uuid), \
                    (SELECT count(*)::BIGINT FROM job_attempts WHERE terminal_result_code IS NOT NULL)",
        )
        .bind(&session_id)
        .fetch_one(&pool)
        .await
        .expect("read durable state after distinct-identity race"),
        (3, 2, 3, 0)
    );
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn adapter_two_runners_never_create_two_current_attempts_for_one_job() {
    let (store, pool, schema) = migrated_store().await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        "INSERT INTO runners (runner_id,tenant_id,state,created_at,updated_at,revoked_at) \
         VALUES ('runner-b','tenant-a','active',1,1,NULL); \
         INSERT INTO runner_certificates (certificate_sha256,runner_id,tenant_id,state,created_at,revoked_at) \
         VALUES (decode(repeat('bc',32),'hex'),'runner-b','tenant-a','active',1,NULL); \
         SET ROLE cp_control_plane_owner; \
         INSERT INTO jobs VALUES ('tenant-a','job-two-runners','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),2,'ready',NULL); \
         RESET ROLE"
            .to_owned(),
    ))
    .execute(&pool)
    .await
    .expect("create second authorized runner and one ready job");
    // The production mutation is lease insertion plus job state change. These
    // two real runner polls start together; only one may lease this job.
    let barrier = Arc::new(Barrier::new(3));
    let first_store = store.clone();
    let first_barrier = barrier.clone();
    let first = tokio::spawn(async move {
        first_barrier.wait().await;
        first_store
            .poll(
                FleetPrincipal::from_certificate_sha256([0xabu8; 32]),
                &contract_poll_for_process(
                    "550e8400-e29b-41d4-a716-446655440071",
                    1,
                    "550e8400-e29b-41d4-a716-446655440072",
                    None,
                ),
            )
            .await
    });
    let second_store = store.clone();
    let second_barrier = barrier.clone();
    let second = tokio::spawn(async move {
        second_barrier.wait().await;
        second_store
            .poll(
                FleetPrincipal::from_certificate_sha256([0xbcu8; 32]),
                &contract_poll_for_process(
                    "550e8400-e29b-41d4-a716-446655440073",
                    1,
                    "550e8400-e29b-41d4-a716-446655440074",
                    None,
                ),
            )
            .await
    });
    barrier.wait().await;
    let outcomes = [
        first
            .await
            .expect("join first runner poll")
            .expect("first runner poll"),
        second
            .await
            .expect("join second runner poll")
            .expect("second runner poll"),
    ];
    let mut accepted = 0;
    let mut assigned = 0;
    for outcome in outcomes {
        let FleetStoreOutcome::Accepted(response) = outcome else {
            unreachable!("two authorized runners each receive a valid poll response")
        };
        assert_eq!(
            response.replay_status,
            ne_protocol::fleet::FleetReplayStatus::Fresh
        );
        accepted += 1;
        assigned += response.leases.len();
    }
    assert_eq!(accepted, 2);
    assert_eq!(assigned, 1);
    assert_eq!(
        sqlx::query_as::<_, (i64, i64, i64, String)>(
            "SELECT (SELECT count(*)::BIGINT FROM job_attempts WHERE state = 'leased'), \
                    (SELECT count(*)::BIGINT FROM job_attempts WHERE job_id = 'job-two-runners'), \
                    (SELECT count(*)::BIGINT FROM runner_capacity_current), \
                    (SELECT state FROM jobs WHERE tenant_id = 'tenant-a' AND job_id = 'job-two-runners')",
        )
        .fetch_one(&pool)
        .await
        .expect("read durable single-assignment state"),
        (1, 1, 2, "leased".to_owned())
    );
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn adapter_release_never_returns_the_released_job_in_the_same_response() {
    let (store, pool, schema) = migrated_store().await;
    let principal = FleetPrincipal::from_certificate_sha256([0xabu8; 32]);
    let process_id = "550e8400-e29b-41d4-a716-446655440081";
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        "SET ROLE cp_control_plane_owner; \
         INSERT INTO jobs VALUES ('tenant-a','job-release','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),2,'ready',NULL); \
         RESET ROLE"
            .to_owned(),
    ))
    .execute(&pool)
    .await
    .expect("create release fixture job");
    let FleetStoreOutcome::Accepted(first) = store
        .poll(
            principal,
            &contract_poll_for_process(process_id, 1, "550e8400-e29b-41d4-a716-446655440082", None),
        )
        .await
        .expect("lease the release fixture job")
    else {
        unreachable!("first poll receives the fixture lease")
    };
    assert_eq!(first.leases.len(), 1);
    assert_eq!(first.effects().assigned_leases(), 1);
    let session_id = serde_json::to_value(&first.session).expect("serialize session")["session_id"]
        .as_str()
        .expect("session identifier")
        .to_owned();
    let lease_id = serde_json::to_value(&first.leases[0]).expect("serialize lease")["lease_id"]
        .as_str()
        .expect("lease identifier")
        .to_owned();
    assert_eq!(
        sqlx::query_as::<_, (String, bool)>(
            "SELECT state_reason, state_changed_at >= submitted_at FROM jobs WHERE job_id = 'job-release'",
        )
        .fetch_one(&pool)
        .await
        .expect("read assignment lifecycle metadata"),
        ("assigned".to_owned(), true)
    );
    // The production mutation is release-to-ready. Candidate selection must
    // remain pre-release, so this same response cannot lease the released job.
    let FleetStoreOutcome::Accepted(released) = store
        .poll(
            principal,
            &release_poll_for_process(
                process_id,
                "550e8400-e29b-41d4-a716-446655440083",
                &session_id,
                "job-release",
                &lease_id,
            ),
        )
        .await
        .expect("release poll")
    else {
        unreachable!("live release is accepted")
    };
    assert!(
        released.leases.is_empty(),
        "released job is not returned again"
    );
    assert_eq!(released.effects().released_leases(), 1);
    assert_eq!(
        sqlx::query_as::<_, (String, String, bool, String, i64)>(
            "SELECT (SELECT state FROM jobs WHERE tenant_id = 'tenant-a' AND job_id = 'job-release'), \
                    (SELECT state_reason FROM jobs WHERE tenant_id = 'tenant-a' AND job_id = 'job-release'), \
                    (SELECT state_changed_at >= submitted_at FROM jobs WHERE tenant_id = 'tenant-a' AND job_id = 'job-release'), \
                    (SELECT state FROM job_attempts WHERE lease_id = $1::uuid), \
                    (SELECT count(*)::BIGINT FROM job_attempts WHERE state = 'leased')",
        )
        .bind(&lease_id)
        .fetch_one(&pool)
        .await
        .expect("read durable release state"),
        (
            "ready".to_owned(),
            "released".to_owned(),
            true,
            "released".to_owned(),
            0,
        )
    );
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn adapter_assignment_failure_rolls_back_capacity_and_lease_state_together() {
    let (store, pool, schema) = migrated_store().await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "GRANT CREATE ON SCHEMA \"{schema}\" TO cp_control_plane_owner; \
         SET ROLE cp_control_plane_owner; \
         INSERT INTO jobs VALUES ('tenant-a','job-rollback','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),2,'ready',NULL); \
         CREATE FUNCTION cp_fleet_test_fail_after_capacity() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN RAISE EXCEPTION 'controlled test assignment failure'; END $$; \
         CREATE TRIGGER cp_fleet_test_fail_after_capacity \
         BEFORE INSERT ON job_attempts FOR EACH ROW EXECUTE FUNCTION cp_fleet_test_fail_after_capacity(); \
         RESET ROLE"
    )))
    .execute(&pool)
    .await
    .expect("install database-controlled post-capacity assignment failure");
    let before: (i64, i64, i64, i64, i64, String) = sqlx::query_as(
        "SELECT (SELECT count(*)::BIGINT FROM runner_process_instances), \
                (SELECT count(*)::BIGINT FROM runner_sessions), \
                (SELECT count(*)::BIGINT FROM runner_capacity_current), \
                (SELECT count(*)::BIGINT FROM runner_poll_receipts), \
                (SELECT count(*)::BIGINT FROM job_attempts), \
                (SELECT state FROM jobs WHERE tenant_id = 'tenant-a' AND job_id = 'job-rollback')",
    )
    .fetch_one(&pool)
    .await
    .expect("capture durable state before faulted assignment");
    // This fault is reached after capacity upsert and before the lease receipt;
    // a partial transaction would leak capacity or a job/attempt state change.
    let error = store
        .poll(
            FleetPrincipal::from_certificate_sha256([0xabu8; 32]),
            &contract_poll_for_process(
                "550e8400-e29b-41d4-a716-446655440091",
                1,
                "550e8400-e29b-41d4-a716-446655440092",
                None,
            ),
        )
        .await
        .expect_err("post-capacity assignment trigger aborts the real transaction");
    assert_eq!(error, FleetStoreError::Internal);
    assert_eq!(
        sqlx::query_as::<_, (i64, i64, i64, i64, i64, String)>(
            "SELECT (SELECT count(*)::BIGINT FROM runner_process_instances), \
                    (SELECT count(*)::BIGINT FROM runner_sessions), \
                    (SELECT count(*)::BIGINT FROM runner_capacity_current), \
                    (SELECT count(*)::BIGINT FROM runner_poll_receipts), \
                    (SELECT count(*)::BIGINT FROM job_attempts), \
                    (SELECT state FROM jobs WHERE tenant_id = 'tenant-a' AND job_id = 'job-rollback')",
        )
        .fetch_one(&pool)
        .await
        .expect("read durable state after faulted assignment"),
        before
    );
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn adapter_renewal_is_live_only_and_terminal_report_at_exact_expiry_is_stale() {
    let (store, pool, schema) = migrated_store().await;
    let principal = FleetPrincipal::from_certificate_sha256([0xabu8; 32]);
    let process_id = "550e8400-e29b-41d4-a716-446655440101";
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        "SET ROLE cp_control_plane_owner; \
         INSERT INTO jobs VALUES ('tenant-a','job-expiry-boundary','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),2,'ready',NULL); \
         RESET ROLE"
            .to_owned(),
    ))
    .execute(&pool)
    .await
    .expect("create exact-expiry job fixture");
    let FleetStoreOutcome::Accepted(first) = store
        .poll(
            principal,
            &contract_poll_for_process(process_id, 1, "550e8400-e29b-41d4-a716-446655440102", None),
        )
        .await
        .expect("lease exact-expiry job")
    else {
        unreachable!("first poll must receive the fixture lease")
    };
    let session_id = response_identifier(
        serde_json::to_value(&first.session).expect("serialize database-authored session"),
        "session_id",
    );
    let lease_id = response_identifier(
        serde_json::to_value(&first.leases[0]).expect("serialize database-authored lease"),
        "lease_id",
    );

    sqlx::query("UPDATE job_attempts SET lease_expires_at = clock_timestamp() + interval '1 minute' WHERE lease_id = $1::uuid")
        .bind(&lease_id)
        .execute(&pool)
        .await
        .expect("make lease deterministically live before renewal");
    let renewal = format!(
        r#"[{{"job_id":"job-expiry-boundary","lease_id":"{lease_id}","attempt_generation":1}}]"#
    );
    let FleetStoreOutcome::Accepted(renewed) = store
        .poll(
            principal,
            &lease_operation_poll_for_process(
                process_id,
                2,
                "550e8400-e29b-41d4-a716-446655440103",
                &session_id,
                &renewal,
                "[]",
            ),
        )
        .await
        .expect("renewal before expiry is accepted")
    else {
        unreachable!("live renewal has an accepted response")
    };
    assert_eq!(renewed.accepted_sequence, 2);
    assert_eq!(renewed.effects().renewed_leases(), 1);
    assert!(
        sqlx::query_scalar::<_, bool>(
            "SELECT lease_expires_at > clock_timestamp() FROM job_attempts WHERE lease_id = $1::uuid",
        )
        .bind(&lease_id)
        .fetch_one(&pool)
        .await
        .expect("read renewed lease expiry"),
        "renewal extends the live lease from authoritative server time"
    );

    // This is the production mutation that must be fenced: an old worker must
    // not complete an attempt once its server-owned lease reaches its boundary.
    sqlx::query(
        "UPDATE job_attempts SET lease_expires_at = clock_timestamp() WHERE lease_id = $1::uuid",
    )
    .bind(&lease_id)
    .execute(&pool)
    .await
    .expect("put stored lease at the exact server-side expiry boundary");
    let report = format!(
        r#"[{{"job_id":"job-expiry-boundary","lease_id":"{lease_id}","attempt_generation":1,"outcome":"succeeded","result_code":"DONE","cpu_milliseconds":7,"output_bytes":9}}]"#
    );
    assert_eq!(
        store
            .poll(
                principal,
                &lease_operation_poll_for_process(
                    process_id,
                    3,
                    "550e8400-e29b-41d4-a716-446655440104",
                    &session_id,
                    "[]",
                    &report,
                ),
            )
            .await,
        Err(FleetStoreError::Internal),
        "completion at exact expiry must not replace the current durable lease state"
    );
    assert_eq!(
        sqlx::query_as::<_, (String, Option<String>)>(
            "SELECT state, terminal_result_code FROM job_attempts WHERE lease_id = $1::uuid",
        )
        .bind(&lease_id)
        .fetch_one(&pool)
        .await
        .expect("read exact-expiry durable state"),
        ("leased".to_owned(), None),
        "failed completion leaves no terminal result"
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT last_sequence FROM runner_sessions WHERE tenant_id = 'tenant-a' AND runner_id = 'runner-a'",
        )
        .fetch_one(&pool)
        .await
        .expect("read sequence after failed exact-expiry completion"),
        2,
        "failed completion rolls back its sequence"
    );
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn adapter_terminal_result_is_idempotent_but_conflicting_result_is_rejected() {
    let (store, pool, schema) = migrated_store().await;
    let principal = FleetPrincipal::from_certificate_sha256([0xabu8; 32]);
    let process_id = "550e8400-e29b-41d4-a716-446655440111";
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        "SET ROLE cp_control_plane_owner; \
         INSERT INTO jobs VALUES ('tenant-a','job-terminal-idempotency','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),2,'ready',NULL); \
         RESET ROLE"
            .to_owned(),
    ))
    .execute(&pool)
    .await
    .expect("create terminal-idempotency job fixture");
    let FleetStoreOutcome::Accepted(first) = store
        .poll(
            principal,
            &contract_poll_for_process(process_id, 1, "550e8400-e29b-41d4-a716-446655440112", None),
        )
        .await
        .expect("lease terminal-idempotency job")
    else {
        unreachable!("first poll receives fixture lease")
    };
    assert_eq!(first.effects().assigned_leases(), 1);
    assert_eq!(first.effects().completed_leases(), 0);
    let session_id = response_identifier(
        serde_json::to_value(&first.session).expect("serialize database-authored session"),
        "session_id",
    );
    let lease_id = response_identifier(
        serde_json::to_value(&first.leases[0]).expect("serialize database-authored lease"),
        "lease_id",
    );
    let exact_report = format!(
        r#"[{{"job_id":"job-terminal-idempotency","lease_id":"{lease_id}","attempt_generation":1,"outcome":"succeeded","result_code":"DONE","cpu_milliseconds":7,"output_bytes":9}}]"#
    );
    let FleetStoreOutcome::Accepted(completed) = store
        .poll(
            principal,
            &lease_operation_poll_for_process(
                process_id,
                2,
                "550e8400-e29b-41d4-a716-446655440113",
                &session_id,
                "[]",
                &exact_report,
            ),
        )
        .await
        .expect("first terminal report completes live attempt")
    else {
        unreachable!("first terminal report is accepted")
    };
    assert_eq!(completed.accepted_sequence, 2);
    assert_eq!(completed.effects().completed_leases(), 1);
    assert_eq!(
        sqlx::query_as::<_, (String, String, bool)>(
            "SELECT state, state_reason, state_changed_at >= submitted_at \
             FROM jobs WHERE job_id = 'job-terminal-idempotency'",
        )
        .fetch_one(&pool)
        .await
        .expect("read success lifecycle metadata"),
        ("succeeded".to_owned(), "succeeded".to_owned(), true)
    );
    let terminal_before: (String, String, i64, i64, i64) = sqlx::query_as(
        "SELECT state, terminal_result_code, cpu_milliseconds, output_bytes, \
                (SELECT count(*)::BIGINT FROM job_attempts WHERE job_id = 'job-terminal-idempotency') \
         FROM job_attempts WHERE lease_id = $1::uuid",
    )
    .bind(&lease_id)
    .fetch_one(&pool)
    .await
    .expect("capture completed immutable terminal result");

    // This retry is intentionally a new poll receipt. The production mutation
    // under test is terminal-field replacement, which must be a no-op when all
    // terminal fields are identical and must never create another attempt.
    let FleetStoreOutcome::Accepted(duplicate) = store
        .poll(
            principal,
            &lease_operation_poll_for_process(
                process_id,
                3,
                "550e8400-e29b-41d4-a716-446655440114",
                &session_id,
                "[]",
                &exact_report,
            ),
        )
        .await
        .expect("identical terminal result is idempotently acknowledged")
    else {
        unreachable!("identical terminal report has an accepted response")
    };
    assert_eq!(duplicate.accepted_sequence, 3);
    assert_eq!(duplicate.effects().completed_leases(), 0);
    assert_eq!(
        sqlx::query_as::<_, (String, String, i64, i64, i64)>(
            "SELECT state, terminal_result_code, cpu_milliseconds, output_bytes, \
                    (SELECT count(*)::BIGINT FROM job_attempts WHERE job_id = 'job-terminal-idempotency') \
             FROM job_attempts WHERE lease_id = $1::uuid",
        )
        .bind(&lease_id)
        .fetch_one(&pool)
        .await
        .expect("read terminal result after exact duplicate"),
        terminal_before,
        "exact duplicate terminal report creates no attempt and changes no immutable result field"
    );
    let conflicting_report = exact_report.replace("\"DONE\"", "\"DIFFERENT\"");
    assert_eq!(
        store
            .poll(
                principal,
                &lease_operation_poll_for_process(
                    process_id,
                    4,
                    "550e8400-e29b-41d4-a716-446655440115",
                    &session_id,
                    "[]",
                    &conflicting_report,
                ),
            )
            .await,
        Err(FleetStoreError::Internal),
        "conflicting terminal result is rejected without replacing the immutable result"
    );
    assert_eq!(
        sqlx::query_as::<_, (String, String, i64, i64, i64)>(
            "SELECT state, terminal_result_code, cpu_milliseconds, output_bytes, \
                    (SELECT count(*)::BIGINT FROM job_attempts WHERE job_id = 'job-terminal-idempotency') \
             FROM job_attempts WHERE lease_id = $1::uuid",
        )
        .bind(&lease_id)
        .fetch_one(&pool)
        .await
        .expect("read terminal result after conflicting retry"),
        ("succeeded".to_owned(), "DONE".to_owned(), 7, 9, 1),
        "conflicting terminal report rolls back capacity, receipt, and immutable result"
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT last_sequence FROM runner_sessions WHERE tenant_id = 'tenant-a' AND runner_id = 'runner-a'",
        )
        .fetch_one(&pool)
        .await
        .expect("read sequence after conflicting terminal result"),
        3,
        "conflicting terminal report rolls back its sequence"
    );
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn adapter_expiry_requeues_once_then_dead_letters_at_the_maximum_attempt() {
    let (store, pool, schema) = migrated_store().await;
    let principal = FleetPrincipal::from_certificate_sha256([0xabu8; 32]);
    let process_id = "550e8400-e29b-41d4-a716-446655440121";
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        "SET ROLE cp_control_plane_owner; \
         INSERT INTO jobs VALUES ('tenant-a','job-expiry-requeue','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),2,'ready',NULL); \
         RESET ROLE"
            .to_owned(),
    ))
    .execute(&pool)
    .await
    .expect("create bounded retry job fixture");
    let FleetStoreOutcome::Accepted(first) = store
        .poll(
            principal,
            &contract_poll_for_process(process_id, 1, "550e8400-e29b-41d4-a716-446655440122", None),
        )
        .await
        .expect("lease first retry generation")
    else {
        unreachable!("initial retry job lease")
    };
    let session_id = response_identifier(
        serde_json::to_value(&first.session).expect("serialize database-authored session"),
        "session_id",
    );
    let first_lease = response_identifier(
        serde_json::to_value(&first.leases[0]).expect("serialize database-authored lease"),
        "lease_id",
    );
    sqlx::query(
        "UPDATE job_attempts SET lease_expires_at = clock_timestamp() WHERE lease_id = $1::uuid",
    )
    .bind(&first_lease)
    .execute(&pool)
    .await
    .expect("expire generation one at server time");
    let FleetStoreOutcome::Accepted(recovered_once) = store
        .poll(
            principal,
            &contract_poll_for_process(
                process_id,
                2,
                "550e8400-e29b-41d4-a716-446655440123",
                Some((&session_id, 1)),
            ),
        )
        .await
        .expect("recover first expired lease")
    else {
        unreachable!("recovery poll is accepted")
    };
    assert!(
        recovered_once.leases.is_empty(),
        "recovered job was not in the pre-time candidate set"
    );
    assert_eq!(
        sqlx::query_as::<_, (String, String, bool, String, i64)>(
            "SELECT (SELECT state FROM jobs WHERE job_id = 'job-expiry-requeue'), \
                    (SELECT state_reason FROM jobs WHERE job_id = 'job-expiry-requeue'), \
                    (SELECT state_changed_at >= submitted_at FROM jobs WHERE job_id = 'job-expiry-requeue'), \
                    (SELECT state FROM job_attempts WHERE lease_id = $1::uuid), \
                    (SELECT count(*)::BIGINT FROM job_attempts WHERE job_id = 'job-expiry-requeue')",
        ).bind(&first_lease).fetch_one(&pool).await.expect("read once-requeued state"),
        (
            "ready".to_owned(),
            "lease_expired".to_owned(),
            true,
            "expired".to_owned(),
            1,
        )
    );
    let FleetStoreOutcome::Accepted(second) = store
        .poll(
            principal,
            &contract_poll_for_process(
                process_id,
                3,
                "550e8400-e29b-41d4-a716-446655440124",
                Some((&session_id, 1)),
            ),
        )
        .await
        .expect("lease second retry generation")
    else {
        unreachable!("second generation is assigned")
    };
    assert_eq!(second.leases.len(), 1);
    let second_lease = response_identifier(
        serde_json::to_value(&second.leases[0]).expect("serialize database-authored lease"),
        "lease_id",
    );
    assert_ne!(second_lease, first_lease);
    sqlx::query(
        "UPDATE job_attempts SET lease_expires_at = clock_timestamp() WHERE lease_id = $1::uuid",
    )
    .bind(&second_lease)
    .execute(&pool)
    .await
    .expect("expire generation two at server time");
    let FleetStoreOutcome::Accepted(recovered_twice) = store
        .poll(
            principal,
            &contract_poll_for_process(
                process_id,
                4,
                "550e8400-e29b-41d4-a716-446655440125",
                Some((&session_id, 1)),
            ),
        )
        .await
        .expect("recover maximum expired lease")
    else {
        unreachable!("maximum-expiry recovery poll accepted")
    };
    assert!(recovered_twice.leases.is_empty());
    assert_eq!(
        sqlx::query_as::<_, (String, String, bool, i64, Vec<String>, Vec<i32>)>(
            "SELECT (SELECT state FROM jobs WHERE job_id = 'job-expiry-requeue'), \
                    (SELECT state_reason FROM jobs WHERE job_id = 'job-expiry-requeue'), \
                    (SELECT state_changed_at >= submitted_at FROM jobs WHERE job_id = 'job-expiry-requeue'), \
                    (SELECT count(*)::BIGINT FROM job_attempts WHERE job_id = 'job-expiry-requeue'), \
                    ARRAY(SELECT state FROM job_attempts WHERE job_id = 'job-expiry-requeue' ORDER BY attempt_generation), \
                    ARRAY(SELECT attempt_generation FROM job_attempts WHERE job_id = 'job-expiry-requeue' ORDER BY attempt_generation)",
        ).fetch_one(&pool).await.expect("read maximum-expiry durable state"),
        (
            "dead_letter".to_owned(),
            "attempt_limit".to_owned(),
            true,
            2,
            vec!["expired".to_owned(), "expired".to_owned()],
            vec![1, 2],
        ),
        "expiry creates exactly one new generation and then closes the job at its configured maximum"
    );
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn adapter_late_terminal_report_from_expired_generation_cannot_fence_current_attempt() {
    let (store, pool, schema) = migrated_store().await;
    let principal = FleetPrincipal::from_certificate_sha256([0xabu8; 32]);
    let process_id = "550e8400-e29b-41d4-a716-446655440131";
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        "SET ROLE cp_control_plane_owner; \
         INSERT INTO jobs VALUES ('tenant-a','job-late-terminal','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),2,'ready',NULL); \
         RESET ROLE"
            .to_owned(),
    ))
    .execute(&pool).await.expect("create late-terminal job fixture");
    let FleetStoreOutcome::Accepted(first) = store
        .poll(
            principal,
            &contract_poll_for_process(process_id, 1, "550e8400-e29b-41d4-a716-446655440132", None),
        )
        .await
        .expect("lease first late-terminal generation")
    else {
        unreachable!("first late-terminal lease")
    };
    let session_id = response_identifier(
        serde_json::to_value(&first.session).expect("serialize database-authored session"),
        "session_id",
    );
    let old_lease = response_identifier(
        serde_json::to_value(&first.leases[0]).expect("serialize database-authored lease"),
        "lease_id",
    );
    sqlx::query(
        "UPDATE job_attempts SET lease_expires_at = clock_timestamp() WHERE lease_id = $1::uuid",
    )
    .bind(&old_lease)
    .execute(&pool)
    .await
    .expect("expire old lease deterministically");
    store
        .poll(
            principal,
            &contract_poll_for_process(
                process_id,
                2,
                "550e8400-e29b-41d4-a716-446655440133",
                Some((&session_id, 1)),
            ),
        )
        .await
        .expect("recover expired old generation");
    let FleetStoreOutcome::Accepted(current) = store
        .poll(
            principal,
            &contract_poll_for_process(
                process_id,
                3,
                "550e8400-e29b-41d4-a716-446655440134",
                Some((&session_id, 1)),
            ),
        )
        .await
        .expect("reassign ready job to current generation")
    else {
        unreachable!("second generation lease")
    };
    let current_lease = response_identifier(
        serde_json::to_value(&current.leases[0]).expect("serialize database-authored lease"),
        "lease_id",
    );
    let state_before: (String, String, i64, i64) = sqlx::query_as(
        "SELECT (SELECT state FROM jobs WHERE job_id = 'job-late-terminal'), \
                (SELECT state FROM job_attempts WHERE lease_id = $1::uuid), \
                (SELECT count(*)::BIGINT FROM job_attempts WHERE job_id = 'job-late-terminal'), \
                (SELECT last_sequence FROM runner_sessions WHERE session_id = $2::uuid)",
    )
    .bind(&current_lease)
    .bind(&session_id)
    .fetch_one(&pool)
    .await
    .expect("capture current generation state");
    let late_report = format!(
        r#"[{{"job_id":"job-late-terminal","lease_id":"{old_lease}","attempt_generation":1,"outcome":"succeeded","result_code":"LATE","cpu_milliseconds":7,"output_bytes":9}}]"#
    );
    // The production mutation is a terminal transition. The old generation
    // must not replace or close the new lease after expiry and reassignment.
    assert_eq!(
        store
            .poll(
                principal,
                &lease_operation_poll_for_process(
                    process_id,
                    4,
                    "550e8400-e29b-41d4-a716-446655440135",
                    &session_id,
                    "[]",
                    &late_report
                )
            )
            .await,
        Err(FleetStoreError::Internal)
    );
    assert_eq!(
        sqlx::query_as::<_, (String, String, i64, i64)>(
            "SELECT (SELECT state FROM jobs WHERE job_id = 'job-late-terminal'), \
                    (SELECT state FROM job_attempts WHERE lease_id = $1::uuid), \
                    (SELECT count(*)::BIGINT FROM job_attempts WHERE job_id = 'job-late-terminal'), \
                    (SELECT last_sequence FROM runner_sessions WHERE session_id = $2::uuid)",
        ).bind(&current_lease).bind(&session_id).fetch_one(&pool).await.expect("read fenced current generation state"),
        state_before,
        "late old report rolls back without changing the current attempt or session sequence"
    );
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn adapter_lifecycle_matrix_precedes_replay_and_suspension_never_creates_work() {
    let (store, pool, schema) = migrated_store().await;
    let principal = FleetPrincipal::from_certificate_sha256([0xabu8; 32]);
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        "SET ROLE cp_control_plane_owner; \
         INSERT INTO jobs VALUES ('tenant-a','job-lifecycle-matrix','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),2,'ready',NULL); \
         RESET ROLE"
            .to_owned(),
    ))
    .execute(&pool)
    .await
    .expect("create lifecycle work fixture");
    let request = leased_poll("550e8400-e29b-41d4-a716-446655440151");
    let FleetStoreOutcome::Accepted(first) = store
        .poll(principal, &request)
        .await
        .expect("active runner accepts its first request")
    else {
        unreachable!("active runner must receive a fresh response")
    };
    assert_eq!(
        first.replay_status,
        ne_protocol::fleet::FleetReplayStatus::Fresh
    );
    assert_eq!(
        first.leases.len(),
        1,
        "active runner receives its ready job"
    );
    let session_id = response_identifier(
        serde_json::to_value(&first.session).expect("serialize database-authored session"),
        "session_id",
    );
    let stable: (i64, i64, String, String, Option<String>) = sqlx::query_as(
        "SELECT (SELECT count(*)::BIGINT FROM runner_poll_receipts), \
                (SELECT count(*)::BIGINT FROM runner_capacity_current), \
                (SELECT state FROM jobs WHERE job_id = 'job-lifecycle-matrix'), \
                (SELECT state FROM job_attempts WHERE job_id = 'job-lifecycle-matrix'), \
                (SELECT terminal_result_code FROM job_attempts WHERE job_id = 'job-lifecycle-matrix')",
    )
    .fetch_one(&pool)
    .await
    .expect("capture durable state before lifecycle transitions");

    for (name, mutation, expected) in [
        ("active", "", "replayed"),
        (
            "draining_runner",
            "UPDATE runners SET state = 'draining' WHERE tenant_id = 'tenant-a' AND runner_id = 'runner-a'",
            "lifecycle_denied",
        ),
        (
            "suspended_runner",
            "UPDATE runners SET state = 'suspended' WHERE tenant_id = 'tenant-a' AND runner_id = 'runner-a'",
            "suspended_ack",
        ),
        (
            "revoked_runner",
            "UPDATE runners SET state = 'revoked', revoked_at = 2 WHERE tenant_id = 'tenant-a' AND runner_id = 'runner-a'",
            "lifecycle_denied",
        ),
        (
            "revoked_certificate",
            "UPDATE runner_certificates SET state = 'revoked', revoked_at = 2 WHERE certificate_sha256 = decode(repeat('ab',32),'hex')",
            "lifecycle_denied",
        ),
        (
            "disabled_tenant",
            "UPDATE tenants SET state = 'disabled', disabled_at = 2 WHERE tenant_id = 'tenant-a'",
            "lifecycle_denied",
        ),
    ] {
        if !mutation.is_empty() {
            sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
                "SET ROLE cp_control_plane_owner; {mutation}; RESET ROLE"
            )))
            .execute(&pool)
            .await
            .expect("apply owner-only lifecycle fixture mutation");
        }
        let outcome = store
            .poll(principal, &request)
            .await
            .expect("lifecycle outcomes are database-authored responses");
        match expected {
            "replayed" => {
                let FleetStoreOutcome::Accepted(response) = outcome else {
                    unreachable!("active exact retry replays")
                };
                assert_eq!(
                    response.replay_status,
                    ne_protocol::fleet::FleetReplayStatus::Replayed,
                    "{name} exact retry is a normal receipt replay"
                );
                assert_eq!(response.leases, first.leases);
            }
            "suspended_ack" => {
                let FleetStoreOutcome::Accepted(response) = outcome else {
                    unreachable!("suspended exact retry is an acknowledgement")
                };
                assert_eq!(
                    response.replay_status,
                    ne_protocol::fleet::FleetReplayStatus::SuspendedAcknowledgement,
                    "{name} returns its dedicated acknowledgement"
                );
                assert_eq!(response.session, first.session);
                assert_eq!(response.request_id, first.request_id);
                assert_eq!(response.accepted_sequence, 1);
                assert!(response.leases.is_empty(), "suspension discloses no work");
                assert_eq!(
                    store
                        .poll(
                            principal,
                            &contract_poll_for_process(
                                "550e8400-e29b-41d4-a716-446655440150",
                                2,
                                "550e8400-e29b-41d4-a716-446655440152",
                                Some((&session_id, 1)),
                            ),
                        )
                        .await
                        .expect("suspended new poll reaches stable lifecycle result"),
                    FleetStoreOutcome::Rejected(FleetStoreRejection::LifecycleDenied),
                    "suspension cannot create a new receipt or assignment"
                );
            }
            "lifecycle_denied" => assert_eq!(
                outcome,
                FleetStoreOutcome::Rejected(FleetStoreRejection::LifecycleDenied),
                "{name} precedes exact receipt replay"
            ),
            _ => unreachable!("fixed lifecycle expectation"),
        }
        assert_eq!(
            sqlx::query_as::<_, (i64, i64, String, String, Option<String>)>(
                "SELECT (SELECT count(*)::BIGINT FROM runner_poll_receipts), \
                        (SELECT count(*)::BIGINT FROM runner_capacity_current), \
                        (SELECT state FROM jobs WHERE job_id = 'job-lifecycle-matrix'), \
                        (SELECT state FROM job_attempts WHERE job_id = 'job-lifecycle-matrix'), \
                        (SELECT terminal_result_code FROM job_attempts WHERE job_id = 'job-lifecycle-matrix')",
            )
            .fetch_one(&pool)
            .await
            .expect("read durable state after lifecycle decision"),
            stable,
            "{name} cannot mutate receipt, capacity, assignment, or terminal state"
        );
        sqlx::raw_sql(sqlx::AssertSqlSafe(
            "SET ROLE cp_control_plane_owner; \
             UPDATE tenants SET state = 'active', disabled_at = NULL WHERE tenant_id = 'tenant-a'; \
             UPDATE runners SET state = 'active', revoked_at = NULL WHERE tenant_id = 'tenant-a' AND runner_id = 'runner-a'; \
             UPDATE runner_certificates SET state = 'active', revoked_at = NULL WHERE certificate_sha256 = decode(repeat('ab',32),'hex'); \
             RESET ROLE"
                .to_owned(),
        ))
        .execute(&pool)
        .await
        .expect("restore next lifecycle matrix fixture state");
    }
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn adapter_tenant_isolation_hides_and_fences_foreign_job_operations() {
    let (store_a, pool, schema) = migrated_store().await;
    let store_b = PostgresFleetStore::new(pool.clone(), settings());
    let principal_a = FleetPrincipal::from_certificate_sha256([0xabu8; 32]);
    let principal_b = FleetPrincipal::from_certificate_sha256([0xbcu8; 32]);
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        "INSERT INTO tenants (tenant_id,state,created_at,disabled_at) VALUES ('tenant-b','active',1,NULL); \
         INSERT INTO runners (runner_id,tenant_id,state,created_at,updated_at,revoked_at) VALUES ('runner-b','tenant-b','active',1,1,NULL); \
         INSERT INTO runner_certificates (certificate_sha256,runner_id,tenant_id,state,created_at,revoked_at) VALUES (decode(repeat('bc',32),'hex'),'runner-b','tenant-b','active',1,NULL); \
         SET ROLE cp_control_plane_owner; \
         INSERT INTO jobs VALUES ('tenant-b','job-tenant-b','ne.test.job','v1',decode(repeat('44',32),'hex'),1,0,clock_timestamp(),2,'ready',NULL); \
         RESET ROLE"
            .to_owned(),
    ))
    .execute(&pool)
    .await
    .expect("create second-tenant authorization and work fixture");
    let process_a = "550e8400-e29b-41d4-a716-446655440161";
    let FleetStoreOutcome::Accepted(observation) = store_a
        .poll(
            principal_a,
            &contract_poll_for_process(process_a, 1, "550e8400-e29b-41d4-a716-446655440162", None),
        )
        .await
        .expect("tenant-a observation poll")
    else {
        unreachable!("tenant-a observation is accepted")
    };
    assert!(
        observation.leases.is_empty(),
        "tenant-a cannot observe tenant-b's ready job"
    );
    assert_eq!(
        sqlx::query_as::<_, (String, i64)>(
            "SELECT (SELECT state FROM jobs WHERE tenant_id = 'tenant-b' AND job_id = 'job-tenant-b'), \
                    (SELECT count(*)::BIGINT FROM job_attempts WHERE tenant_id = 'tenant-b' AND job_id = 'job-tenant-b')",
        )
        .fetch_one(&pool)
        .await
        .expect("read foreign job after observation"),
        ("ready".to_owned(), 0),
        "foreign observation does not mutate the other tenant"
    );
    let session_a = response_identifier(
        serde_json::to_value(&observation.session).expect("serialize tenant-a session"),
        "session_id",
    );
    let FleetStoreOutcome::Accepted(tenant_b_response) = store_b
        .poll(
            principal_b,
            &contract_poll_for_process(
                "550e8400-e29b-41d4-a716-446655440163",
                1,
                "550e8400-e29b-41d4-a716-446655440164",
                None,
            ),
        )
        .await
        .expect("tenant-b leases its own job")
    else {
        unreachable!("tenant-b receives its own lease")
    };
    assert_eq!(tenant_b_response.leases.len(), 1);
    let lease_b = response_identifier(
        serde_json::to_value(&tenant_b_response.leases[0]).expect("serialize tenant-b lease"),
        "lease_id",
    );
    let foreign_before: String = sqlx::query_scalar(
        "SELECT jsonb_build_object( \
             'job_state', (SELECT state FROM jobs WHERE tenant_id = 'tenant-b' AND job_id = 'job-tenant-b'), \
             'attempt_state', (SELECT state FROM job_attempts WHERE tenant_id = 'tenant-b' AND job_id = 'job-tenant-b'), \
             'lease_expires_at', (SELECT lease_expires_at::TEXT FROM job_attempts WHERE tenant_id = 'tenant-b' AND job_id = 'job-tenant-b'), \
             'terminal_result_code', (SELECT terminal_result_code FROM job_attempts WHERE tenant_id = 'tenant-b' AND job_id = 'job-tenant-b'), \
             'attempt_count', (SELECT count(*) FROM job_attempts WHERE tenant_id = 'tenant-b' AND job_id = 'job-tenant-b') \
         )::TEXT",
    )
    .fetch_one(&pool)
    .await
    .expect("capture immutable foreign durable state");
    let renewal =
        format!(r#"[{{"job_id":"job-tenant-b","lease_id":"{lease_b}","attempt_generation":1}}]"#);
    let release = renewal.clone();
    let report = format!(
        r#"[{{"job_id":"job-tenant-b","lease_id":"{lease_b}","attempt_generation":1,"outcome":"succeeded","result_code":"FOREIGN","cpu_milliseconds":7,"output_bytes":9}}]"#
    );
    for (name, request_id, renewals, releases, reports) in [
        (
            "renew",
            "550e8400-e29b-41d4-a716-446655440165",
            renewal.as_str(),
            "[]",
            "[]",
        ),
        (
            "release",
            "550e8400-e29b-41d4-a716-446655440166",
            "[]",
            release.as_str(),
            "[]",
        ),
        (
            "complete",
            "550e8400-e29b-41d4-a716-446655440167",
            "[]",
            "[]",
            report.as_str(),
        ),
    ] {
        // The production mutation is a foreign attempt transition. Tenant-a
        // must not renew, release, or terminally complete tenant-b's lease.
        assert_eq!(
            store_a
                .poll(
                    principal_a,
                    &lease_operation_poll_with_releases_for_process(
                        process_a, 2, request_id, &session_a, renewals, releases, reports,
                    ),
                )
                .await,
            Err(FleetStoreError::Internal),
            "{name} is rejected without disclosing a foreign ownership detail"
        );
        assert_eq!(
            sqlx::query_scalar::<_, String>(
                "SELECT jsonb_build_object( \
                     'job_state', (SELECT state FROM jobs WHERE tenant_id = 'tenant-b' AND job_id = 'job-tenant-b'), \
                     'attempt_state', (SELECT state FROM job_attempts WHERE tenant_id = 'tenant-b' AND job_id = 'job-tenant-b'), \
                     'lease_expires_at', (SELECT lease_expires_at::TEXT FROM job_attempts WHERE tenant_id = 'tenant-b' AND job_id = 'job-tenant-b'), \
                     'terminal_result_code', (SELECT terminal_result_code FROM job_attempts WHERE tenant_id = 'tenant-b' AND job_id = 'job-tenant-b'), \
                     'attempt_count', (SELECT count(*) FROM job_attempts WHERE tenant_id = 'tenant-b' AND job_id = 'job-tenant-b') \
                 )::TEXT",
            )
            .fetch_one(&pool)
            .await
            .expect("read foreign durable state after rejected operation"),
            foreign_before,
            "{name} cannot alter any tenant-b job or attempt field"
        );
    }
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn adapter_lifecycle_writers_race_poll_without_stale_or_partial_authorization() {
    for (name, lock_sql, mutation_sql) in [
        (
            "tenant_disable",
            "SELECT 1 FROM tenants WHERE tenant_id = 'tenant-a' FOR UPDATE",
            "UPDATE tenants SET state = 'disabled', disabled_at = 2 WHERE tenant_id = 'tenant-a'",
        ),
        (
            "runner_transition",
            "SELECT 1 FROM runners WHERE tenant_id = 'tenant-a' AND runner_id = 'runner-a' FOR UPDATE",
            "UPDATE runners SET state = 'draining' WHERE tenant_id = 'tenant-a' AND runner_id = 'runner-a'",
        ),
        (
            "certificate_revocation",
            "SELECT 1 FROM runner_certificates WHERE certificate_sha256 = decode(repeat('ab',32),'hex') FOR UPDATE",
            "UPDATE runner_certificates SET state = 'revoked', revoked_at = 2 WHERE certificate_sha256 = decode(repeat('ab',32),'hex')",
        ),
    ] {
        let (store, pool, schema) = migrated_store().await;
        sqlx::raw_sql(sqlx::AssertSqlSafe(
            "SET ROLE cp_control_plane_owner; \
             INSERT INTO jobs VALUES ('tenant-a','job-lifecycle-race','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),2,'ready',NULL); \
             RESET ROLE"
                .to_owned(),
        ))
        .execute(&pool)
        .await
        .expect("create lifecycle-race ready job");
        let before: (i64, i64, i64, i64, String) = sqlx::query_as(
            "SELECT (SELECT count(*)::BIGINT FROM runner_process_instances), \
                    (SELECT count(*)::BIGINT FROM runner_sessions), \
                    (SELECT count(*)::BIGINT FROM runner_capacity_current), \
                    (SELECT count(*)::BIGINT FROM runner_poll_receipts), \
                    (SELECT state FROM jobs WHERE job_id = 'job-lifecycle-race')",
        )
        .fetch_one(&pool)
        .await
        .expect("capture pre-race durable state");
        let mut writer = PgConnection::connect(&test_database_url())
            .await
            .expect("connect lifecycle writer");
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "BEGIN; SET LOCAL search_path TO \"{schema}\"; {lock_sql}"
        )))
        .execute(&mut writer)
        .await
        .expect("hold lifecycle row lock before poll authorization");

        let poll_task = tokio::spawn(async move {
            store
                .poll(
                    FleetPrincipal::from_certificate_sha256([0xabu8; 32]),
                    &contract_poll_for_process(
                        "550e8400-e29b-41d4-a716-446655440171",
                        1,
                        "550e8400-e29b-41d4-a716-446655440172",
                        None,
                    ),
                )
                .await
        });
        wait_for_fleet_poll_lock(&pool).await;
        // This is the production mutation under test: disabling a lifecycle
        // row must win before the poll can authoritatively create any session,
        // capacity, receipt, lease, or assignment from an unlocked lookup.
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!("{mutation_sql}; COMMIT")))
            .execute(&mut writer)
            .await
            .expect("commit lifecycle mutation while poll waits on its row lock");
        assert_eq!(
            poll_task
                .await
                .expect("join lifecycle-raced adapter poll")
                .expect("lifecycle decision is returned as a stable outcome"),
            FleetStoreOutcome::Rejected(FleetStoreRejection::LifecycleDenied),
            "{name} re-reads the locked lifecycle row before authorizing"
        );
        assert_eq!(
            sqlx::query_as::<_, (i64, i64, i64, i64, String)>(
                "SELECT (SELECT count(*)::BIGINT FROM runner_process_instances), \
                        (SELECT count(*)::BIGINT FROM runner_sessions), \
                        (SELECT count(*)::BIGINT FROM runner_capacity_current), \
                        (SELECT count(*)::BIGINT FROM runner_poll_receipts), \
                        (SELECT state FROM jobs WHERE job_id = 'job-lifecycle-race')",
            )
            .fetch_one(&pool)
            .await
            .expect("read durable state after lifecycle-raced denial"),
            before,
            "{name} denial is atomic and leaves no stale authorization side effect"
        );
        drop_schema(&pool, &schema).await;
    }
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn adapter_same_tenant_peers_progress_while_first_poll_waits_on_recovery() {
    let (store, pool, schema) = migrated_store().await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        "INSERT INTO runners (runner_id,tenant_id,state,created_at,updated_at,revoked_at) VALUES \
             ('runner-b','tenant-a','active',1,1,NULL),('runner-c','tenant-a','active',1,1,NULL),('runner-d','tenant-a','active',1,1,NULL); \
         INSERT INTO runner_certificates (certificate_sha256,runner_id,tenant_id,state,created_at,revoked_at) VALUES \
             (decode(repeat('bc',32),'hex'),'runner-b','tenant-a','active',1,NULL), \
             (decode(repeat('cd',32),'hex'),'runner-c','tenant-a','active',1,NULL), \
             (decode(repeat('de',32),'hex'),'runner-d','tenant-a','active',1,NULL); \
         SET ROLE cp_control_plane_owner; \
         INSERT INTO runner_process_instances VALUES ('tenant-a','runner-a','550e8400-e29b-41d4-a716-446655440181',clock_timestamp(),1,1,clock_timestamp()); \
         INSERT INTO runner_sessions VALUES ('tenant-a','runner-a','550e8400-e29b-41d4-a716-446655440181','550e8400-e29b-41d4-a716-446655440182',1,1,clock_timestamp(),clock_timestamp(),'closed'); \
         INSERT INTO jobs (tenant_id,job_id,contract_id,contract_version,payload_sha256,required_slots,priority,ready_at,max_attempts,state,closed_at) \
             SELECT 'tenant-a','shared-' || lpad(value::text,2,'0'),'ne.test.job','v1',decode(repeat('33',32),'hex'),1,1,clock_timestamp()-interval '1 second',2,'ready',NULL FROM generate_series(1,17) value; \
         INSERT INTO jobs VALUES ('tenant-a','recovery-blocker','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),2,'leased',NULL); \
         INSERT INTO job_attempts VALUES ('tenant-a','recovery-blocker','550e8400-e29b-41d4-a716-446655440182','runner-a','550e8400-e29b-41d4-a716-446655440183',1,clock_timestamp()-interval '1 hour',clock_timestamp()-interval '1 second','leased',NULL,NULL,NULL,NULL); \
         RESET ROLE"
            .to_owned(),
    ))
    .execute(&pool)
    .await
    .expect("create same-tenant candidate-lock fixture");
    let mut blocker = PgConnection::connect(&test_database_url())
        .await
        .expect("connect recovery lock holder");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "BEGIN; SET LOCAL search_path TO \"{schema}\"; SET LOCAL ROLE cp_control_plane_owner; \
         SELECT 1 FROM job_attempts WHERE lease_id = '550e8400-e29b-41d4-a716-446655440183'::uuid FOR UPDATE"
    )))
    .execute(&mut blocker)
    .await
    .expect("hold recovery attempt lock");
    let first_store = store.clone();
    let first = tokio::spawn(async move {
        first_store
            .poll(
                FleetPrincipal::from_certificate_sha256([0xabu8; 32]),
                &contract_poll_for_process_with_ceiling(
                    "550e8400-e29b-41d4-a716-446655440184",
                    1,
                    "550e8400-e29b-41d4-a716-446655440185",
                    None,
                    16,
                ),
            )
            .await
    });
    wait_for_fleet_poll_lock(&pool).await;
    // The first poll waits on recovery. The shared tenant authorization lock
    // must not serialize the three independent same-tenant adapter polls below.
    let barrier = Arc::new(Barrier::new(4));
    let mut others = Vec::new();
    for (certificate, process_id, request_id) in [
        (
            [0xbcu8; 32],
            "550e8400-e29b-41d4-a716-446655440186",
            "550e8400-e29b-41d4-a716-446655440187",
        ),
        (
            [0xcdu8; 32],
            "550e8400-e29b-41d4-a716-446655440188",
            "550e8400-e29b-41d4-a716-446655440189",
        ),
        (
            [0xdeu8; 32],
            "550e8400-e29b-41d4-a716-446655440190",
            "550e8400-e29b-41d4-a716-446655440191",
        ),
    ] {
        let runner_store = store.clone();
        let runner_barrier = barrier.clone();
        others.push(tokio::spawn(async move {
            runner_barrier.wait().await;
            runner_store
                .poll(
                    FleetPrincipal::from_certificate_sha256(certificate),
                    &contract_poll_for_process(process_id, 1, request_id, None),
                )
                .await
        }));
    }
    barrier.wait().await;
    let outcomes = tokio::time::timeout(Duration::from_millis(500), async {
        let mut values = Vec::new();
        for task in others {
            values.push(task.await.expect("join same-tenant runner poll"));
        }
        values
    })
    .await
    .expect("same-tenant polls complete while the first remains database-blocked");
    assert!(
        !first.is_finished(),
        "first poll remains behind the recovery barrier while peer polls have committed"
    );
    let mut peer_job_ids = Vec::new();
    for outcome in outcomes {
        let FleetStoreOutcome::Accepted(response) = outcome.expect("peer adapter poll") else {
            unreachable!("peer runner receives a valid accepted response")
        };
        assert_eq!(
            response.replay_status,
            ne_protocol::fleet::FleetReplayStatus::Fresh
        );
        assert_eq!(
            response.leases.len(),
            1,
            "each ceiling-one peer leases one job while the first poll waits on recovery"
        );
        peer_job_ids.push(response_identifier(
            serde_json::to_value(&response.leases[0]).expect("serialize peer lease"),
            "job_id",
        ));
    }
    peer_job_ids.sort();
    peer_job_ids.dedup();
    assert_eq!(peer_job_ids.len(), 3, "peer leases are distinct");
    sqlx::raw_sql("UPDATE job_attempts SET state = 'expired', closed_at = clock_timestamp() WHERE lease_id = '550e8400-e29b-41d4-a716-446655440183'::uuid; UPDATE jobs SET state = 'dead_letter', closed_at = clock_timestamp() WHERE job_id = 'recovery-blocker'; COMMIT")
        .execute(&mut blocker)
        .await
        .expect("release recovery barrier without exposing a ready job");
    let FleetStoreOutcome::Accepted(first_response) = first
        .await
        .expect("join first blocked adapter poll")
        .expect("first adapter poll completes after recovery release")
    else {
        unreachable!("first poll remains a valid accepted response")
    };
    assert_eq!(first_response.leases.len(), 14);
    assert_eq!(
        sqlx::query_as::<_, (i64, i64, i64, i64, i64)>(
            "SELECT (SELECT count(*)::BIGINT FROM job_attempts WHERE job_id LIKE 'shared-%' AND runner_id = 'runner-a' AND state = 'leased'), \
                    (SELECT count(*)::BIGINT FROM job_attempts WHERE job_id LIKE 'shared-%' AND state = 'leased'), \
                    (SELECT count(DISTINCT job_id)::BIGINT FROM job_attempts WHERE job_id LIKE 'shared-%' AND state = 'leased'), \
                    (SELECT count(*)::BIGINT FROM runner_capacity_current WHERE runner_id IN ('runner-b','runner-c','runner-d')), \
                    (SELECT count(*)::BIGINT FROM runner_poll_receipts WHERE runner_id IN ('runner-b','runner-c','runner-d'))",
        )
        .fetch_one(&pool)
        .await
        .expect("read durable same-tenant concurrency state"),
        (14, 17, 17, 3, 3),
        "peer progress creates durable distinct leases, capacities, and receipts"
    );
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn adapter_independent_pools_share_one_durable_poll_authority() {
    let (first_store, pool, schema) = migrated_store().await;
    let second_pool = independent_scoped_pool(&schema).await;
    let second_store = PostgresFleetStore::new(second_pool, settings());
    let principal = FleetPrincipal::from_certificate_sha256([0xabu8; 32]);
    let process_id = "550e8400-e29b-41d4-a716-446655440201";
    let FleetStoreOutcome::Accepted(opened) = first_store
        .poll(
            principal,
            &poll_for_process(
                process_id,
                1,
                "550e8400-e29b-41d4-a716-446655440202",
                None,
                false,
            ),
        )
        .await
        .expect("open durable shared session through first pool")
    else {
        unreachable!("first pool opens the session")
    };
    let session_id = response_identifier(
        serde_json::to_value(&opened.session).expect("serialize opened session"),
        "session_id",
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        "SET ROLE cp_control_plane_owner; \
         INSERT INTO jobs VALUES ('tenant-a','job-two-pools','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),2,'ready',NULL); \
         RESET ROLE"
            .to_owned(),
    ))
    .execute(&pool)
    .await
    .expect("create shared ready job");
    let shared_request = contract_poll_for_process(
        process_id,
        2,
        "550e8400-e29b-41d4-a716-446655440203",
        Some((&session_id, 1)),
    );
    let barrier = Arc::new(Barrier::new(3));
    let first_barrier = barrier.clone();
    let first_request = shared_request.clone();
    let first_task = tokio::spawn(async move {
        first_barrier.wait().await;
        first_store
            .poll(
                FleetPrincipal::from_certificate_sha256([0xabu8; 32]),
                &first_request,
            )
            .await
    });
    let second_barrier = barrier.clone();
    let second_request = shared_request.clone();
    let second_task = tokio::spawn(async move {
        second_barrier.wait().await;
        second_store
            .poll(
                FleetPrincipal::from_certificate_sha256([0xabu8; 32]),
                &second_request,
            )
            .await
    });
    barrier.wait().await;
    let mut fresh = 0;
    let mut replayed = 0;
    for outcome in [
        first_task
            .await
            .expect("join first independent-pool poll")
            .expect("first independent-pool poll"),
        second_task
            .await
            .expect("join second independent-pool poll")
            .expect("second independent-pool poll"),
    ] {
        let FleetStoreOutcome::Accepted(response) = outcome else {
            unreachable!("same request identity has an accepted response")
        };
        match response.replay_status {
            ne_protocol::fleet::FleetReplayStatus::Fresh => {
                fresh += 1;
                assert_eq!(response.leases.len(), 1);
            }
            ne_protocol::fleet::FleetReplayStatus::Replayed => {
                replayed += 1;
                assert_eq!(response.leases.len(), 1);
            }
            _ => unreachable!("independent pools return only fresh or exact replay"),
        }
        assert_eq!(response.session, opened.session);
        assert_eq!(response.accepted_sequence, 2);
    }
    assert_eq!((fresh, replayed), (1, 1));
    // The production mutation is the sequence-two receipt plus assignment.
    // Separate pools must serialize that one authority rather than duplicate
    // its receipt, attempt, job state, or sequence transition.
    assert_eq!(
        sqlx::query_as::<_, (i64, i64, i64, i64, String)>(
            "SELECT (SELECT count(*)::BIGINT FROM runner_poll_receipts), \
                    (SELECT count(*)::BIGINT FROM job_attempts WHERE job_id = 'job-two-pools'), \
                    (SELECT count(*)::BIGINT FROM job_attempts WHERE job_id = 'job-two-pools' AND state = 'leased'), \
                    (SELECT last_sequence FROM runner_sessions WHERE session_id = $1::uuid), \
                    (SELECT state FROM jobs WHERE job_id = 'job-two-pools')",
        )
        .bind(&session_id)
        .fetch_one(&pool)
        .await
        .expect("read durable independent-pool authority state"),
        (2, 1, 1, 2, "leased".to_owned())
    );
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn adapter_restart_reuses_durable_session_receipt_capacity_job_and_attempt_state() {
    let (first_store, first_pool, schema) = migrated_store().await;
    let principal = FleetPrincipal::from_certificate_sha256([0xabu8; 32]);
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        "SET ROLE cp_control_plane_owner; \
         INSERT INTO jobs VALUES ('tenant-a','job-restart','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),2,'ready',NULL); \
         RESET ROLE"
            .to_owned(),
    ))
    .execute(&first_pool)
    .await
    .expect("create restart durability job");
    let first_request = leased_poll("550e8400-e29b-41d4-a716-446655440211");
    let FleetStoreOutcome::Accepted(first_response) = first_store
        .poll(principal, &first_request)
        .await
        .expect("first store accepts durable leased response")
    else {
        unreachable!("first store leases the restart job")
    };
    assert_eq!(first_response.leases.len(), 1);
    let session_id = response_identifier(
        serde_json::to_value(&first_response.session).expect("serialize durable session"),
        "session_id",
    );
    let durable_before: (i64, i64, i64, String, String) = sqlx::query_as(
        "SELECT (SELECT count(*)::BIGINT FROM runner_sessions), \
                (SELECT count(*)::BIGINT FROM runner_poll_receipts), \
                (SELECT count(*)::BIGINT FROM runner_capacity_current), \
                (SELECT state FROM jobs WHERE job_id = 'job-restart'), \
                (SELECT state FROM job_attempts WHERE job_id = 'job-restart')",
    )
    .fetch_one(&first_pool)
    .await
    .expect("capture durable first-store state");
    drop(first_store);
    first_pool.close().await;

    let restarted_pool = independent_scoped_pool(&schema).await;
    let restarted_store = PostgresFleetStore::new(restarted_pool.clone(), settings());
    let FleetStoreOutcome::Accepted(replay) = restarted_store
        .poll(principal, &first_request)
        .await
        .expect("restarted store reads durable exact receipt")
    else {
        unreachable!("restarted store returns receipt replay")
    };
    assert_eq!(
        replay.replay_status,
        ne_protocol::fleet::FleetReplayStatus::Replayed
    );
    assert_eq!(replay.session, first_response.session);
    assert_eq!(replay.leases, first_response.leases);
    assert_eq!(
        sqlx::query_as::<_, (i64, i64, i64, String, String)>(
            "SELECT (SELECT count(*)::BIGINT FROM runner_sessions), \
                    (SELECT count(*)::BIGINT FROM runner_poll_receipts), \
                    (SELECT count(*)::BIGINT FROM runner_capacity_current), \
                    (SELECT state FROM jobs WHERE job_id = 'job-restart'), \
                    (SELECT state FROM job_attempts WHERE job_id = 'job-restart')",
        )
        .fetch_one(&restarted_pool)
        .await
        .expect("read durable state after restart replay"),
        durable_before,
        "replay through a replacement pool cannot recreate or mutate durable state"
    );
    let FleetStoreOutcome::Accepted(next) = restarted_store
        .poll(
            principal,
            &contract_poll_for_process(
                "550e8400-e29b-41d4-a716-446655440000",
                2,
                "550e8400-e29b-41d4-a716-446655440212",
                Some((&session_id, 1)),
            ),
        )
        .await
        .expect("restarted store continues the durable session")
    else {
        unreachable!("contiguous restart poll is accepted")
    };
    assert_eq!(
        next.replay_status,
        ne_protocol::fleet::FleetReplayStatus::Fresh
    );
    assert_eq!(next.session, first_response.session);
    assert_eq!(next.accepted_sequence, 2);
    assert!(
        next.leases.is_empty(),
        "existing durable lease is not duplicated"
    );
    // This catches a production regression that relies on pool-local session,
    // receipt, capacity, job, or attempt state after a process restart.
    assert_eq!(
        sqlx::query_as::<_, (i64, i64, i64, String, String, i64, i64)>(
            "SELECT (SELECT count(*)::BIGINT FROM runner_sessions), \
                    (SELECT count(*)::BIGINT FROM runner_poll_receipts), \
                    (SELECT count(*)::BIGINT FROM runner_capacity_current), \
                    (SELECT state FROM jobs WHERE job_id = 'job-restart'), \
                    (SELECT state FROM job_attempts WHERE job_id = 'job-restart'), \
                    (SELECT last_sequence FROM runner_sessions WHERE session_id = $1::uuid), \
                    (SELECT revision FROM runner_capacity_current WHERE runner_id = 'runner-a')",
        )
        .bind(&session_id)
        .fetch_one(&restarted_pool)
        .await
        .expect("read final restarted-store durable state"),
        (1, 2, 1, "leased".to_owned(), "leased".to_owned(), 2, 2)
    );
    drop_schema(&restarted_pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn adapter_maintenance_uses_configured_retention_and_keeps_process_tombstones() {
    let (store, pool, schema) = migrated_store().await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        "SET ROLE cp_control_plane_owner; \
         INSERT INTO runner_process_instances VALUES \
             ('tenant-a','runner-a','550e8400-e29b-41d4-a716-446655440221',clock_timestamp()-interval '2 days',4,6,clock_timestamp()-interval '1 day'), \
             ('tenant-a','runner-a','550e8400-e29b-41d4-a716-446655440222',clock_timestamp()-interval '2 days',1,1,clock_timestamp()-interval '1 day'); \
         INSERT INTO runner_sessions VALUES \
             ('tenant-a','runner-a','550e8400-e29b-41d4-a716-446655440221','550e8400-e29b-41d4-a716-446655440223',4,1,clock_timestamp()-interval '2 days',clock_timestamp()-interval '87300 seconds'-interval '1 microsecond','closed'), \
             ('tenant-a','runner-a','550e8400-e29b-41d4-a716-446655440221','550e8400-e29b-41d4-a716-446655440224',5,1,clock_timestamp()-interval '2 days',clock_timestamp()-interval '87300 seconds','closed'), \
             ('tenant-a','runner-a','550e8400-e29b-41d4-a716-446655440222','550e8400-e29b-41d4-a716-446655440225',1,1,clock_timestamp()-interval '2 days',clock_timestamp()-interval '87299 seconds','closed'); \
         INSERT INTO runner_poll_receipts VALUES \
             ('tenant-a','runner-a','550e8400-e29b-41d4-a716-446655440221','550e8400-e29b-41d4-a716-446655440226',1,decode(repeat('a1',32),'hex'),'{}'::jsonb,clock_timestamp()-interval '2 days',clock_timestamp()-interval '1 microsecond'), \
             ('tenant-a','runner-a','550e8400-e29b-41d4-a716-446655440221','550e8400-e29b-41d4-a716-446655440227',2,decode(repeat('a2',32),'hex'),'{}'::jsonb,clock_timestamp()-interval '2 days',clock_timestamp()), \
             ('tenant-a','runner-a','550e8400-e29b-41d4-a716-446655440222','550e8400-e29b-41d4-a716-446655440228',1,decode(repeat('a3',32),'hex'),'{}'::jsonb,clock_timestamp(),clock_timestamp()+interval '1 day'); \
         INSERT INTO jobs VALUES \
             ('tenant-a','cleanup-just-expired','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp()-interval '2 days',1,'dead_letter',clock_timestamp()-interval '900 seconds'-interval '1 microsecond'), \
             ('tenant-a','cleanup-equality','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp()-interval '2 days',1,'dead_letter',clock_timestamp()-interval '900 seconds'), \
             ('tenant-a','cleanup-inside','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp()-interval '2 days',1,'dead_letter',clock_timestamp()-interval '899 seconds'); \
         INSERT INTO job_attempts VALUES \
             ('tenant-a','cleanup-just-expired','550e8400-e29b-41d4-a716-446655440223','runner-a','550e8400-e29b-41d4-a716-446655440229',1,clock_timestamp()-interval '2 days',clock_timestamp()-interval '1 day','expired',clock_timestamp()-interval '900 seconds'-interval '1 microsecond',NULL,NULL,NULL), \
             ('tenant-a','cleanup-equality','550e8400-e29b-41d4-a716-446655440224','runner-a','550e8400-e29b-41d4-a716-446655440230',1,clock_timestamp()-interval '2 days',clock_timestamp()-interval '1 day','expired',clock_timestamp()-interval '900 seconds',NULL,NULL,NULL), \
             ('tenant-a','cleanup-inside','550e8400-e29b-41d4-a716-446655440225','runner-a','550e8400-e29b-41d4-a716-446655440231',1,clock_timestamp()-interval '2 days',clock_timestamp()-interval '1 day','expired',clock_timestamp()-interval '899 seconds',NULL,NULL,NULL); \
         RESET ROLE"
            .to_owned(),
    ))
    .execute(&pool)
    .await
    .expect("create bounded maintenance retention fixture");
    let limits = MaintenanceLimits {
        receipt_rows: 1,
        other_rows: 1,
    };
    // The production mutation is child-first deletion. It must consume only
    // the configured bounded rows, preserve inside-retention rows, derive the
    // session cutoff from attempt retention plus 24 hours, and never remove
    // the process-generation tombstone that fences process reuse.
    assert_eq!(
        store
            .maintain(limits)
            .await
            .expect("first maintenance batch"),
        cp_runner_svc::MaintenanceResult {
            receipts_deleted: 1,
            attempts_deleted: 1,
            jobs_deleted: 0,
            sessions_deleted: 0,
            active_sessions: 0,
            stale_capacity_rows: 0,
            current_leases: 0,
            dead_letter_jobs: 3,
        },
        "first bounded batch deletes only just-expired rows and maps database counts"
    );
    assert_eq!(
        sqlx::query_as::<_, (i64, i64, i64, i64, i64)>(
            "SELECT (SELECT count(*)::BIGINT FROM runner_poll_receipts), \
                    (SELECT count(*)::BIGINT FROM job_attempts), \
                    (SELECT count(*)::BIGINT FROM jobs), \
                    (SELECT count(*)::BIGINT FROM runner_sessions), \
                    (SELECT count(*)::BIGINT FROM runner_process_instances WHERE process_instance_id = '550e8400-e29b-41d4-a716-446655440221'::uuid)",
        )
        .fetch_one(&pool)
        .await
        .expect("read bounded first maintenance state"),
        (2, 2, 3, 3, 1),
        "the shared non-receipt budget stops after deleting one child attempt"
    );
    for (label, expected) in [
        (
            "second child attempt",
            cp_runner_svc::MaintenanceResult {
                receipts_deleted: 1,
                attempts_deleted: 1,
                jobs_deleted: 0,
                sessions_deleted: 0,
                active_sessions: 0,
                stale_capacity_rows: 0,
                current_leases: 0,
                dead_letter_jobs: 3,
            },
        ),
        (
            "first parent job",
            cp_runner_svc::MaintenanceResult {
                jobs_deleted: 1,
                dead_letter_jobs: 2,
                ..cp_runner_svc::MaintenanceResult::default()
            },
        ),
        (
            "second parent job",
            cp_runner_svc::MaintenanceResult {
                jobs_deleted: 1,
                dead_letter_jobs: 1,
                ..cp_runner_svc::MaintenanceResult::default()
            },
        ),
        (
            "first unreferenced session",
            cp_runner_svc::MaintenanceResult {
                sessions_deleted: 1,
                dead_letter_jobs: 1,
                ..cp_runner_svc::MaintenanceResult::default()
            },
        ),
        (
            "second unreferenced session",
            cp_runner_svc::MaintenanceResult {
                sessions_deleted: 1,
                dead_letter_jobs: 1,
                ..cp_runner_svc::MaintenanceResult::default()
            },
        ),
    ] {
        assert_eq!(
            store.maintain(limits).await.expect(label),
            expected,
            "each batch spends one shared non-receipt row in child-first order"
        );
    }
    assert_eq!(
        sqlx::query_as::<_, (i64, i64, i64, i64, String, String, i64, i64, bool)>(
            "SELECT (SELECT count(*)::BIGINT FROM runner_poll_receipts), \
                    (SELECT count(*)::BIGINT FROM job_attempts), \
                    (SELECT count(*)::BIGINT FROM jobs), \
                    (SELECT count(*)::BIGINT FROM runner_sessions), \
                    (SELECT state FROM jobs WHERE job_id = 'cleanup-inside'), \
                    (SELECT state FROM job_attempts WHERE job_id = 'cleanup-inside'), \
                    (SELECT first_session_generation FROM runner_process_instances WHERE process_instance_id = '550e8400-e29b-41d4-a716-446655440221'::uuid), \
                    (SELECT last_session_generation FROM runner_process_instances WHERE process_instance_id = '550e8400-e29b-41d4-a716-446655440221'::uuid), \
                    (SELECT closed_at IS NOT NULL FROM runner_process_instances WHERE process_instance_id = '550e8400-e29b-41d4-a716-446655440221'::uuid)",
        )
        .fetch_one(&pool)
        .await
        .expect("read equality cleanup and retained tombstone state"),
        (1, 1, 1, 1, "dead_letter".to_owned(), "expired".to_owned(), 4, 6, true),
        "inside-retention data remains while detailed old sessions are deleted and tombstone range survives"
    );
    assert_eq!(
        store
            .maintain(limits)
            .await
            .expect("inside-retention maintenance batch"),
        cp_runner_svc::MaintenanceResult {
            receipts_deleted: 0,
            attempts_deleted: 0,
            jobs_deleted: 0,
            sessions_deleted: 0,
            active_sessions: 0,
            stale_capacity_rows: 0,
            current_leases: 0,
            dead_letter_jobs: 1,
        },
        "just-inside configured retention does not delete data"
    );
    assert_eq!(
        store
            .poll(
                FleetPrincipal::from_certificate_sha256([0xabu8; 32]),
                &poll_for_process(
                    "550e8400-e29b-41d4-a716-446655440221",
                    1,
                    "550e8400-e29b-41d4-a716-446655440232",
                    None,
                    false,
                ),
            )
            .await
            .expect("closed process reuse receives a stable store outcome"),
        FleetStoreOutcome::Rejected(FleetStoreRejection::SessionFenced),
        "cleanup cannot reopen a retained lifetime process tombstone"
    );
    drop_schema(&pool, &schema).await;
}

/// The five-second maintenance statement budget must be set before the
/// database call, so cancellation rolls back every deletion in that call.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn adapter_maintenance_statement_timeout_rolls_back_without_late_deletion() {
    let (store, pool, schema) = migrated_store().await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "GRANT CREATE ON SCHEMA \"{schema}\" TO cp_control_plane_owner; \
         SET ROLE cp_control_plane_owner; \
         INSERT INTO runner_process_instances VALUES \
             ('tenant-a','runner-a','550e8400-e29b-41d4-a716-446655440351',clock_timestamp()-interval '1 day',1,1,clock_timestamp()-interval '1 hour'); \
         INSERT INTO runner_sessions VALUES \
             ('tenant-a','runner-a','550e8400-e29b-41d4-a716-446655440351','550e8400-e29b-41d4-a716-446655440352',1,1,clock_timestamp()-interval '1 day',clock_timestamp()-interval '1 hour','closed'); \
         INSERT INTO runner_poll_receipts VALUES \
             ('tenant-a','runner-a','550e8400-e29b-41d4-a716-446655440351','550e8400-e29b-41d4-a716-446655440353',1,decode(repeat('a1',32),'hex'),'{{}}'::jsonb,clock_timestamp()-interval '1 day',clock_timestamp()-interval '1 hour'); \
         CREATE FUNCTION cp_fleet_test_pause_maintenance_delete() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN PERFORM pg_catalog.pg_sleep(6); RETURN OLD; END $$; \
         CREATE TRIGGER cp_fleet_test_pause_maintenance_delete \
         BEFORE DELETE ON runner_poll_receipts FOR EACH ROW \
         EXECUTE FUNCTION cp_fleet_test_pause_maintenance_delete(); \
         RESET ROLE"
    )))
    .execute(&pool)
    .await
    .expect("install a database-controlled maintenance timeout fixture");

    let mut direct = pool
        .begin()
        .await
        .expect("begin direct maintenance transaction");
    sqlx::raw_sql("SET LOCAL statement_timeout = '5s'")
        .execute(&mut *direct)
        .await
        .expect("set direct maintenance statement timeout");
    let direct_error =
        sqlx::query_scalar::<_, String>("SELECT cp_fleet_maintain(1, 1, 900, 30)::TEXT")
            .fetch_one(&mut *direct)
            .await
            .expect_err("maintenance must exceed the statement timeout");
    let sqlstate = match &direct_error {
        sqlx::Error::Database(database_error) => database_error.code(),
        _ => None,
    };
    assert_eq!(sqlstate.as_deref(), Some("57014"));
    direct
        .rollback()
        .await
        .expect("rollback direct timeout transaction");
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*)::BIGINT FROM runner_poll_receipts")
            .fetch_one(&pool)
            .await
            .expect("read receipt after direct timeout"),
        1,
        "direct statement cancellation leaves no deleted receipt"
    );

    assert_eq!(
        store
            .maintain(MaintenanceLimits {
                receipt_rows: 1,
                other_rows: 1,
            })
            .await,
        Err(FleetStoreError::Unavailable),
        "store sanitizes maintenance statement timeout"
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*)::BIGINT FROM runner_poll_receipts")
            .fetch_one(&pool)
            .await
            .expect("read receipt after store timeout"),
        1,
        "store timeout rolls back and cannot mutate later"
    );
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn adapter_postgresql_outage_is_sanitized_and_cannot_allocate_in_memory_work() {
    let (_online_store, pool, schema) = migrated_store().await;
    let before: (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*)::BIGINT FROM runner_sessions), \
                (SELECT count(*)::BIGINT FROM runner_poll_receipts), \
                (SELECT count(*)::BIGINT FROM runner_capacity_current), \
                (SELECT count(*)::BIGINT FROM job_attempts)",
    )
    .fetch_one(&pool)
    .await
    .expect("capture online database state before unavailable-store poll");
    let unavailable_pool = PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(200))
        .connect_lazy("postgresql://outage:outage@127.0.0.1:1/outage?sslmode=disable")
        .expect("construct a pool whose PostgreSQL endpoint is unavailable");
    let unavailable_store = PostgresFleetStore::new(unavailable_pool, settings());

    // The production mutation this catches is an adapter fallback that fabricates
    // an accepted response or lease after a real PostgreSQL connection refusal.
    let error = unavailable_store
        .poll(
            FleetPrincipal::from_certificate_sha256([0xabu8; 32]),
            &contract_poll_for_process(
                "550e8400-e29b-41d4-a716-446655440241",
                1,
                "550e8400-e29b-41d4-a716-446655440242",
                None,
            ),
        )
        .await
        .expect_err("unavailable PostgreSQL cannot return an in-memory assignment");
    assert_eq!(error, FleetStoreError::Unavailable);
    assert_eq!(error.to_string(), "fleet store unavailable");
    assert_eq!(
        sqlx::query_as::<_, (i64, i64, i64, i64)>(
            "SELECT (SELECT count(*)::BIGINT FROM runner_sessions), \
                    (SELECT count(*)::BIGINT FROM runner_poll_receipts), \
                    (SELECT count(*)::BIGINT FROM runner_capacity_current), \
                    (SELECT count(*)::BIGINT FROM job_attempts)",
        )
        .fetch_one(&pool)
        .await
        .expect("read durable online database state after unavailable-store poll"),
        before,
        "an unavailable independent pool has no memory-only authority over durable work",
    );
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn adapter_takeover_time_is_captured_after_the_current_session_lock() {
    let (store, pool, schema) = migrated_store().await;
    let principal = FleetPrincipal::from_certificate_sha256([0xabu8; 32]);
    let FleetStoreOutcome::Accepted(first) = store
        .poll(
            principal,
            &contract_poll_for_process(
                "550e8400-e29b-41d4-a716-446655440243",
                1,
                "550e8400-e29b-41d4-a716-446655440244",
                None,
            ),
        )
        .await
        .expect("open initial session")
    else {
        unreachable!("initial session opens")
    };
    let first_session_id = response_identifier(
        serde_json::to_value(first.session.clone()).expect("serialize initial session"),
        "session_id",
    );
    let mut holder = PgConnection::connect(&test_database_url())
        .await
        .expect("connect current-session lock holder");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "BEGIN; SET LOCAL search_path TO \"{schema}\"; SET LOCAL ROLE cp_control_plane_owner; \
         SELECT 1 FROM runner_sessions WHERE session_id = '{first_session_id}'::uuid FOR UPDATE"
    )))
    .execute(&mut holder)
    .await
    .expect("hold current session lock");
    let takeover_store = store.clone();
    let takeover = tokio::spawn(async move {
        takeover_store
            .poll(
                principal,
                &contract_poll_for_process(
                    "550e8400-e29b-41d4-a716-446655440245",
                    1,
                    "550e8400-e29b-41d4-a716-446655440246",
                    None,
                ),
            )
            .await
    });
    wait_for_fleet_poll_lock(&pool).await;
    let boundary_ms: i64 = sqlx::query_scalar(
        "UPDATE runner_sessions \
         SET opened_at = clock_timestamp() - interval '5 seconds' \
         WHERE session_id = $1::uuid \
         RETURNING floor(date_part('epoch', opened_at + interval '5 seconds') * 1000)::BIGINT",
    )
    .bind(&first_session_id)
    .fetch_one(&mut holder)
    .await
    .expect("advance takeover eligibility while the poll waits on the session lock");
    sqlx::raw_sql("COMMIT")
        .execute(&mut holder)
        .await
        .expect("release current-session decision barrier");
    // The production mutation is process takeover. Capturing time before this
    // lock would retain the rate limit; after it, takeover is eligible.
    let FleetStoreOutcome::Accepted(response) = takeover
        .await
        .expect("join delayed-lock takeover poll")
        .expect("takeover receives a stable store outcome")
    else {
        unreachable!("post-lock takeover is accepted")
    };
    assert_eq!(response.session.generation, 2);
    assert_eq!(
        response.replay_status,
        ne_protocol::fleet::FleetReplayStatus::Fresh
    );
    assert!(
        response.server_time_unix_ms >= boundary_ms,
        "the public decision time is captured after the current-session lock"
    );
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn adapter_receipt_obsolescence_time_is_captured_after_the_replay_lease_lock() {
    let (store, pool, schema) = migrated_store().await;
    let principal = FleetPrincipal::from_certificate_sha256([0xabu8; 32]);
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        "SET ROLE cp_control_plane_owner; \
         INSERT INTO jobs VALUES ('tenant-a','job-delayed-replay','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),2,'ready',NULL); \
         RESET ROLE"
            .to_owned(),
    ))
    .execute(&pool)
    .await
    .expect("create replay lease fixture");
    let request = contract_poll_for_process(
        "550e8400-e29b-41d4-a716-446655440247",
        1,
        "550e8400-e29b-41d4-a716-446655440248",
        None,
    );
    let FleetStoreOutcome::Accepted(first) = store
        .poll(principal, &request)
        .await
        .expect("accept leased receipt fixture")
    else {
        unreachable!("fixture poll is accepted")
    };
    let lease_id = response_identifier(
        serde_json::to_value(&first.leases[0]).expect("serialize fixture lease"),
        "lease_id",
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        "SET ROLE cp_control_plane_owner; \
         UPDATE runner_poll_receipts \
         SET result_core = jsonb_set(result_core, '{server_time_unix_ms}', '0'::jsonb) \
         WHERE request_id = '550e8400-e29b-41d4-a716-446655440248'::uuid; \
         RESET ROLE"
            .to_owned(),
    ))
    .execute(&pool)
    .await
    .expect("make the immutable-fixture timestamp distinguish a fresh replay time");
    let mut holder = PgConnection::connect(&test_database_url())
        .await
        .expect("connect replay lease lock holder");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "BEGIN; SET LOCAL search_path TO \"{schema}\"; SET LOCAL ROLE cp_control_plane_owner; \
         SELECT 1 FROM job_attempts WHERE lease_id = '{lease_id}'::uuid FOR UPDATE"
    )))
    .execute(&mut holder)
    .await
    .expect("hold replay lease lock");
    let replay_store = store.clone();
    let replay_request = request.clone();
    let replay = tokio::spawn(async move { replay_store.poll(principal, &replay_request).await });
    wait_for_fleet_poll_lock(&pool).await;
    let boundary_ms: i64 = sqlx::query_scalar(
        "UPDATE job_attempts SET lease_expires_at = clock_timestamp() \
         WHERE lease_id = $1::uuid \
         RETURNING floor(date_part('epoch', lease_expires_at) * 1000)::BIGINT",
    )
    .bind(&lease_id)
    .fetch_one(&mut holder)
    .await
    .expect("cross the replay lease expiry boundary while the poll waits");
    sqlx::raw_sql("COMMIT")
        .execute(&mut holder)
        .await
        .expect("release replay lease decision barrier");
    // The production mutation is receipt replay. It must not return work once
    // its locked lease is obsolete, and its public time must be post-lock.
    let FleetStoreOutcome::Accepted(response) = replay
        .await
        .expect("join delayed replay poll")
        .expect("obsolete receipt is a stable acknowledgement")
    else {
        unreachable!("obsolete receipt is accepted")
    };
    assert_eq!(
        response.replay_status,
        ne_protocol::fleet::FleetReplayStatus::ReceiptObsolete
    );
    assert!(
        response.leases.is_empty(),
        "obsolete receipt returns no work"
    );
    assert!(
        response.server_time_unix_ms >= boundary_ms,
        "the public replay time is captured after the replay lease lock"
    );
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn adapter_lease_operation_time_is_captured_after_the_attempt_lock() {
    let (store, pool, schema) = migrated_store().await;
    let principal = FleetPrincipal::from_certificate_sha256([0xabu8; 32]);
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        "SET ROLE cp_control_plane_owner; \
         INSERT INTO jobs VALUES ('tenant-a','job-delayed-renewal','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),2,'ready',NULL); \
         RESET ROLE"
            .to_owned(),
    ))
    .execute(&pool)
    .await
    .expect("create lease-operation fixture");
    let process_id = "550e8400-e29b-41d4-a716-446655440249";
    let FleetStoreOutcome::Accepted(first) = store
        .poll(
            principal,
            &contract_poll_for_process(process_id, 1, "550e8400-e29b-41d4-a716-446655440250", None),
        )
        .await
        .expect("accept renewable lease fixture")
    else {
        unreachable!("fixture poll is accepted")
    };
    let session_id = response_identifier(
        serde_json::to_value(first.session.clone()).expect("serialize fixture session"),
        "session_id",
    );
    let lease_id = response_identifier(
        serde_json::to_value(&first.leases[0]).expect("serialize renewable lease"),
        "lease_id",
    );
    let mut holder = PgConnection::connect(&test_database_url())
        .await
        .expect("connect lease-operation lock holder");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "BEGIN; SET LOCAL search_path TO \"{schema}\"; SET LOCAL ROLE cp_control_plane_owner; \
         SELECT 1 FROM job_attempts WHERE lease_id = '{lease_id}'::uuid FOR UPDATE"
    )))
    .execute(&mut holder)
    .await
    .expect("hold requested renewal attempt lock");
    let renewal_store = store.clone();
    let renewal_session_id = session_id.clone();
    let renewal_lease_id = lease_id.clone();
    let renewal = tokio::spawn(async move {
        renewal_store
            .poll(
                principal,
                &lease_operation_poll_for_process(
                    process_id,
                    2,
                    "550e8400-e29b-41d4-a716-446655440251",
                    &renewal_session_id,
                    &format!(
                        r#"[{{"job_id":"job-delayed-renewal","lease_id":"{renewal_lease_id}","attempt_generation":1}}]"#
                    ),
                    "[]",
                ),
            )
            .await
    });
    wait_for_fleet_poll_lock(&pool).await;
    sqlx::query(
        "UPDATE job_attempts SET lease_expires_at = clock_timestamp() WHERE lease_id = $1::uuid",
    )
    .bind(&lease_id)
    .execute(&mut holder)
    .await
    .expect("cross renewal expiry boundary while the poll waits on the attempt lock");
    sqlx::raw_sql("COMMIT")
        .execute(&mut holder)
        .await
        .expect("release renewal decision barrier");
    // The production mutation is lease renewal. A clock sampled before its
    // locked attempt could renew an already-expired lease and advance sequence.
    assert_eq!(
        renewal.await.expect("join delayed renewal poll"),
        Err(FleetStoreError::Internal)
    );
    assert_eq!(
        sqlx::query_as::<_, (i64, i64, String)>(
            "SELECT (SELECT last_sequence FROM runner_sessions WHERE session_id = $1::uuid), \
                    (SELECT revision FROM runner_capacity_current WHERE session_id = $1::uuid), \
                    (SELECT state FROM job_attempts WHERE lease_id = $2::uuid)",
        )
        .bind(&session_id)
        .bind(&lease_id)
        .fetch_one(&pool)
        .await
        .expect("read post-boundary renewal state"),
        (1, 1, "leased".to_owned()),
        "expired renewal rolls back its capacity and sequence transition",
    );
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn adapter_expiry_recovery_time_is_captured_after_the_recovery_lock() {
    let (store, pool, schema) = migrated_store().await;
    let principal = FleetPrincipal::from_certificate_sha256([0xabu8; 32]);
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        "SET ROLE cp_control_plane_owner; \
         INSERT INTO jobs VALUES ('tenant-a','job-delayed-recovery','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),2,'ready',NULL); \
         RESET ROLE"
            .to_owned(),
    ))
    .execute(&pool)
    .await
    .expect("create expiry-recovery fixture");
    let process_id = "550e8400-e29b-41d4-a716-446655440252";
    let FleetStoreOutcome::Accepted(first) = store
        .poll(
            principal,
            &contract_poll_for_process(process_id, 1, "550e8400-e29b-41d4-a716-446655440253", None),
        )
        .await
        .expect("accept leased recovery fixture")
    else {
        unreachable!("fixture poll is accepted")
    };
    let session_id = response_identifier(
        serde_json::to_value(first.session.clone()).expect("serialize recovery session"),
        "session_id",
    );
    let lease_id = response_identifier(
        serde_json::to_value(&first.leases[0]).expect("serialize recovery lease"),
        "lease_id",
    );
    let mut holder = PgConnection::connect(&test_database_url())
        .await
        .expect("connect recovery lock holder");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "BEGIN; SET LOCAL search_path TO \"{schema}\"; SET LOCAL ROLE cp_control_plane_owner; \
         SELECT 1 FROM job_attempts WHERE lease_id = '{lease_id}'::uuid FOR UPDATE"
    )))
    .execute(&mut holder)
    .await
    .expect("hold recovery attempt lock");
    let recovery_store = store.clone();
    let recovery_session_id = session_id.clone();
    let recovery = tokio::spawn(async move {
        recovery_store
            .poll(
                principal,
                &contract_poll_for_process(
                    process_id,
                    2,
                    "550e8400-e29b-41d4-a716-446655440254",
                    Some((&recovery_session_id, 1)),
                ),
            )
            .await
    });
    wait_for_fleet_poll_lock(&pool).await;
    let boundary_ms: i64 = sqlx::query_scalar(
        "UPDATE job_attempts SET lease_expires_at = clock_timestamp() \
         WHERE lease_id = $1::uuid \
         RETURNING floor(date_part('epoch', lease_expires_at) * 1000)::BIGINT",
    )
    .bind(&lease_id)
    .fetch_one(&mut holder)
    .await
    .expect("cross expiry-recovery boundary while the poll waits on recovery lock");
    sqlx::raw_sql("COMMIT")
        .execute(&mut holder)
        .await
        .expect("release recovery decision barrier");
    // The production mutation is expiry recovery. A pre-lock clock would keep
    // the old lease current; the post-lock decision expires it exactly once.
    let FleetStoreOutcome::Accepted(response) = recovery
        .await
        .expect("join delayed recovery poll")
        .expect("recovery returns a stable response")
    else {
        unreachable!("recovery poll is accepted")
    };
    assert!(
        response.leases.is_empty(),
        "recovered job was not preselected"
    );
    assert!(
        response.server_time_unix_ms >= boundary_ms,
        "the recovery response time is captured after the recovery lock"
    );
    assert_eq!(
        sqlx::query_as::<_, (String, String, i64)>(
            "SELECT (SELECT state FROM jobs WHERE job_id = 'job-delayed-recovery'), \
                    (SELECT state FROM job_attempts WHERE lease_id = $1::uuid), \
                    (SELECT last_sequence FROM runner_sessions WHERE session_id = $2::uuid)",
        )
        .bind(&lease_id)
        .bind(&session_id)
        .fetch_one(&pool)
        .await
        .expect("read durable expiry-recovery result"),
        ("ready".to_owned(), "expired".to_owned(), 2),
        "the post-lock recovery commits exactly the expired attempt and next sequence",
    );
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn adapter_tenant_recovery_reclaims_revoked_runner_lease_then_fences_old_runner() {
    let (store, pool, schema) = migrated_store().await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        "INSERT INTO runners (runner_id,tenant_id,state,created_at,updated_at,revoked_at) \
         VALUES ('runner-b','tenant-a','active',1,1,NULL); \
         INSERT INTO runner_certificates (certificate_sha256,runner_id,tenant_id,state,created_at,revoked_at) \
         VALUES (decode(repeat('bc',32),'hex'),'runner-b','tenant-a','active',1,NULL); \
         SET ROLE cp_control_plane_owner; \
         INSERT INTO jobs VALUES ('tenant-a','job-tenant-recovery','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),2,'ready',NULL); \
         RESET ROLE"
            .to_owned(),
    ))
    .execute(&pool)
    .await
    .expect("create second runner and stranded lease fixture");
    let principal_a = FleetPrincipal::from_certificate_sha256([0xabu8; 32]);
    let principal_b = FleetPrincipal::from_certificate_sha256([0xbcu8; 32]);
    let process_a = "550e8400-e29b-41d4-a716-446655440261";
    let FleetStoreOutcome::Accepted(first) = store
        .poll(
            principal_a,
            &contract_poll_for_process(process_a, 1, "550e8400-e29b-41d4-a716-446655440262", None),
        )
        .await
        .expect("runner-a leases generation one")
    else {
        unreachable!("runner-a receives the fixture lease")
    };
    let session_a = response_identifier(
        serde_json::to_value(first.session.clone()).expect("serialize runner-a session"),
        "session_id",
    );
    let lease_a = response_identifier(
        serde_json::to_value(&first.leases[0]).expect("serialize generation-one lease"),
        "lease_id",
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "UPDATE runners SET state = 'revoked', revoked_at = 2 WHERE tenant_id = 'tenant-a' AND runner_id = 'runner-a'; \
         SET ROLE cp_control_plane_owner; \
         UPDATE job_attempts SET lease_expires_at = clock_timestamp() WHERE lease_id = '{lease_a}'::uuid; \
         RESET ROLE"
    )))
    .execute(&pool)
    .await
    .expect("make runner-a unavailable and its lease exactly expired");

    // The production mutation is tenant recovery of another runner's expired
    // attempt. It must close generation one even though runner-a cannot poll.
    let FleetStoreOutcome::Accepted(recovered) = store
        .poll(
            principal_b,
            &contract_poll_for_process(
                "550e8400-e29b-41d4-a716-446655440263",
                1,
                "550e8400-e29b-41d4-a716-446655440264",
                None,
            ),
        )
        .await
        .expect("runner-b receives a recovery acknowledgement")
    else {
        unreachable!("recovery is accepted without a preselected lease")
    };
    assert!(recovered.leases.is_empty());
    assert_eq!(
        sqlx::query_as::<_, (String, String, i64)>(
            "SELECT (SELECT state FROM jobs WHERE job_id = 'job-tenant-recovery'), \
                    (SELECT state FROM job_attempts WHERE lease_id = $1::uuid), \
                    (SELECT count(*)::BIGINT FROM job_attempts WHERE job_id = 'job-tenant-recovery')",
        )
        .bind(&lease_a)
        .fetch_one(&pool)
        .await
        .expect("read tenant-recovered durable state"),
        ("ready".to_owned(), "expired".to_owned(), 1),
        "runner-b reclaims only the expired generation once",
    );
    let session_b = response_identifier(
        serde_json::to_value(recovered.session.clone()).expect("serialize runner-b session"),
        "session_id",
    );
    let FleetStoreOutcome::Accepted(second) = store
        .poll(
            principal_b,
            &contract_poll_for_process(
                "550e8400-e29b-41d4-a716-446655440263",
                2,
                "550e8400-e29b-41d4-a716-446655440265",
                Some((&session_b, 1)),
            ),
        )
        .await
        .expect("runner-b receives generation two")
    else {
        unreachable!("recovered job is assignable on the next contiguous poll")
    };
    let lease_b = response_identifier(
        serde_json::to_value(&second.leases[0]).expect("serialize generation-two lease"),
        "lease_id",
    );
    assert_eq!(second.leases[0].attempt_generation, 2);
    let before_old_runner_poll: (String, String, i64) = sqlx::query_as(
        "SELECT (SELECT state FROM jobs WHERE job_id = 'job-tenant-recovery'), \
                (SELECT state FROM job_attempts WHERE lease_id = $1::uuid), \
                (SELECT count(*)::BIGINT FROM job_attempts WHERE job_id = 'job-tenant-recovery')",
    )
    .bind(&lease_b)
    .fetch_one(&pool)
    .await
    .expect("capture generation-two state before old runner attempt");
    let renewal = format!(
        r#"[{{"job_id":"job-tenant-recovery","lease_id":"{lease_b}","attempt_generation":2}}]"#
    );
    assert_eq!(
        store
            .poll(
                principal_a,
                &lease_operation_poll_for_process(
                    process_a,
                    2,
                    "550e8400-e29b-41d4-a716-446655440266",
                    &session_a,
                    &renewal,
                    "[]",
                ),
            )
            .await
            .expect("revoked runner receives a stable rejection"),
        FleetStoreOutcome::Rejected(FleetStoreRejection::LifecycleDenied),
        "runner-a cannot renew runner-b's generation two lease",
    );
    assert_eq!(
        sqlx::query_as::<_, (String, String, i64)>(
            "SELECT (SELECT state FROM jobs WHERE job_id = 'job-tenant-recovery'), \
                    (SELECT state FROM job_attempts WHERE lease_id = $1::uuid), \
                    (SELECT count(*)::BIGINT FROM job_attempts WHERE job_id = 'job-tenant-recovery')",
        )
        .bind(&lease_b)
        .fetch_one(&pool)
        .await
        .expect("read generation-two state after fenced old runner poll"),
        before_old_runner_poll,
    );
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn adapter_concurrent_tenant_recovery_expires_one_stranded_attempt_once() {
    let (store, pool, schema) = migrated_store().await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        "INSERT INTO runners (runner_id,tenant_id,state,created_at,updated_at,revoked_at) VALUES \
             ('runner-b','tenant-a','active',1,1,NULL),('runner-c','tenant-a','active',1,1,NULL); \
         INSERT INTO runner_certificates (certificate_sha256,runner_id,tenant_id,state,created_at,revoked_at) VALUES \
             (decode(repeat('bc',32),'hex'),'runner-b','tenant-a','active',1,NULL), \
             (decode(repeat('cd',32),'hex'),'runner-c','tenant-a','active',1,NULL); \
         SET ROLE cp_control_plane_owner; \
         INSERT INTO jobs VALUES ('tenant-a','job-concurrent-recovery','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),2,'ready',NULL); \
         RESET ROLE"
            .to_owned(),
    ))
    .execute(&pool)
    .await
    .expect("create concurrent tenant recovery fixture");
    let process_a = "550e8400-e29b-41d4-a716-446655440267";
    let FleetStoreOutcome::Accepted(first) = store
        .poll(
            FleetPrincipal::from_certificate_sha256([0xabu8; 32]),
            &contract_poll_for_process(process_a, 1, "550e8400-e29b-41d4-a716-446655440268", None),
        )
        .await
        .expect("runner-a leases concurrent recovery generation one")
    else {
        unreachable!("runner-a receives the stranded lease")
    };
    let lease_a = response_identifier(
        serde_json::to_value(&first.leases[0]).expect("serialize stranded lease"),
        "lease_id",
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "UPDATE runners SET state = 'revoked', revoked_at = 2 WHERE tenant_id = 'tenant-a' AND runner_id = 'runner-a'; \
         SET ROLE cp_control_plane_owner; \
         UPDATE job_attempts SET lease_expires_at = clock_timestamp() WHERE lease_id = '{lease_a}'::uuid; \
         RESET ROLE"
    )))
    .execute(&pool)
    .await
    .expect("strand the exact generation-one lease");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "GRANT CREATE ON SCHEMA \"{schema}\" TO cp_control_plane_owner; \
         SET ROLE cp_control_plane_owner; \
         CREATE FUNCTION cp_fleet_test_pause_recovery() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN PERFORM pg_catalog.pg_advisory_xact_lock(731_606); RETURN NEW; END $$; \
         CREATE TRIGGER cp_fleet_test_pause_recovery \
         BEFORE UPDATE OF state ON job_attempts FOR EACH ROW \
         WHEN (NEW.state = 'expired') EXECUTE FUNCTION cp_fleet_test_pause_recovery(); \
         RESET ROLE"
    )))
    .execute(&pool)
    .await
    .expect("install a database-controlled recovery update barrier");
    let mut holder = PgConnection::connect(&test_database_url())
        .await
        .expect("connect deterministic recovery lock holder");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "BEGIN; SET LOCAL search_path TO \"{schema}\"; \
         SELECT pg_catalog.pg_advisory_xact_lock(731_606)"
    )))
    .execute(&mut holder)
    .await
    .expect("hold the recovery-update advisory barrier");
    let barrier = Arc::new(Barrier::new(3));
    let store_b = store.clone();
    let barrier_b = barrier.clone();
    let poll_b = tokio::spawn(async move {
        barrier_b.wait().await;
        store_b
            .poll(
                FleetPrincipal::from_certificate_sha256([0xbcu8; 32]),
                &contract_poll_for_process(
                    "550e8400-e29b-41d4-a716-446655440269",
                    1,
                    "550e8400-e29b-41d4-a716-446655440270",
                    None,
                ),
            )
            .await
    });
    let store_c = store.clone();
    let barrier_c = barrier.clone();
    let poll_c = tokio::spawn(async move {
        barrier_c.wait().await;
        store_c
            .poll(
                FleetPrincipal::from_certificate_sha256([0xcdu8; 32]),
                &contract_poll_for_process(
                    "550e8400-e29b-41d4-a716-446655440271",
                    1,
                    "550e8400-e29b-41d4-a716-446655440272",
                    None,
                ),
            )
            .await
    });
    barrier.wait().await;
    wait_for_fleet_poll_lock(&pool).await;
    sqlx::raw_sql("COMMIT")
        .execute(&mut holder)
        .await
        .expect("release concurrent recovery update barrier");
    for outcome in [
        poll_b.await.expect("join runner-b recovery poll"),
        poll_c.await.expect("join runner-c recovery poll"),
    ] {
        let FleetStoreOutcome::Accepted(response) = outcome.expect("recovery poll is accepted")
        else {
            unreachable!("recovery callers receive accepted acknowledgements")
        };
        assert!(response.leases.is_empty());
    }
    // The production mutation is expiry recovery under contention. Only one
    // transaction may close the one stranded attempt or create another row.
    assert_eq!(
        sqlx::query_as::<_, (String, String, i64, i64)>(
            "SELECT (SELECT state FROM jobs WHERE job_id = 'job-concurrent-recovery'), \
                    (SELECT state FROM job_attempts WHERE lease_id = $1::uuid), \
                    (SELECT count(*)::BIGINT FROM job_attempts WHERE job_id = 'job-concurrent-recovery'), \
                    (SELECT count(*)::BIGINT FROM job_attempts WHERE job_id = 'job-concurrent-recovery' AND state = 'expired')",
        )
        .bind(&lease_a)
        .fetch_one(&pool)
        .await
        .expect("read concurrently recovered durable state"),
        ("ready".to_owned(), "expired".to_owned(), 1, 1),
        "two authorized tenant recoverers advance one expired attempt exactly once",
    );
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn adapter_foreign_recovery_samples_expiry_only_after_attempt_and_job_lock() {
    let (store, pool, schema) = migrated_store().await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        "INSERT INTO runners (runner_id,tenant_id,state,created_at,updated_at,revoked_at) \
         VALUES ('runner-b','tenant-a','active',1,1,NULL); \
         INSERT INTO runner_certificates (certificate_sha256,runner_id,tenant_id,state,created_at,revoked_at) \
         VALUES (decode(repeat('bc',32),'hex'),'runner-b','tenant-a','active',1,NULL); \
         SET ROLE cp_control_plane_owner; \
         INSERT INTO jobs VALUES ('tenant-a','job-foreign-decision-time','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),2,'ready',NULL); \
         RESET ROLE"
            .to_owned(),
    ))
    .execute(&pool)
    .await
    .expect("create foreign recovery decision-time fixture");
    let FleetStoreOutcome::Accepted(first) = store
        .poll(
            FleetPrincipal::from_certificate_sha256([0xabu8; 32]),
            &contract_poll_for_process(
                "550e8400-e29b-41d4-a716-446655440281",
                1,
                "550e8400-e29b-41d4-a716-446655440282",
                None,
            ),
        )
        .await
        .expect("runner-a leases a still-live generation")
    else {
        unreachable!("runner-a receives the live fixture lease")
    };
    let lease_a = response_identifier(
        serde_json::to_value(&first.leases[0]).expect("serialize runner-a lease"),
        "lease_id",
    );
    let mut holder = PgConnection::connect(&test_database_url())
        .await
        .expect("connect foreign attempt/job lock holder");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "BEGIN; SET LOCAL search_path TO \"{schema}\"; SET LOCAL ROLE cp_control_plane_owner; \
         SELECT 1 FROM job_attempts a JOIN jobs j ON j.tenant_id = a.tenant_id AND j.job_id = a.job_id \
         WHERE a.lease_id = '{lease_a}'::uuid FOR UPDATE OF a, j"
    )))
    .execute(&mut holder)
    .await
    .expect("hold runner-a attempt and job before its expiry boundary");
    let recovery_store = store.clone();
    let recovery = tokio::spawn(async move {
        recovery_store
            .poll(
                FleetPrincipal::from_certificate_sha256([0xbcu8; 32]),
                &contract_poll_for_process(
                    "550e8400-e29b-41d4-a716-446655440283",
                    1,
                    "550e8400-e29b-41d4-a716-446655440284",
                    None,
                ),
            )
            .await
    });
    wait_for_fleet_poll_lock(&pool).await;
    let boundary_ms: i64 = sqlx::query_scalar(
        "UPDATE job_attempts SET lease_expires_at = clock_timestamp() \
         WHERE lease_id = $1::uuid \
         RETURNING floor(date_part('epoch', lease_expires_at) * 1000)::BIGINT",
    )
    .bind(&lease_a)
    .fetch_one(&mut holder)
    .await
    .expect("cross the foreign lease expiry boundary while runner-b waits on both locks");
    sqlx::raw_sql("COMMIT")
        .execute(&mut holder)
        .await
        .expect("release the foreign attempt/job lock barrier");
    // The production mutation is cross-runner expiry recovery. A timestamp
    // taken before the foreign attempt/job locks would leave this lease live.
    let FleetStoreOutcome::Accepted(response) = recovery
        .await
        .expect("join delayed foreign recovery poll")
        .expect("runner-b receives an authoritative recovery response")
    else {
        unreachable!("foreign recovery is an accepted acknowledgement")
    };
    assert!(
        response.leases.is_empty(),
        "recovered work was not preselected"
    );
    assert!(
        response.server_time_unix_ms >= boundary_ms,
        "public recovery time is captured after foreign attempt/job locks"
    );
    assert_eq!(
        sqlx::query_as::<_, (String, String, i64)>(
            "SELECT (SELECT state FROM jobs WHERE job_id = 'job-foreign-decision-time'), \
                    (SELECT state FROM job_attempts WHERE lease_id = $1::uuid), \
                    (SELECT count(*)::BIGINT FROM job_attempts WHERE job_id = 'job-foreign-decision-time')",
        )
        .bind(&lease_a)
        .fetch_one(&pool)
        .await
        .expect("read post-lock foreign recovery state"),
        ("ready".to_owned(), "expired".to_owned(), 1),
        "runner-b rechecks the retained foreign identity at post-lock server time",
    );
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn adapter_recovery_prioritizes_expired_attempt_over_32_lower_sorted_live_attempts() {
    let (store, pool, schema) = migrated_store().await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        "SET ROLE cp_control_plane_owner; \
         INSERT INTO runner_process_instances VALUES \
             ('tenant-a','runner-a','550e8400-e29b-41d4-a716-446655440291',clock_timestamp(),1,1,NULL); \
         INSERT INTO runner_sessions VALUES \
             ('tenant-a','runner-a','550e8400-e29b-41d4-a716-446655440291','550e8400-e29b-41d4-a716-446655440292',1,1,clock_timestamp(),NULL,NULL); \
         INSERT INTO jobs (tenant_id,job_id,contract_id,contract_version,payload_sha256,required_slots,priority,ready_at,max_attempts,state,closed_at) \
             SELECT 'tenant-a','aa-live-' || lpad(value::text,2,'0'),'ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),2,'leased',NULL \
             FROM generate_series(1,32) value; \
         INSERT INTO job_attempts (tenant_id,job_id,session_id,runner_id,lease_id,attempt_generation,leased_at,lease_expires_at,state,closed_at,terminal_result_code,cpu_milliseconds,output_bytes) \
             SELECT 'tenant-a','aa-live-' || lpad(value::text,2,'0'),'550e8400-e29b-41d4-a716-446655440292','runner-a', \
                    ('550e8400-e29b-41d4-a716-' || lpad(value::text,12,'0'))::uuid,1,clock_timestamp(),clock_timestamp()+interval '1 hour','leased',NULL,NULL,NULL,NULL \
             FROM generate_series(1,32) value; \
         INSERT INTO jobs VALUES ('tenant-a','zz-expired','ne.test.job','v1',decode(repeat('44',32),'hex'),1,0,clock_timestamp(),2,'leased',NULL); \
         INSERT INTO job_attempts VALUES ('tenant-a','zz-expired','550e8400-e29b-41d4-a716-446655440292','runner-a','550e8400-e29b-41d4-a716-446655440333',1,clock_timestamp()-interval '2 seconds',clock_timestamp()-interval '1 second','leased',NULL,NULL,NULL,NULL); \
         RESET ROLE"
            .to_owned(),
    ))
    .execute(&pool)
    .await
    .expect("create 32-live plus one-expired retained-recovery fixture");

    // The production mutation is bounded recovery selection. Job-identity
    // ordering must not allow 32 lower-sorted live attempts to hide expiry.
    let FleetStoreOutcome::Accepted(response) = store
        .poll(
            FleetPrincipal::from_certificate_sha256([0xabu8; 32]),
            &contract_poll_for_process(
                "550e8400-e29b-41d4-a716-446655440291",
                2,
                "550e8400-e29b-41d4-a716-446655440293",
                Some(("550e8400-e29b-41d4-a716-446655440292", 1)),
            ),
        )
        .await
        .expect("bounded recovery poll")
    else {
        unreachable!("recovery poll is accepted")
    };
    assert!(
        response.leases.is_empty(),
        "leased jobs are not new assignments"
    );
    assert_eq!(
        sqlx::query_as::<_, (String, String, i64, i64, i64, i64)>(
            "SELECT (SELECT state FROM jobs WHERE job_id = 'zz-expired'), \
                    (SELECT state FROM job_attempts WHERE job_id = 'zz-expired'), \
                    (SELECT count(*)::BIGINT FROM jobs WHERE job_id LIKE 'aa-live-%' AND state = 'leased'), \
                    (SELECT count(*)::BIGINT FROM job_attempts WHERE job_id LIKE 'aa-live-%' AND state = 'leased'), \
                    (SELECT count(*)::BIGINT FROM jobs WHERE state = 'ready'), \
                    (SELECT count(*)::BIGINT FROM job_attempts WHERE state = 'expired')",
        )
        .fetch_one(&pool)
        .await
        .expect("read bounded recovery durable state"),
        ("ready".to_owned(), "expired".to_owned(), 32, 32, 1, 1),
        "only the expired higher-sorted job and attempt transition",
    );
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn adapter_recovery_retains_selected_lease_identity_across_generation_replacement() {
    let (store, pool, schema) = migrated_store().await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        "INSERT INTO runners (runner_id,tenant_id,state,created_at,updated_at,revoked_at) \
         VALUES ('runner-b','tenant-a','active',1,1,NULL); \
         INSERT INTO runner_certificates (certificate_sha256,runner_id,tenant_id,state,created_at,revoked_at) \
         VALUES (decode(repeat('bc',32),'hex'),'runner-b','tenant-a','active',1,NULL); \
         SET ROLE cp_control_plane_owner; \
         INSERT INTO jobs VALUES ('tenant-a','job-retained-lease-identity','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),2,'ready',NULL); \
         RESET ROLE"
            .to_owned(),
    ))
    .execute(&pool)
    .await
    .expect("create retained-lease-identity fixture");
    let FleetStoreOutcome::Accepted(first) = store
        .poll(
            FleetPrincipal::from_certificate_sha256([0xabu8; 32]),
            &contract_poll_for_process(
                "550e8400-e29b-41d4-a716-446655440501",
                1,
                "550e8400-e29b-41d4-a716-446655440502",
                None,
            ),
        )
        .await
        .expect("runner-a leases generation one")
    else {
        unreachable!("runner-a receives the generation-one lease")
    };
    let selected_lease_id = response_identifier(
        serde_json::to_value(&first.leases[0]).expect("serialize generation-one lease"),
        "lease_id",
    );
    let replacement_lease_id = "550e8400-e29b-41d4-a716-446655440503";

    // This RLS predicate is a database barrier on the first job-attempt
    // access, which is the nonlocking phase-one recovery scan for this poll.
    // Releasing its advisory holder lets the later lock pass run normally.
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "GRANT CREATE ON SCHEMA \"{schema}\" TO cp_control_plane_owner; \
         SET ROLE cp_control_plane_owner; \
         CREATE FUNCTION cp_fleet_test_pause_selected_recovery_identity(p_lease_id UUID) RETURNS BOOLEAN \
         LANGUAGE plpgsql AS $$ \
         BEGIN \
           IF current_setting('application_name', true) = 'fleet-stale-identity' THEN \
             PERFORM pg_catalog.pg_advisory_xact_lock(731609); \
           END IF; \
           RETURN true; \
         END $$; \
         CREATE FUNCTION cp_fleet_test_pause_replacement_expiry() RETURNS trigger \
         LANGUAGE plpgsql AS $$ \
         BEGIN \
           IF OLD.lease_id = '{replacement_lease_id}'::uuid AND NEW.state = 'expired' THEN \
             PERFORM pg_catalog.pg_advisory_xact_lock(731610); \
           END IF; \
           RETURN NEW; \
         END $$; \
         ALTER TABLE job_attempts ENABLE ROW LEVEL SECURITY; \
         ALTER TABLE job_attempts FORCE ROW LEVEL SECURITY; \
         CREATE POLICY cp_fleet_test_selected_recovery_identity ON job_attempts FOR ALL TO PUBLIC \
           USING (\"{schema}\".cp_fleet_test_pause_selected_recovery_identity(lease_id)) \
           WITH CHECK (true); \
         CREATE TRIGGER cp_fleet_test_pause_replacement_expiry \
           BEFORE UPDATE OF state ON job_attempts FOR EACH ROW \
           WHEN (NEW.state = 'expired') EXECUTE FUNCTION cp_fleet_test_pause_replacement_expiry(); \
         RESET ROLE"
    )))
    .execute(&pool)
    .await
    .expect("install deterministic selected-identity and replacement-expiry barriers");

    let mut selection_holder = PgConnection::connect(&test_database_url())
        .await
        .expect("connect selected-identity advisory barrier holder");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "BEGIN; SET LOCAL search_path TO \"{schema}\"; \
         SELECT pg_catalog.pg_advisory_xact_lock(731609)"
    )))
    .execute(&mut selection_holder)
    .await
    .expect("hold selected-identity advisory barrier");
    let mut replacement_holder = PgConnection::connect(&test_database_url())
        .await
        .expect("connect replacement-expiry advisory barrier holder");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "BEGIN; SET LOCAL search_path TO \"{schema}\"; \
         SELECT pg_catalog.pg_advisory_xact_lock(731610)"
    )))
    .execute(&mut replacement_holder)
    .await
    .expect("hold replacement-expiry advisory barrier");

    let recovery_pool =
        independent_scoped_pool_with_application_name(&schema, "fleet-stale-identity").await;
    sqlx::query_scalar::<_, i32>("SELECT 1")
        .fetch_one(&recovery_pool)
        .await
        .expect("warm selected-identity recovery pool");
    let recovery_store = PostgresFleetStore::new(recovery_pool, settings());
    let recovery = tokio::spawn(async move {
        recovery_store
            .poll(
                FleetPrincipal::from_certificate_sha256([0xbcu8; 32]),
                &contract_poll_for_process(
                    "550e8400-e29b-41d4-a716-446655440504",
                    1,
                    "550e8400-e29b-41d4-a716-446655440505",
                    None,
                ),
            )
            .await
    });
    wait_for_named_fleet_poll_lock(&pool, "fleet-stale-identity").await;

    let mut replacement_writer = PgConnection::connect(&test_database_url())
        .await
        .expect("connect generation-replacement writer");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "BEGIN; SET LOCAL search_path TO \"{schema}\"; SET LOCAL ROLE cp_control_plane_owner; \
         UPDATE job_attempts SET state = 'released', closed_at = clock_timestamp() \
         WHERE lease_id = '{selected_lease_id}'::uuid; \
         UPDATE jobs SET state = 'ready', closed_at = NULL WHERE job_id = 'job-retained-lease-identity'; \
         INSERT INTO job_attempts (tenant_id,job_id,session_id,runner_id,lease_id,attempt_generation,leased_at,lease_expires_at,state,closed_at,terminal_result_code,cpu_milliseconds,output_bytes) \
         SELECT tenant_id,job_id,session_id,runner_id,'{replacement_lease_id}'::uuid,2,clock_timestamp()-interval '2 seconds',clock_timestamp()-interval '1 second','leased',NULL,NULL,NULL,NULL \
         FROM job_attempts WHERE lease_id = '{selected_lease_id}'::uuid; \
         UPDATE jobs SET state = 'leased' WHERE job_id = 'job-retained-lease-identity'; \
         COMMIT"
    )))
    .execute(&mut replacement_writer)
    .await
    .expect("close selected generation one and create expired generation two");
    sqlx::raw_sql("COMMIT")
        .execute(&mut selection_holder)
        .await
        .expect("release phase-one selected-identity barrier");

    // On the defective job-ID retention path, recovery locks generation two
    // and waits in this trigger. With immutable lease retention it completes
    // without acquiring that replacement lock. This observes a database lock,
    // not elapsed time.
    let mut replacement_lock_wait_observed = false;
    let mut recovery_completed = false;
    for _ in 0..1_000 {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS ( \
                 SELECT 1 FROM pg_stat_activity \
                 WHERE datname = current_database() \
                   AND application_name = 'fleet-stale-identity' \
                   AND wait_event_type = 'Lock' \
                   AND query LIKE 'SELECT cp_fleet_poll%' \
             )",
        )
        .fetch_one(&pool)
        .await
        .expect("inspect replacement-generation recovery lock wait");
        if waiting {
            replacement_lock_wait_observed = true;
            break;
        }
        if recovery.is_finished() {
            recovery_completed = true;
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(
        replacement_lock_wait_observed || recovery_completed,
        "recovery neither completed nor reached the deterministic replacement barrier"
    );
    sqlx::raw_sql("COMMIT")
        .execute(&mut replacement_holder)
        .await
        .expect("release replacement-expiry advisory barrier");
    let recovery_outcome = recovery
        .await
        .expect("join selected-identity recovery poll")
        .expect("recovery poll receives an authoritative response");
    let durable: (String, String, String, i64) = sqlx::query_as(
        "SELECT (SELECT state FROM jobs WHERE job_id = 'job-retained-lease-identity'), \
                (SELECT state FROM job_attempts WHERE lease_id = $1::uuid), \
                (SELECT state FROM job_attempts WHERE lease_id = $2::uuid), \
                (SELECT count(*)::BIGINT FROM job_attempts WHERE job_id = 'job-retained-lease-identity')",
    )
    .bind(&selected_lease_id)
    .bind(replacement_lease_id)
    .fetch_one(&pool)
    .await
    .expect("read retained-identity recovery durable state");
    drop_schema(&pool, &schema).await;

    let FleetStoreOutcome::Accepted(response) = recovery_outcome else {
        unreachable!("recovery returns an accepted acknowledgement")
    };
    assert!(response.leases.is_empty());
    assert!(
        !replacement_lock_wait_observed,
        "recovery must not lock generation two after retaining generation one"
    );
    assert_eq!(
        durable,
        (
            "leased".to_owned(),
            "released".to_owned(),
            "leased".to_owned(),
            2,
        ),
        "the stale retained generation cannot mutate the current generation"
    );
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn adapter_operation_and_recovery_lock_shared_jobs_in_one_global_order() {
    let (store, pool, schema) = migrated_store().await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        "INSERT INTO runners (runner_id,tenant_id,state,created_at,updated_at,revoked_at) \
         VALUES ('runner-b','tenant-a','active',1,1,NULL); \
         INSERT INTO runner_certificates (certificate_sha256,runner_id,tenant_id,state,created_at,revoked_at) \
         VALUES (decode(repeat('bc',32),'hex'),'runner-b','tenant-a','active',1,NULL); \
         SET ROLE cp_control_plane_owner; \
         INSERT INTO jobs VALUES \
             ('tenant-a','job-a','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),2,'ready',NULL), \
             ('tenant-a','job-b','ne.test.job','v1',decode(repeat('44',32),'hex'),1,0,clock_timestamp(),2,'ready',NULL); \
         RESET ROLE"
            .to_owned(),
    ))
    .execute(&pool)
    .await
    .expect("create two shared leased-job fixture");
    let FleetStoreOutcome::Accepted(first) = store
        .poll(
            FleetPrincipal::from_certificate_sha256([0xabu8; 32]),
            &contract_poll_for_process_with_ceiling(
                "550e8400-e29b-41d4-a716-446655440401",
                1,
                "550e8400-e29b-41d4-a716-446655440402",
                None,
                2,
            ),
        )
        .await
        .expect("runner-a leases both shared jobs")
    else {
        unreachable!("runner-a receives two fixture leases")
    };
    assert_eq!(first.leases.len(), 2, "fixture has exactly two live leases");
    let session_id = response_identifier(
        serde_json::to_value(&first.session).expect("serialize operation session"),
        "session_id",
    );
    let leases = serde_json::to_value(&first.leases).expect("serialize fixture leases");
    let lease_a = response_identifier(
        leases
            .as_array()
            .and_then(|values| values.iter().find(|value| value["job_id"] == "job-a"))
            .expect("fixture response contains job-a")
            .clone(),
        "lease_id",
    );
    let lease_b = response_identifier(
        leases
            .as_array()
            .and_then(|values| values.iter().find(|value| value["job_id"] == "job-b"))
            .expect("fixture response contains job-b")
            .clone(),
        "lease_id",
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        "SET ROLE cp_control_plane_owner; \
         UPDATE job_attempts SET lease_expires_at = CASE job_id \
             WHEN 'job-a' THEN clock_timestamp() + interval '2 hours' \
             WHEN 'job-b' THEN clock_timestamp() + interval '1 hour' \
         END \
         WHERE job_id IN ('job-a', 'job-b'); \
         RESET ROLE"
            .to_owned(),
    ))
    .execute(&pool)
    .await
    .expect("make job-b the earliest recovery identity while both leases remain live");

    // The test policy pauses runner-a while it evaluates job-b and recovery
    // while it evaluates job-a. Runner-a therefore owns job-a before recovery
    // can expose whether it locks job-b first. This is a database lock
    // barrier, not time.
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "GRANT CREATE ON SCHEMA \"{schema}\" TO cp_control_plane_owner; \
         SET ROLE cp_control_plane_owner; \
         CREATE FUNCTION cp_fleet_test_pause_operation_job_b(p_job_id TEXT) RETURNS BOOLEAN \
         LANGUAGE plpgsql AS $$ \
         BEGIN \
           IF current_setting('application_name', true) = 'fleet-operation' \
              AND p_job_id = 'job-b' THEN \
             PERFORM pg_catalog.pg_advisory_xact_lock(731607); \
           ELSIF current_setting('application_name', true) = 'fleet-recovery' \
              AND p_job_id = 'job-a' THEN \
             PERFORM pg_catalog.pg_advisory_xact_lock(731608); \
           END IF; \
           RETURN true; \
         END $$; \
         ALTER TABLE job_attempts ENABLE ROW LEVEL SECURITY; \
         ALTER TABLE job_attempts FORCE ROW LEVEL SECURITY; \
         CREATE POLICY cp_fleet_test_lock_order ON job_attempts FOR ALL TO PUBLIC \
           USING (\"{schema}\".cp_fleet_test_pause_operation_job_b(job_id)) \
           WITH CHECK (true); \
         RESET ROLE"
    )))
    .execute(&pool)
    .await
    .expect("install deterministic operation-versus-recovery row barrier");

    let mut advisory_holder = PgConnection::connect(&test_database_url())
        .await
        .expect("connect operation advisory barrier holder");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "BEGIN; SET LOCAL search_path TO \"{schema}\"; \
         SELECT pg_catalog.pg_advisory_xact_lock(731607)"
    )))
    .execute(&mut advisory_holder)
    .await
    .expect("hold deterministic operation advisory barrier");
    let mut recovery_advisory_holder = PgConnection::connect(&test_database_url())
        .await
        .expect("connect recovery advisory barrier holder");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "BEGIN; SET LOCAL search_path TO \"{schema}\"; \
         SELECT pg_catalog.pg_advisory_xact_lock(731608)"
    )))
    .execute(&mut recovery_advisory_holder)
    .await
    .expect("hold deterministic recovery advisory barrier");
    let operation_pool =
        independent_scoped_pool_with_application_name(&schema, "fleet-operation").await;
    sqlx::query_scalar::<_, i32>("SELECT 1")
        .fetch_one(&operation_pool)
        .await
        .expect("warm operation pool before the lock-order race");
    let operation_store = PostgresFleetStore::new(operation_pool, settings());
    let operation_request = lease_operation_poll_for_process(
        "550e8400-e29b-41d4-a716-446655440401",
        2,
        "550e8400-e29b-41d4-a716-446655440403",
        &session_id,
        &format!(
            "[{{\"job_id\":\"job-a\",\"lease_id\":\"{lease_a}\",\"attempt_generation\":1}}, \
              {{\"job_id\":\"job-b\",\"lease_id\":\"{lease_b}\",\"attempt_generation\":1}}]"
        ),
        "[]",
    );
    let operation = tokio::spawn(async move {
        operation_store
            .poll(
                FleetPrincipal::from_certificate_sha256([0xabu8; 32]),
                &operation_request,
            )
            .await
    });
    wait_for_named_fleet_poll_lock(&pool, "fleet-operation").await;

    let recovery_pool =
        independent_scoped_pool_with_application_name(&schema, "fleet-recovery").await;
    sqlx::query_scalar::<_, i32>("SELECT 1")
        .fetch_one(&recovery_pool)
        .await
        .expect("warm recovery pool before the lock-order race");
    let recovery_store = PostgresFleetStore::new(recovery_pool, settings());
    let recovery = tokio::spawn(async move {
        recovery_store
            .poll(
                FleetPrincipal::from_certificate_sha256([0xbcu8; 32]),
                &contract_poll_for_process(
                    "550e8400-e29b-41d4-a716-446655440404",
                    1,
                    "550e8400-e29b-41d4-a716-446655440405",
                    None,
                ),
            )
            .await
    });
    wait_for_named_fleet_poll_lock(&pool, "fleet-recovery").await;

    let mut recovery_lock_probe = PgConnection::connect(&test_database_url())
        .await
        .expect("connect recovery row-lock probe");
    let recovery_locked_job_b = sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "BEGIN; SET LOCAL search_path TO \"{schema}\"; SET LOCAL ROLE cp_control_plane_owner; \
         SELECT 1 FROM job_attempts WHERE job_id = 'job-b' FOR UPDATE NOWAIT"
    )))
    .execute(&mut recovery_lock_probe)
    .await
    .is_err();
    sqlx::raw_sql("ROLLBACK")
        .execute(&mut recovery_lock_probe)
        .await
        .expect("release recovery row-lock probe");
    sqlx::raw_sql("COMMIT")
        .execute(&mut advisory_holder)
        .await
        .expect("release operation advisory barrier into the lock-order race");
    sqlx::raw_sql("COMMIT")
        .execute(&mut recovery_advisory_holder)
        .await
        .expect("release recovery advisory barrier into the lock-order race");

    let operation_result = operation.await.expect("join operation poll");
    let recovery_result = recovery.await.expect("join recovery poll");
    let durable: (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*)::BIGINT FROM job_attempts), \
                (SELECT count(*)::BIGINT FROM job_attempts WHERE state = 'leased'), \
                (SELECT count(*)::BIGINT FROM jobs WHERE state = 'leased'), \
                (SELECT count(*)::BIGINT FROM runner_poll_receipts)",
    )
    .fetch_one(&pool)
    .await
    .expect("read post-race durable state");
    drop_schema(&pool, &schema).await;

    assert!(
        !recovery_locked_job_b,
        "recovery must not lock earlier-expiring job-b before job-a"
    );
    let FleetStoreOutcome::Accepted(operation_response) =
        operation_result.expect("operation must not receive an ambiguous database result")
    else {
        unreachable!("operation poll is accepted")
    };
    let FleetStoreOutcome::Accepted(recovery_response) =
        recovery_result.expect("recovery must not receive an ambiguous database result")
    else {
        unreachable!("recovery poll is accepted")
    };
    assert!(operation_response.leases.is_empty());
    assert!(recovery_response.leases.is_empty());
    assert_eq!(
        durable,
        (2, 2, 2, 3),
        "the operation renews the two original attempts exactly once and recovery creates no duplicate mutation",
    );
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn poll_binds_only_validated_authority_values_in_one_database_call() {
    let (pool, schema) = fake_function_pool(json!({
        "status":"accepted", "protocol_version":1,
        "session":{"session_id":"550e8400-e29b-41d4-a716-446655440002", "generation":1},
        "request_id":"550e8400-e29b-41d4-a716-446655440001", "accepted_sequence":1,
        "server_time_unix_ms":1_700_000_000_000i64, "poll_after_ms":5000,
        "replay_status":"fresh", "leases":[],
        "_assigned_leases":0, "_renewed_leases":0, "_released_leases":0,
        "_completed_leases":0, "_expired_leases":0
    }))
    .await;
    let principal = FleetPrincipal::from_certificate_sha256([0xabu8; 32]);
    let validated = request();
    let store = PostgresFleetStore::new(pool.clone(), settings());

    let outcome = store.poll(principal, &validated).await;

    assert!(outcome.is_ok(), "valid database response is accepted");
    let stored: (Vec<u8>, Vec<u8>, serde_json::Value, i32, i32, i64) = sqlx::query_as(
        "SELECT certificate, request_digest, request, poll_delay, lease_duration, receipt_retention FROM fleet_call_audit",
    )
    .fetch_one(&pool)
    .await
    .expect("read fake function inputs");
    assert_eq!(stored.0, vec![0xabu8; 32]);
    assert_eq!(stored.1, validated.request_sha256().to_vec());
    assert_eq!(stored.2, validated.known_json().clone());
    assert!(stored.2.get("future").is_none());
    assert_eq!(stored.3, 5_000);
    assert_eq!(stored.4, 15_000);
    assert_eq!(stored.5, 600);
    let calls: i64 = sqlx::query_scalar("SELECT count(*)::BIGINT FROM fleet_call_audit")
        .fetch_one(&pool)
        .await
        .expect("count database calls");
    assert_eq!(calls, 1);
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn malformed_database_result_is_a_sanitized_internal_error() {
    let (pool, schema) = fake_function_pool(json!({"status":"accepted","internal":"secret"})).await;
    let store = PostgresFleetStore::new(pool.clone(), settings());

    let error = store
        .poll(
            FleetPrincipal::from_certificate_sha256([0xabu8; 32]),
            &request(),
        )
        .await
        .expect_err("malformed store result must fail safely");

    assert_eq!(error, FleetStoreError::Internal);
    assert_eq!(error.to_string(), "fleet store internal failure");
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn zero_expected_sequence_from_database_is_a_sanitized_internal_error() {
    let (pool, schema) = fake_function_pool(json!({
        "status": "sequence_gap",
        "expected_sequence": 0
    }))
    .await;
    let store = PostgresFleetStore::new(pool.clone(), settings());

    // The production mutation is accepting a semantically impossible sequence
    // gap from the database and exposing it through the private store port.
    let error = store
        .poll(
            FleetPrincipal::from_certificate_sha256([0xabu8; 32]),
            &request(),
        )
        .await
        .expect_err("sequence-gap expected sequence must be positive");
    assert_eq!(error, FleetStoreError::Internal);
    assert_eq!(error.to_string(), "fleet store internal failure");
    drop_schema(&pool, &schema).await;
}
