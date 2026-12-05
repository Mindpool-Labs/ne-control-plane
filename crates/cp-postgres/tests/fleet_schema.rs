//! Live PostgreSQL tests for fleet schema constraints and capability ACLs.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::env;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sqlx::{Connection, PgConnection, PgPool, postgres::PgPoolOptions};

static NEXT_VALUE: AtomicU64 = AtomicU64::new(0);
const MIGRATION_0001: &str = include_str!("../migrations/0001_spent_attestation_nonces.sql");
const MIGRATION_0002: &str = include_str!("../migrations/0002_runner_authorization.sql");
const MIGRATION_0003: &str = include_str!("../migrations/0003_runtime_role_and_runner_updates.sql");
const MIGRATION_0004: &str = include_str!("../migrations/0004_fleet_registry_lease_control.sql");
const MIGRATION_0005: &str = include_str!("../migrations/0005_job_intake_lifecycle.sql");

#[test]
fn job_intake_migration_declares_the_required_schema_inventory() {
    for required in [
        "job_intake_keys",
        "intake_version",
        "intake_fingerprint",
        "required_profile",
        "required_operation",
        "requested_not_before",
        "submitted_at",
        "submitted_by",
        "state_changed_at",
        "state_reason",
        "cancelled_by",
        "cancellation_reason",
        "cp_job_management",
        "cp_job_submit_v1",
        "cp_job_get_v1",
        "cp_job_attempts_v1",
        "cp_job_cancel_v1",
    ] {
        assert!(MIGRATION_0005.contains(required), "missing {required}");
    }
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
    format!("cp_fleet_schema_{started_at}_{unique}")
}

async fn raw(pool: &PgPool, sql: String) -> Result<(), sqlx::Error> {
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
        .execute(pool)
        .await?;
    Ok(())
}

async fn raw_connection(connection: &mut PgConnection, sql: String) -> Result<(), sqlx::Error> {
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
        .execute(connection)
        .await?;
    Ok(())
}

async fn migrated_pool() -> (PgPool, String) {
    let schema = unique_schema();
    let connection_schema = schema.clone();
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .after_connect(move |connection, _| {
            let connection_schema = connection_schema.clone();
            Box::pin(async move {
                sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
                    "RESET ROLE; SET search_path TO \"{connection_schema}\""
                )))
                .execute(connection)
                .await?;
                Ok(())
            })
        })
        .connect(&test_database_url())
        .await
        .expect("connect fleet test database");
    raw(
        &pool,
        format!(
            "CREATE SCHEMA \"{schema}\"; SET search_path TO \"{schema}\"; \
             CREATE TABLE _sqlx_migrations (version BIGINT PRIMARY KEY, description TEXT NOT NULL, \
             installed_on TIMESTAMPTZ NOT NULL DEFAULT now(), success BOOLEAN NOT NULL, \
             checksum BYTEA NOT NULL, execution_time BIGINT NOT NULL); \
             {MIGRATION_0001} {MIGRATION_0002} {MIGRATION_0003} {MIGRATION_0004}"
        ),
    )
    .await
    .expect("migrate isolated fleet schema");
    (pool, schema)
}

async fn migrated_job_pool() -> (PgPool, String) {
    let (pool, schema) = migrated_pool().await;
    raw(
        &pool,
        format!("RESET ROLE; SET search_path TO \"{schema}\"; {MIGRATION_0005}"),
    )
    .await
    .expect("apply job intake migration");
    (pool, schema)
}

async fn drop_schema(pool: &PgPool, schema: &str) {
    raw(
        pool,
        format!("RESET ROLE; DROP SCHEMA \"{schema}\" CASCADE"),
    )
    .await
    .expect("drop isolated fleet schema");
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn job_intake_migration_lock_serializes_with_fleet_assignment() {
    let (pool, schema) = migrated_pool().await;
    create_authorized_runner(&pool, &schema).await;
    raw(
        &pool,
        format!(
            r#"SET search_path TO "{schema}"; SET ROLE cp_control_plane_owner;
               INSERT INTO jobs
               (tenant_id, job_id, contract_id, contract_version, payload_sha256,
                required_slots, priority, ready_at, max_attempts, state, closed_at)
               VALUES ('tenant-a', 'job-migration-lock', 'ne.test.job', 'v1',
                       decode(repeat('33', 32), 'hex'), 1, 0, clock_timestamp(), 3,
                       'ready', NULL);
               RESET ROLE"#
        ),
    )
    .await
    .expect("create ready migration-lock job");

    let mut poll_transaction = pool.begin().await.expect("begin fleet poll transaction");
    raw_connection(
        &mut poll_transaction,
        format!("SET LOCAL search_path TO \"{schema}\"; SET LOCAL ROLE cp_server_runtime"),
    )
    .await
    .expect("set poll transaction role");
    let poll_sql = basic_poll_sql(
        "11",
        "44",
        "00000000-0000-4000-8000-000000000011",
        "00000000-0000-4000-8000-000000000012",
        1,
        None,
    )
    .replace(
        "'supported_contracts','[]'::jsonb",
        "'supported_contracts',jsonb_build_array(jsonb_build_object('id','ne.test.job','version','v1'))",
    );
    let response: String = sqlx::query_scalar(sqlx::AssertSqlSafe(poll_sql))
        .fetch_one(&mut *poll_transaction)
        .await
        .expect("assign ready job inside held poll transaction");
    assert!(response.contains("job-migration-lock"));

    let migration_pool = pool.clone();
    let migration_schema = schema.clone();
    let mut migration = tokio::spawn(async move {
        raw(
            &migration_pool,
            format!("RESET ROLE; SET search_path TO \"{migration_schema}\"; {MIGRATION_0005}"),
        )
        .await
    });
    assert!(
        tokio::time::timeout(Duration::from_millis(250), &mut migration)
            .await
            .is_err(),
        "migration must wait for the fleet transaction before it checks job state"
    );

    poll_transaction
        .commit()
        .await
        .expect("commit fleet assignment");
    let error = migration
        .await
        .expect("join migration task")
        .expect_err("committed leased job must reject migration");
    assert!(
        error
            .to_string()
            .contains("open legacy jobs block job-intake migration")
    );
    let converted_columns: i64 = sqlx::query_scalar(
        "SELECT count(*)::BIGINT FROM information_schema.columns
         WHERE table_schema = $1 AND table_name = 'jobs'
           AND column_name = 'intake_version'",
    )
    .bind(&schema)
    .fetch_one(&pool)
    .await
    .expect("inspect migration rollback");
    assert_eq!(converted_columns, 0);

    drop_schema(&pool, &schema).await;
}

async fn create_authorized_runner(pool: &PgPool, schema: &str) {
    raw(
        pool,
        format!(
            "SET search_path TO \"{schema}\"; \
             INSERT INTO tenants (tenant_id, state, created_at, disabled_at) \
             VALUES ('tenant-a', 'active', 1, NULL), ('tenant-b', 'active', 1, NULL); \
             INSERT INTO runners (runner_id, tenant_id, state, created_at, updated_at, revoked_at) \
             VALUES ('runner-a', 'tenant-a', 'active', 1, 1, NULL), \
                    ('runner-b', 'tenant-b', 'active', 1, 1, NULL); \
             INSERT INTO runner_certificates (certificate_sha256, runner_id, tenant_id, state, created_at, revoked_at) \
             VALUES (decode(repeat('11', 32), 'hex'), 'runner-a', 'tenant-a', 'active', 1, NULL)"
        ),
    )
    .await
    .expect("create authorized runner fixture");
}

async fn owner_error(pool: &PgPool, schema: &str, sql: &str) -> sqlx::Error {
    raw(
        pool,
        format!(
            "SET search_path TO \"{schema}\"; SET ROLE cp_control_plane_owner; {sql}; RESET ROLE"
        ),
    )
    .await
    .expect_err("owner mutation must violate a fleet invariant")
}

async fn create_report_failure_fixture(pool: &PgPool, schema: &str) {
    create_authorized_runner(pool, schema).await;
    raw(
        pool,
        format!(
            "SET search_path TO \"{schema}\"; \
             INSERT INTO runners (runner_id,tenant_id,state,created_at,updated_at,revoked_at) \
             VALUES ('runner-other','tenant-a','active',1,1,NULL)"
        ),
    )
    .await
    .expect("create additional authorization parent through setup path");
    raw(
        pool,
        format!(
            "SET search_path TO \"{schema}\"; SET ROLE cp_control_plane_owner; \
             INSERT INTO runner_process_instances VALUES \
             ('tenant-a','runner-a','00000000-0000-4000-8000-000000000101',clock_timestamp(),1,2,NULL), \
             ('tenant-a','runner-other','00000000-0000-4000-8000-000000000103',clock_timestamp(),1,1,NULL); \
             INSERT INTO runner_sessions VALUES \
             ('tenant-a','runner-a','00000000-0000-4000-8000-000000000101','00000000-0000-4000-8000-000000000102',1,1,clock_timestamp(),NULL,NULL), \
             ('tenant-a','runner-a','00000000-0000-4000-8000-000000000101','00000000-0000-4000-8000-000000000105',2,1,clock_timestamp()-interval '1 hour',clock_timestamp(),'superseded'), \
             ('tenant-a','runner-other','00000000-0000-4000-8000-000000000103','00000000-0000-4000-8000-000000000104',1,1,clock_timestamp(),NULL,NULL); \
             INSERT INTO runner_capacity_current VALUES \
             ('tenant-a','runner-a','00000000-0000-4000-8000-000000000102',1,clock_timestamp(),1,1,0,0,0,0,0,0,'[\"standard\"]'::jsonb,'[\"create\"]'::jsonb); \
             INSERT INTO jobs VALUES \
             ('tenant-a','a-valid','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),2,'leased',NULL), \
             ('tenant-a','b-runner','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),2,'leased',NULL), \
             ('tenant-a','c-session','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),2,'leased',NULL), \
             ('tenant-a','d-lease','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),2,'leased',NULL), \
             ('tenant-a','e-generation','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),2,'leased',NULL); \
             INSERT INTO job_attempts VALUES \
             ('tenant-a','a-valid','00000000-0000-4000-8000-000000000102','runner-a','00000000-0000-4000-8000-000000000201',1,clock_timestamp(),clock_timestamp()+interval '1 hour','leased',NULL,NULL,NULL,NULL), \
             ('tenant-a','b-runner','00000000-0000-4000-8000-000000000104','runner-other','00000000-0000-4000-8000-000000000202',1,clock_timestamp(),clock_timestamp()+interval '1 hour','leased',NULL,NULL,NULL,NULL), \
             ('tenant-a','c-session','00000000-0000-4000-8000-000000000105','runner-a','00000000-0000-4000-8000-000000000203',1,clock_timestamp(),clock_timestamp()+interval '1 hour','leased',NULL,NULL,NULL,NULL), \
             ('tenant-a','d-lease','00000000-0000-4000-8000-000000000102','runner-a','00000000-0000-4000-8000-000000000204',1,clock_timestamp(),clock_timestamp()+interval '1 hour','leased',NULL,NULL,NULL,NULL), \
             ('tenant-a','e-generation','00000000-0000-4000-8000-000000000102','runner-a','00000000-0000-4000-8000-000000000205',1,clock_timestamp(),clock_timestamp()+interval '1 hour','leased',NULL,NULL,NULL,NULL); \
             RESET ROLE"
        ),
    )
    .await
    .expect("create owner-only terminal-report failure fixture");
}

async fn durable_poll_state(_pool: &PgPool, schema: &str) -> String {
    let mut connection = PgConnection::connect(&test_database_url())
        .await
        .expect("acquire durable-state connection");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "RESET ROLE; SET search_path TO \"{schema}\""
    )))
    .execute(&mut connection)
    .await
    .expect("set isolated durable-state connection context");
    let state = sqlx::query_scalar(
        "SELECT jsonb_build_object( \
             'processes', COALESCE((SELECT jsonb_agg(jsonb_build_object('runner_id', runner_id, 'process_instance_id', process_instance_id, 'first_session_generation', first_session_generation, 'last_session_generation', last_session_generation, 'closed_at', closed_at) ORDER BY runner_id, process_instance_id) FROM runner_process_instances), '[]'::jsonb), \
             'attempts', COALESCE((SELECT jsonb_agg(jsonb_build_object('job_id', job_id, 'runner_id', runner_id, 'session_id', session_id, 'lease_id', lease_id, 'attempt_generation', attempt_generation, 'state', state, 'closed_at', closed_at, 'terminal_result_code', terminal_result_code, 'cpu_milliseconds', cpu_milliseconds, 'output_bytes', output_bytes) ORDER BY job_id) FROM job_attempts), '[]'::jsonb), \
             'jobs', COALESCE((SELECT jsonb_agg(jsonb_build_object('job_id', job_id, 'state', state, 'closed_at', closed_at) ORDER BY job_id) FROM jobs), '[]'::jsonb), \
             'receipts', COALESCE((SELECT jsonb_agg(jsonb_build_object('request_id', request_id, 'sequence', sequence, 'result_core', result_core) ORDER BY request_id) FROM runner_poll_receipts), '[]'::jsonb), \
             'sessions', COALESCE((SELECT jsonb_agg(jsonb_build_object('session_id', session_id, 'last_sequence', last_sequence, 'closed_at', closed_at) ORDER BY session_id) FROM runner_sessions), '[]'::jsonb), \
             'capacity', COALESCE((SELECT jsonb_agg(jsonb_build_object('runner_id', runner_id, 'session_id', session_id, 'revision', revision, 'accepted_at', accepted_at, 'profiles', profiles, 'operations', operations) ORDER BY runner_id) FROM runner_capacity_current), '[]'::jsonb) \
         )::TEXT",
    )
    .fetch_one(&mut connection)
    .await
    .expect("snapshot durable poll state");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "RESET ROLE; SET search_path TO \"{schema}\""
    )))
    .execute(&mut connection)
    .await
    .expect("reset durable-state connection context");
    state
}

async fn runtime_poll_error(pool: &PgPool, schema: &str, sql: String) -> String {
    let error = runtime_poll(pool, schema, sql)
        .await
        .expect_err("poll with a later invalid report must fail atomically");
    error.to_string()
}

fn basic_poll_sql(
    certificate_byte: &str,
    digest_byte: &str,
    process_id: &str,
    request_id: &str,
    sequence: i64,
    session: Option<(&str, i64)>,
) -> String {
    let session = match session {
        Some((session_id, generation)) => {
            format!("jsonb_build_object('session_id','{session_id}','generation',{generation})")
        }
        None => "'null'::jsonb".to_owned(),
    };
    format!(
        "SELECT cp_fleet_poll( \
             decode(repeat('{certificate_byte}',32),'hex'),decode(repeat('{digest_byte}',32),'hex'), \
             jsonb_build_object( \
                 'process_instance_id','{process_id}','session',{session}, \
                 'request_id','{request_id}','sequence',{sequence}, \
                 'capacity',jsonb_build_object('revision',{sequence},'configured_workspace_ceiling',1,'registered_workspaces',0,'resident_workspaces',0,'runnable_workspaces',0,'allocated_cpu_millicores',0,'allocated_memory_bytes',0,'warm_pool_reserved_slots',0,'profiles',jsonb_build_array('standard'),'operations',jsonb_build_array('create')), \
                 'supported_contracts','[]'::jsonb,'renewals','[]'::jsonb,'releases','[]'::jsonb,'terminal_reports','[]'::jsonb \
             ),5000,15000,600 \
         )::text"
    )
}

#[allow(clippy::too_many_arguments)]
fn job_dispatch_poll_sql(
    digest_byte: &str,
    request_id: &str,
    sequence: i64,
    revision: i64,
    session_id: Option<&str>,
    ceiling: i32,
    registered: i32,
    warm: i32,
    profiles: &str,
    operations: &str,
    contracts: &str,
) -> String {
    job_dispatch_poll_for_process_sql(
        "00000000-0000-4000-8000-000000000701",
        digest_byte,
        request_id,
        sequence,
        revision,
        session_id.map(|session_id| (session_id, 1)),
        ceiling,
        registered,
        warm,
        profiles,
        operations,
        contracts,
    )
}

#[allow(clippy::too_many_arguments)]
fn job_dispatch_poll_for_process_sql(
    process_id: &str,
    digest_byte: &str,
    request_id: &str,
    sequence: i64,
    revision: i64,
    session: Option<(&str, i64)>,
    ceiling: i32,
    registered: i32,
    warm: i32,
    profiles: &str,
    operations: &str,
    contracts: &str,
) -> String {
    let session = session.map_or_else(
        || "'null'::jsonb".to_owned(),
        |(session_id, generation)| {
            format!("jsonb_build_object('session_id','{session_id}','generation',{generation})")
        },
    );
    format!(
        "SELECT cp_fleet_poll( \
             decode(repeat('11',32),'hex'),decode(repeat('{digest_byte}',32),'hex'), \
             jsonb_build_object( \
                 'process_instance_id','{process_id}', \
                 'session',{session},'request_id','{request_id}','sequence',{sequence}, \
                 'capacity',jsonb_build_object( \
                     'revision',{revision},'configured_workspace_ceiling',{ceiling}, \
                     'registered_workspaces',{registered},'resident_workspaces',{registered}, \
                     'runnable_workspaces',{registered},'allocated_cpu_millicores',0, \
                     'allocated_memory_bytes',0,'warm_pool_reserved_slots',{warm}, \
                     'profiles','{profiles}'::jsonb,'operations','{operations}'::jsonb), \
                 'supported_contracts','{contracts}'::jsonb, \
                 'renewals','[]'::jsonb,'releases','[]'::jsonb,'terminal_reports','[]'::jsonb \
             ),5000,15000,600 \
         )::text"
    )
}

async fn submit_dispatch_job(
    pool: &PgPool,
    job_id: &str,
    contract_id: &str,
    profile: &str,
    operation: &str,
    requested_not_before_unix_us: Option<i64>,
) {
    submit_dispatch_job_with_max_attempts(
        pool,
        job_id,
        contract_id,
        profile,
        operation,
        requested_not_before_unix_us,
        3,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn submit_dispatch_job_with_max_attempts(
    pool: &PgPool,
    job_id: &str,
    contract_id: &str,
    profile: &str,
    operation: &str,
    requested_not_before_unix_us: Option<i64>,
    max_attempts: i32,
) {
    let mut transaction = pool.begin().await.expect("begin job submission");
    sqlx::query("SET LOCAL ROLE cp_job_management")
        .execute(&mut *transaction)
        .await
        .expect("assume job management role");
    let result: String = sqlx::query_scalar(
        "SELECT cp_job_submit_v1( \
             'tenant-a',$1,$2,'1',decode(repeat('33',32),'hex'),$3,$4,0,$5,$6, \
             decode(repeat('44',32),'hex') \
         )->>'status'",
    )
    .bind(job_id)
    .bind(contract_id)
    .bind(profile)
    .bind(operation)
    .bind(requested_not_before_unix_us)
    .bind(max_attempts)
    .fetch_one(&mut *transaction)
    .await
    .expect("submit dispatch fixture");
    assert_eq!(result, "created");
    transaction.commit().await.expect("commit job submission");
}

fn response_session_id(response: &str) -> String {
    serde_json::from_str::<serde_json::Value>(response).expect("poll response is JSON")["session"]
        ["session_id"]
        .as_str()
        .expect("poll response contains session ID")
        .to_owned()
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn job_dispatch_enforces_capacity_revision_monotonicity() {
    let (pool, schema) = migrated_job_pool().await;
    create_authorized_runner(&pool, &schema).await;
    let contracts = r#"[{"id":"agent-run","version":"1"}]"#;
    let first = runtime_poll(
        &pool,
        &schema,
        job_dispatch_poll_sql(
            "71",
            "00000000-0000-4000-8000-000000000711",
            1,
            5,
            None,
            1,
            0,
            0,
            r#"["standard"]"#,
            r#"["create"]"#,
            contracts,
        ),
    )
    .await
    .expect("accept first capacity report");
    assert!(first.contains("accepted"));
    let session_id = response_session_id(&first);

    let same = runtime_poll(
        &pool,
        &schema,
        job_dispatch_poll_sql(
            "72",
            "00000000-0000-4000-8000-000000000712",
            2,
            5,
            Some(&session_id),
            1,
            0,
            0,
            r#"["standard"]"#,
            r#"["create"]"#,
            contracts,
        ),
    )
    .await
    .expect("accept identical capacity revision");
    assert!(same.contains("accepted"));

    for (digest, request_id, revision, ceiling) in [
        ("73", "00000000-0000-4000-8000-000000000713", 4, 1),
        ("74", "00000000-0000-4000-8000-000000000714", 5, 2),
    ] {
        let rejected = runtime_poll(
            &pool,
            &schema,
            job_dispatch_poll_sql(
                digest,
                request_id,
                3,
                revision,
                Some(&session_id),
                ceiling,
                0,
                0,
                r#"["standard"]"#,
                r#"["create"]"#,
                contracts,
            ),
        )
        .await
        .expect("return typed capacity conflict");
        assert!(rejected.contains("request_conflict"));
    }

    let higher = runtime_poll(
        &pool,
        &schema,
        job_dispatch_poll_sql(
            "75",
            "00000000-0000-4000-8000-000000000715",
            3,
            6,
            Some(&session_id),
            2,
            0,
            0,
            r#"["standard"]"#,
            r#"["create"]"#,
            contracts,
        ),
    )
    .await
    .expect("accept higher capacity revision");
    assert!(higher.contains("accepted"));
    let stored: (i64, i32) = sqlx::query_as(
        "SELECT revision, configured_workspace_ceiling FROM runner_capacity_current \
         WHERE tenant_id='tenant-a' AND runner_id='runner-a'",
    )
    .fetch_one(&pool)
    .await
    .expect("read capacity snapshot");
    assert_eq!(stored, (6, 2));

    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn job_dispatch_requires_exact_capability_and_conservative_free_slots() {
    let (pool, schema) = migrated_job_pool().await;
    create_authorized_runner(&pool, &schema).await;
    let first = runtime_poll(
        &pool,
        &schema,
        job_dispatch_poll_sql(
            "81",
            "00000000-0000-4000-8000-000000000811",
            1,
            1,
            None,
            4,
            1,
            1,
            r#"["standard"]"#,
            r#"["create"]"#,
            "[]",
        ),
    )
    .await
    .expect("open dispatch session");
    let session_id = response_session_id(&first);

    for job_id in ["job-exact-1", "job-exact-2", "job-exact-3"] {
        submit_dispatch_job(&pool, job_id, "agent-run", "standard", "create", None).await;
    }
    submit_dispatch_job(
        &pool,
        "job-contract-mismatch",
        "other-run",
        "standard",
        "create",
        None,
    )
    .await;
    submit_dispatch_job(
        &pool,
        "job-future",
        "agent-run",
        "standard",
        "create",
        Some(4_102_444_800_000_000),
    )
    .await;

    for (sequence, profiles, operations, contracts) in [
        (
            2,
            "[]",
            r#"["create"]"#,
            r#"[{"id":"agent-run","version":"1"}]"#,
        ),
        (
            3,
            r#"["standard"]"#,
            "[]",
            r#"[{"id":"agent-run","version":"1"}]"#,
        ),
        (
            4,
            r#"["confidential-azure"]"#,
            r#"["create"]"#,
            r#"[{"id":"agent-run","version":"1"}]"#,
        ),
        (
            5,
            r#"["standard"]"#,
            r#"["execute"]"#,
            r#"[{"id":"agent-run","version":"1"}]"#,
        ),
        (
            6,
            r#"["standard"]"#,
            r#"["create"]"#,
            r#"[{"id":"wrong","version":"1"}]"#,
        ),
        (
            7,
            r#"["standard"]"#,
            r#"["create"]"#,
            r#"[{"id":"agent-run","version":"2"}]"#,
        ),
    ] {
        let response = runtime_poll(
            &pool,
            &schema,
            job_dispatch_poll_sql(
                "82",
                &format!("00000000-0000-4000-8000-{sequence:012}"),
                sequence,
                sequence,
                Some(&session_id),
                4,
                1,
                1,
                profiles,
                operations,
                contracts,
            ),
        )
        .await
        .expect("accept capability-mismatch poll");
        let response: serde_json::Value =
            serde_json::from_str(&response).expect("parse mismatch response");
        assert_eq!(response["leases"], serde_json::json!([]));
    }

    submit_dispatch_job(
        &pool,
        "job-profile-mismatch",
        "agent-run",
        "confidential-azure",
        "create",
        None,
    )
    .await;
    submit_dispatch_job(
        &pool,
        "job-operation-mismatch",
        "agent-run",
        "standard",
        "execute",
        None,
    )
    .await;

    let zero_free = runtime_poll(
        &pool,
        &schema,
        job_dispatch_poll_sql(
            "88",
            "00000000-0000-4000-8000-000000000818",
            8,
            8,
            Some(&session_id),
            2,
            1,
            1,
            r#"["standard"]"#,
            r#"["create"]"#,
            r#"[{"id":"agent-run","version":"1"}]"#,
        ),
    )
    .await
    .expect("accept zero-free-slot poll");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&zero_free).expect("parse zero-free response")["leases"],
        serde_json::json!([])
    );

    let assigned = runtime_poll(
        &pool,
        &schema,
        job_dispatch_poll_sql(
            "89",
            "00000000-0000-4000-8000-000000000819",
            9,
            9,
            Some(&session_id),
            4,
            1,
            1,
            r#"["standard"]"#,
            r#"["create"]"#,
            r#"[{"id":"agent-run","version":"1"}]"#,
        ),
    )
    .await
    .expect("assign only conservative free slots");
    let assigned: serde_json::Value = serde_json::from_str(&assigned).expect("parse leases");
    assert_eq!(assigned["leases"].as_array().expect("lease array").len(), 2);

    let no_over_assignment = runtime_poll(
        &pool,
        &schema,
        job_dispatch_poll_sql(
            "8a",
            "00000000-0000-4000-8000-000000000820",
            10,
            10,
            Some(&session_id),
            4,
            1,
            1,
            r#"["standard"]"#,
            r#"["create"]"#,
            r#"[{"id":"agent-run","version":"1"}]"#,
        ),
    )
    .await
    .expect("accept saturated repeat poll");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&no_over_assignment)
            .expect("parse saturated response")["leases"],
        serde_json::json!([])
    );

    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn job_dispatch_excludes_legacy_version_zero_jobs() {
    let (pool, schema) = migrated_pool().await;
    create_authorized_runner(&pool, &schema).await;
    raw(
        &pool,
        "SET ROLE cp_control_plane_owner; \
         INSERT INTO jobs VALUES \
             ('tenant-a','legacy-terminal','agent-run','1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),1,'dead_letter',clock_timestamp()); \
         RESET ROLE"
            .to_owned(),
    )
    .await
    .expect("create terminal legacy job");
    raw(
        &pool,
        format!("RESET ROLE; SET search_path TO \"{schema}\"; {MIGRATION_0005}"),
    )
    .await
    .expect("apply job intake migration with terminal legacy job");

    let response = runtime_poll(
        &pool,
        &schema,
        job_dispatch_poll_sql(
            "91",
            "00000000-0000-4000-8000-000000000901",
            1,
            1,
            None,
            1,
            0,
            0,
            r#"["standard"]"#,
            r#"["create"]"#,
            r#"[{"id":"agent-run","version":"1"}]"#,
        ),
    )
    .await
    .expect("poll after terminal legacy migration");
    let response: serde_json::Value = serde_json::from_str(&response).expect("parse response");
    assert_eq!(response["leases"], serde_json::json!([]));
    assert_eq!(
        sqlx::query_as::<_, (i16, String, String)>(
            "SELECT intake_version, state, state_reason FROM jobs WHERE job_id = 'legacy-terminal'",
        )
        .fetch_one(&pool)
        .await
        .expect("read migrated legacy job"),
        (0, "dead_letter".to_owned(), "legacy_migration".to_owned())
    );
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn job_dispatch_limits_each_poll_to_sixteen_assignments() {
    let (pool, schema) = migrated_job_pool().await;
    create_authorized_runner(&pool, &schema).await;
    for index in 1..=17 {
        submit_dispatch_job(
            &pool,
            &format!("bounded-{index:02}"),
            "agent-run",
            "standard",
            "create",
            None,
        )
        .await;
    }
    let response = runtime_poll(
        &pool,
        &schema,
        job_dispatch_poll_sql(
            "92",
            "00000000-0000-4000-8000-000000000902",
            1,
            1,
            None,
            100,
            0,
            0,
            r#"["standard"]"#,
            r#"["create"]"#,
            r#"[{"id":"agent-run","version":"1"}]"#,
        ),
    )
    .await
    .expect("poll with more than sixteen free slots");
    let response: serde_json::Value = serde_json::from_str(&response).expect("parse response");
    assert_eq!(
        response["leases"].as_array().expect("lease array").len(),
        16
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM jobs WHERE state = 'ready'")
            .fetch_one(&pool)
            .await
            .expect("count unassigned jobs"),
        1
    );
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn job_dispatch_locks_only_bounded_ready_prefix_under_large_queue_contention() {
    let (pool, schema) = migrated_job_pool().await;
    create_authorized_runner(&pool, &schema).await;
    raw(
        &pool,
        format!(
            "SET search_path TO \"{schema}\"; \
             INSERT INTO runners (runner_id, tenant_id, state, created_at, updated_at, revoked_at) \
             VALUES ('runner-other', 'tenant-a', 'active', 1, 1, NULL); \
             INSERT INTO runner_certificates (certificate_sha256, runner_id, tenant_id, state, created_at, revoked_at) \
             VALUES (decode(repeat('22', 32), 'hex'), 'runner-other', 'tenant-a', 'active', 1, NULL); \
             SET ROLE cp_control_plane_owner; \
             INSERT INTO runner_process_instances VALUES \
             ('tenant-a', 'runner-a', '00000000-0000-4000-8000-000000005001', clock_timestamp(), 1, 1, NULL), \
             ('tenant-a', 'runner-other', '00000000-0000-4000-8000-000000005002', clock_timestamp(), 1, 1, NULL); \
             INSERT INTO runner_sessions VALUES \
             ('tenant-a', 'runner-a', '00000000-0000-4000-8000-000000005001', '00000000-0000-4000-8000-000000005101', 1, 1, clock_timestamp(), NULL, NULL), \
             ('tenant-a', 'runner-other', '00000000-0000-4000-8000-000000005002', '00000000-0000-4000-8000-000000005102', 1, 1, clock_timestamp(), NULL, NULL); \
             INSERT INTO job_intake_keys (tenant_id, job_id, intake_version, intake_fingerprint_sha256, first_submitted_at, retired_at) \
             SELECT 'tenant-a', 'bulk-' || lpad(value::text, 5, '0'), 1, decode(repeat('44', 32), 'hex'), clock_timestamp(), NULL \
             FROM generate_series(1, 50000) value; \
             INSERT INTO jobs (tenant_id, job_id, contract_id, contract_version, payload_sha256, required_slots, priority, ready_at, max_attempts, state, closed_at, intake_version, required_profile, required_operation, requested_not_before, intake_fingerprint_sha256, submitted_at, submitted_by, state_changed_at, state_reason, cancelled_by, cancellation_reason) \
             SELECT 'tenant-a', 'bulk-' || lpad(value::text, 5, '0'), 'agent-run', '1', decode(repeat('33', 32), 'hex'), 1, 1, clock_timestamp() - interval '1 second', 3, 'ready', NULL, 1, 'standard', 'create', NULL, decode(repeat('44', 32), 'hex'), clock_timestamp(), 'fixture', clock_timestamp(), 'submitted', NULL, NULL \
             FROM generate_series(1, 50000) value; \
             INSERT INTO job_intake_keys VALUES ('tenant-a', 'future-priority', 1, decode(repeat('45', 32), 'hex'), clock_timestamp(), NULL); \
             INSERT INTO jobs (tenant_id, job_id, contract_id, contract_version, payload_sha256, required_slots, priority, ready_at, max_attempts, state, closed_at, intake_version, required_profile, required_operation, requested_not_before, intake_fingerprint_sha256, submitted_at, submitted_by, state_changed_at, state_reason, cancelled_by, cancellation_reason) \
             VALUES ('tenant-a', 'future-priority', 'agent-run', '1', decode(repeat('33', 32), 'hex'), 1, 1000, clock_timestamp() + interval '1 hour', 3, 'ready', NULL, 1, 'standard', 'create', clock_timestamp() + interval '1 hour', decode(repeat('45', 32), 'hex'), clock_timestamp(), 'fixture', clock_timestamp(), 'submitted', NULL, NULL); \
             RESET ROLE"
        ),
    )
    .await
    .expect("create fifty-thousand-job bounded-lock fixture");

    let mut attempt_lock = PgConnection::connect(&test_database_url())
        .await
        .expect("connect job-attempt table lock holder");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "BEGIN; SET LOCAL search_path TO \"{schema}\"; LOCK TABLE job_attempts IN SHARE MODE"
    )))
    .execute(&mut attempt_lock)
    .await
    .expect("hold a lock that permits reads but blocks assignment inserts");

    let first_sql = job_dispatch_poll_for_process_sql(
        "00000000-0000-4000-8000-000000005001",
        "51",
        "00000000-0000-4000-8000-000000005201",
        2,
        2,
        Some(("00000000-0000-4000-8000-000000005101", 1)),
        100,
        0,
        0,
        r#"["standard"]"#,
        r#"["create"]"#,
        r#"[{"id":"agent-run","version":"1"}]"#,
    );
    let mut first_connection = PgConnection::connect(&test_database_url())
        .await
        .expect("connect first production poller");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SET search_path TO \"{schema}\"; SET ROLE cp_server_runtime"
    )))
    .execute(&mut first_connection)
    .await
    .expect("set first production runtime role");
    let first_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut first_connection)
        .await
        .expect("read first poll backend id");
    let mut second_connection = PgConnection::connect(&test_database_url())
        .await
        .expect("connect second production poller");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SET search_path TO \"{schema}\"; SET ROLE cp_server_runtime"
    )))
    .execute(&mut second_connection)
    .await
    .expect("set second production runtime role");
    let second_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut second_connection)
        .await
        .expect("read second poll backend id");

    let mut cancellation = PgConnection::connect(&test_database_url())
        .await
        .expect("connect management cancellation caller");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SET search_path TO \"{schema}\"; SET ROLE cp_job_management"
    )))
    .execute(&mut cancellation)
    .await
    .expect("set management role for future-job cancellation");

    let first_poll = tokio::spawn(async move {
        sqlx::query_scalar::<_, String>(sqlx::AssertSqlSafe(first_sql))
            .fetch_one(&mut first_connection)
            .await
    });

    let mut first_waiting = false;
    for _ in 0..100 {
        first_waiting = sqlx::query_scalar(
            "SELECT COALESCE((SELECT wait_event_type = 'Lock' FROM pg_stat_activity WHERE pid = $1), false)",
        )
        .bind(first_pid)
        .fetch_one(&pool)
        .await
        .expect("inspect first assignment wait");
        if first_waiting {
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert!(
        first_waiting,
        "first poll must lock its ready prefix before assignment blocks"
    );

    let second_sql = job_dispatch_poll_for_process_sql(
        "00000000-0000-4000-8000-000000005002",
        "52",
        "00000000-0000-4000-8000-000000005202",
        2,
        2,
        Some(("00000000-0000-4000-8000-000000005102", 1)),
        100,
        0,
        0,
        r#"["standard"]"#,
        r#"["create"]"#,
        r#"[{"id":"agent-run","version":"1"}]"#,
    )
    .replace("repeat('11',32)", "repeat('22',32)");
    let second_poll = tokio::spawn(async move {
        sqlx::query_scalar::<_, String>(sqlx::AssertSqlSafe(second_sql))
            .fetch_one(&mut second_connection)
            .await
    });

    let mut second_waiting = false;
    for _ in 0..100 {
        second_waiting = sqlx::query_scalar(
            "SELECT COALESCE((SELECT wait_event_type = 'Lock' FROM pg_stat_activity WHERE pid = $1), false)",
        )
        .bind(second_pid)
        .fetch_one(&pool)
        .await
        .expect("inspect second assignment wait");
        if second_waiting {
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert!(
        second_waiting,
        "second poll must lock the next ready prefix before assignment blocks"
    );

    let cancellation_result = tokio::time::timeout(
        Duration::from_millis(100),
        sqlx::query_scalar::<_, String>(
            "SELECT cp_job_cancel_v1('tenant-a', 'future-priority', 'large queue regression')::text",
        )
        .fetch_one(&mut cancellation),
    )
    .await
    .expect("future-dated work must not be candidate-locked")
    .expect("future-job cancellation succeeds while polls wait");
    assert!(
        cancellation_result.contains("cancelled"),
        "{cancellation_result}"
    );

    sqlx::raw_sql("COMMIT")
        .execute(&mut attempt_lock)
        .await
        .expect("release assignment insertion lock");
    let first_response = first_poll
        .await
        .expect("join first poll")
        .expect("first bounded poll completes");
    let second_response = second_poll
        .await
        .expect("join second poll")
        .expect("second bounded poll completes");
    assert_eq!(
        first_response.matches("\"job_id\"").count(),
        16,
        "{first_response}"
    );
    assert_eq!(
        second_response.matches("\"job_id\"").count(),
        16,
        "{second_response}"
    );
    let leased: (i64, i64) = sqlx::query_as(
        "SELECT count(*)::BIGINT, count(DISTINCT job_id)::BIGINT FROM job_attempts \
         WHERE tenant_id = 'tenant-a' AND state = 'leased'",
    )
    .fetch_one(&pool)
    .await
    .expect("inspect distinct durable leases");
    assert_eq!(leased, (32, 32));
    let remaining_ready: i64 = sqlx::query_scalar(
        "SELECT count(*)::BIGINT FROM jobs WHERE tenant_id = 'tenant-a' AND state = 'ready'",
    )
    .fetch_one(&pool)
    .await
    .expect("inspect remaining large queue");
    assert_eq!(remaining_ready, 49_968);
    let future_state: String = sqlx::query_scalar(
        "SELECT state FROM jobs WHERE tenant_id = 'tenant-a' AND job_id = 'future-priority'",
    )
    .fetch_one(&pool)
    .await
    .expect("inspect cancelled future work");
    assert_eq!(future_state, "cancelled");
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn job_dispatch_counts_live_leases_from_an_older_session() {
    let (pool, schema) = migrated_job_pool().await;
    create_authorized_runner(&pool, &schema).await;
    for job_id in ["older-session-lease", "new-session-candidate"] {
        submit_dispatch_job(&pool, job_id, "agent-run", "standard", "create", None).await;
    }
    let old_process = "00000000-0000-4000-8000-000000000911";
    let first = runtime_poll(
        &pool,
        &schema,
        job_dispatch_poll_for_process_sql(
            old_process,
            "93",
            "00000000-0000-4000-8000-000000000912",
            1,
            1,
            None,
            1,
            0,
            0,
            r#"["standard"]"#,
            r#"["create"]"#,
            r#"[{"id":"agent-run","version":"1"}]"#,
        ),
    )
    .await
    .expect("lease in first session");
    let first: serde_json::Value = serde_json::from_str(&first).expect("parse first response");
    let old_session = first["session"]["session_id"]
        .as_str()
        .expect("old session identifier");
    let old_lease = first["leases"][0]["lease_id"]
        .as_str()
        .expect("old lease identifier");
    sqlx::query("UPDATE runner_sessions SET opened_at = clock_timestamp() - interval '5 seconds' WHERE session_id = $1::uuid")
        .bind(old_session)
        .execute(&pool)
        .await
        .expect("make takeover eligible");

    let new_process = "00000000-0000-4000-8000-000000000913";
    let takeover = runtime_poll(
        &pool,
        &schema,
        job_dispatch_poll_for_process_sql(
            new_process,
            "94",
            "00000000-0000-4000-8000-000000000914",
            1,
            0,
            None,
            1,
            0,
            0,
            r#"["standard"]"#,
            r#"["create"]"#,
            r#"[{"id":"agent-run","version":"1"}]"#,
        ),
    )
    .await
    .expect("take over with a lower new-session revision");
    let takeover: serde_json::Value = serde_json::from_str(&takeover).expect("parse takeover");
    assert_eq!(takeover["leases"], serde_json::json!([]));
    assert_eq!(takeover["session"]["generation"], 2);
    let new_session = takeover["session"]["session_id"]
        .as_str()
        .expect("new session identifier");

    sqlx::query(
        "UPDATE job_attempts SET lease_expires_at = clock_timestamp() WHERE lease_id = $1::uuid",
    )
    .bind(old_lease)
    .execute(&pool)
    .await
    .expect("expire older-session lease");
    let after_expiry = runtime_poll(
        &pool,
        &schema,
        job_dispatch_poll_for_process_sql(
            new_process,
            "95",
            "00000000-0000-4000-8000-000000000915",
            2,
            1,
            Some((new_session, 2)),
            1,
            0,
            0,
            r#"["standard"]"#,
            r#"["create"]"#,
            r#"[{"id":"agent-run","version":"1"}]"#,
        ),
    )
    .await
    .expect("reuse capacity after older-session lease expiry");
    let after_expiry: serde_json::Value =
        serde_json::from_str(&after_expiry).expect("parse post-expiry response");
    assert_eq!(
        after_expiry["leases"]
            .as_array()
            .expect("lease array")
            .len(),
        1
    );
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT state FROM job_attempts WHERE lease_id = $1::uuid")
            .bind(old_lease)
            .fetch_one(&pool)
            .await
            .expect("read old attempt state"),
        "expired"
    );
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn job_dispatch_records_version_one_lifecycle_reasons() {
    let (pool, schema) = migrated_job_pool().await;
    create_authorized_runner(&pool, &schema).await;
    for job_id in [
        "reason-success",
        "reason-terminal",
        "reason-retry",
        "reason-release",
    ] {
        submit_dispatch_job(&pool, job_id, "agent-run", "standard", "create", None).await;
    }
    submit_dispatch_job_with_max_attempts(
        &pool,
        "reason-attempt-limit",
        "agent-run",
        "standard",
        "create",
        None,
        1,
    )
    .await;
    let process = "00000000-0000-4000-8000-000000000921";
    let first = runtime_poll(
        &pool,
        &schema,
        job_dispatch_poll_for_process_sql(
            process,
            "96",
            "00000000-0000-4000-8000-000000000922",
            1,
            1,
            None,
            5,
            0,
            0,
            r#"["standard"]"#,
            r#"["create"]"#,
            r#"[{"id":"agent-run","version":"1"}]"#,
        ),
    )
    .await
    .expect("assign lifecycle reason fixtures");
    let first: serde_json::Value = serde_json::from_str(&first).expect("parse assignment response");
    let session = first["session"]["session_id"]
        .as_str()
        .expect("session identifier");
    let leases = first["leases"].as_array().expect("lease array");
    assert_eq!(leases.len(), 5);
    let lease_for = |job_id: &str| {
        leases
            .iter()
            .find(|lease| lease["job_id"] == job_id)
            .and_then(|lease| lease["lease_id"].as_str())
            .expect("job lease identifier")
    };
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM jobs WHERE state = 'leased' AND state_reason = 'assigned' AND state_changed_at >= submitted_at",
        )
        .fetch_one(&pool)
        .await
        .expect("count assignment reasons"),
        5
    );
    let reports = serde_json::json!([
        {"job_id":"reason-success","lease_id":lease_for("reason-success"),"attempt_generation":1,"outcome":"succeeded","result_code":"DONE","cpu_milliseconds":1,"output_bytes":2},
        {"job_id":"reason-terminal","lease_id":lease_for("reason-terminal"),"attempt_generation":1,"outcome":"failed_terminal","result_code":"TERMINAL","cpu_milliseconds":3,"output_bytes":4},
        {"job_id":"reason-retry","lease_id":lease_for("reason-retry"),"attempt_generation":1,"outcome":"failed_retryable","result_code":"RETRY","cpu_milliseconds":5,"output_bytes":6},
        {"job_id":"reason-attempt-limit","lease_id":lease_for("reason-attempt-limit"),"attempt_generation":1,"outcome":"failed_retryable","result_code":"RETRY_LIMIT","cpu_milliseconds":7,"output_bytes":8}
    ]);
    let releases = serde_json::json!([{
        "job_id":"reason-release",
        "lease_id":lease_for("reason-release"),
        "attempt_generation":1
    }]);
    let transition_sql = job_dispatch_poll_for_process_sql(
        process,
        "97",
        "00000000-0000-4000-8000-000000000923",
        2,
        2,
        Some((session, 1)),
        5,
        0,
        0,
        r#"["standard"]"#,
        r#"["create"]"#,
        r#"[{"id":"agent-run","version":"1"}]"#,
    )
    .replace(
        "'releases','[]'::jsonb",
        &format!("'releases','{releases}'::jsonb"),
    )
    .replace(
        "'terminal_reports','[]'::jsonb",
        &format!("'terminal_reports','{reports}'::jsonb"),
    );
    runtime_poll(&pool, &schema, transition_sql)
        .await
        .expect("apply lifecycle transitions");
    assert_eq!(
        sqlx::query_as::<_, (Vec<String>, Vec<String>, i64)>(
            "SELECT ARRAY(SELECT state FROM jobs ORDER BY job_id), \
                    ARRAY(SELECT state_reason FROM jobs ORDER BY job_id), \
                    (SELECT count(*) FROM jobs WHERE state_changed_at >= submitted_at)",
        )
        .fetch_one(&pool)
        .await
        .expect("read lifecycle reasons"),
        (
            vec![
                "dead_letter",
                "ready",
                "ready",
                "succeeded",
                "failed_terminal"
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
            vec![
                "attempt_limit",
                "released",
                "retryable_failure",
                "succeeded",
                "terminal_failure"
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
            5,
        )
    );
    drop_schema(&pool, &schema).await;
}

fn candidate_assignment_poll_sql(digest_byte: &str, request_id: &str, sequence: i64) -> String {
    basic_poll_sql(
        "11",
        digest_byte,
        "00000000-0000-4000-8000-000000000301",
        request_id,
        sequence,
        Some(("00000000-0000-4000-8000-000000000302", 1)),
    )
    .replace(
        "'supported_contracts','[]'::jsonb",
        "'supported_contracts',jsonb_build_array(jsonb_build_object('id','ne.test.job','version','v1'))",
    )
}

fn lease_operation_poll_sql(
    digest_byte: &str,
    request_id: &str,
    sequence: i64,
    renewals: &str,
    releases: &str,
    terminal_reports: &str,
) -> String {
    format!(
        "SELECT cp_fleet_poll( \
             decode(repeat('11',32),'hex'),decode(repeat('{digest_byte}',32),'hex'), \
             jsonb_build_object( \
                 'process_instance_id','00000000-0000-4000-8000-000000000201', \
                 'session',jsonb_build_object('session_id','00000000-0000-4000-8000-000000000202','generation',1), \
                 'request_id','{request_id}','sequence',{sequence}, \
                 'capacity',jsonb_build_object('revision',{sequence},'configured_workspace_ceiling',1,'registered_workspaces',0,'resident_workspaces',0,'runnable_workspaces',0,'allocated_cpu_millicores',0,'allocated_memory_bytes',0,'warm_pool_reserved_slots',0,'profiles',jsonb_build_array('standard'),'operations',jsonb_build_array('create')), \
                 'supported_contracts','[]'::jsonb,'renewals','{renewals}'::jsonb, \
                 'releases','{releases}'::jsonb,'terminal_reports','{terminal_reports}'::jsonb \
             ),5000,15001,600 \
         )::text"
    )
}

async fn create_lease_operation_fixture(pool: &PgPool, schema: &str) {
    create_authorized_runner(pool, schema).await;
    raw(
        pool,
        format!(
            "SET search_path TO \"{schema}\"; \
             INSERT INTO runners (runner_id,tenant_id,state,created_at,updated_at,revoked_at) \
             VALUES ('runner-other','tenant-a','active',1,1,NULL)"
        ),
    )
    .await
    .expect("create alternate authorization parent");
    raw(
        pool,
        format!(
            "SET search_path TO \"{schema}\"; SET ROLE cp_control_plane_owner; \
             INSERT INTO runner_process_instances VALUES \
             ('tenant-a','runner-a','00000000-0000-4000-8000-000000000201',clock_timestamp(),1,2,NULL), \
             ('tenant-a','runner-other','00000000-0000-4000-8000-000000000211',clock_timestamp(),1,1,NULL); \
             INSERT INTO runner_sessions VALUES \
             ('tenant-a','runner-a','00000000-0000-4000-8000-000000000201','00000000-0000-4000-8000-000000000202',1,1,clock_timestamp(),NULL,NULL), \
             ('tenant-a','runner-a','00000000-0000-4000-8000-000000000201','00000000-0000-4000-8000-000000000203',2,1,clock_timestamp(),clock_timestamp(),'closed'), \
             ('tenant-a','runner-other','00000000-0000-4000-8000-000000000211','00000000-0000-4000-8000-000000000212',1,1,clock_timestamp(),NULL,NULL); \
             INSERT INTO jobs VALUES \
             ('tenant-a','job-renew','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),3,'leased',NULL), \
             ('tenant-a','job-release','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),3,'leased',NULL), \
             ('tenant-a','job-release-last','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),1,'leased',NULL), \
             ('tenant-a','job-wrong-session','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),3,'leased',NULL), \
             ('tenant-a','job-other-runner','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),3,'leased',NULL); \
             INSERT INTO job_attempts VALUES \
             ('tenant-a','job-renew','00000000-0000-4000-8000-000000000202','runner-a','00000000-0000-4000-8000-000000000221',1,clock_timestamp(),clock_timestamp()+interval '1 hour','leased',NULL,NULL,NULL,NULL), \
             ('tenant-a','job-release','00000000-0000-4000-8000-000000000202','runner-a','00000000-0000-4000-8000-000000000222',1,clock_timestamp(),clock_timestamp()+interval '1 hour','leased',NULL,NULL,NULL,NULL), \
             ('tenant-a','job-release-last','00000000-0000-4000-8000-000000000202','runner-a','00000000-0000-4000-8000-000000000225',1,clock_timestamp(),clock_timestamp()+interval '1 hour','leased',NULL,NULL,NULL,NULL), \
             ('tenant-a','job-wrong-session','00000000-0000-4000-8000-000000000203','runner-a','00000000-0000-4000-8000-000000000223',1,clock_timestamp(),clock_timestamp()+interval '1 hour','leased',NULL,NULL,NULL,NULL), \
             ('tenant-a','job-other-runner','00000000-0000-4000-8000-000000000212','runner-other','00000000-0000-4000-8000-000000000224',1,clock_timestamp(),clock_timestamp()+interval '1 hour','leased',NULL,NULL,NULL,NULL); \
             RESET ROLE"
        ),
    )
    .await
    .expect("create leased-attempt fixture through the owner path");
}

async fn runtime_poll(pool: &PgPool, schema: &str, sql: String) -> Result<String, sqlx::Error> {
    let mut connection = pool.acquire().await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "RESET ROLE; SET search_path TO \"{schema}\"; SET ROLE cp_server_runtime"
    )))
    .execute(&mut *connection)
    .await?;
    let result = sqlx::query_scalar::<_, String>(sqlx::AssertSqlSafe(sql))
        .fetch_one(&mut *connection)
        .await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "RESET ROLE; SET search_path TO \"{schema}\""
    )))
    .execute(&mut *connection)
    .await?;
    result
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn owner_path_enforces_fleet_tenant_session_capacity_and_digest_invariants() {
    let (pool, schema) = migrated_pool().await;
    create_authorized_runner(&pool, &schema).await;

    let cross_tenant = owner_error(
        &pool,
        &schema,
        "INSERT INTO runner_process_instances (tenant_id, runner_id, process_instance_id, first_seen_at, first_session_generation, last_session_generation, closed_at) \
         VALUES ('tenant-a', 'runner-b', '00000000-0000-4000-8000-000000000001', clock_timestamp(), 1, 1, NULL)",
    )
    .await;
    assert!(cross_tenant.to_string().contains("foreign key"));

    raw(
        &pool,
        format!(
            "SET search_path TO \"{schema}\"; SET ROLE cp_control_plane_owner; \
             INSERT INTO runner_process_instances (tenant_id, runner_id, process_instance_id, first_seen_at, first_session_generation, last_session_generation, closed_at) \
             VALUES ('tenant-a', 'runner-a', '00000000-0000-4000-8000-000000000001', clock_timestamp(), 1, 2, NULL); \
             INSERT INTO runner_sessions (tenant_id, runner_id, process_instance_id, session_id, session_generation, last_sequence, opened_at, closed_at, close_reason) \
             VALUES ('tenant-a', 'runner-a', '00000000-0000-4000-8000-000000000001', '00000000-0000-4000-8000-000000000002', 1, 1, clock_timestamp(), NULL, NULL); \
             RESET ROLE"
        ),
    )
    .await
    .expect("insert valid owner-path fleet rows");

    let duplicate_open = owner_error(
        &pool,
        &schema,
        "INSERT INTO runner_sessions (tenant_id, runner_id, process_instance_id, session_id, session_generation, last_sequence, opened_at, closed_at, close_reason) \
         VALUES ('tenant-a', 'runner-a', '00000000-0000-4000-8000-000000000001', '00000000-0000-4000-8000-000000000003', 2, 1, clock_timestamp(), NULL, NULL)",
    )
    .await;
    assert!(duplicate_open.to_string().contains("duplicate key"));

    let invalid_capacity = owner_error(
        &pool,
        &schema,
        "INSERT INTO runner_capacity_current (tenant_id, runner_id, session_id, session_generation, accepted_at, revision, configured_workspace_ceiling, registered_workspaces, resident_workspaces, runnable_workspaces, allocated_cpu_millicores, allocated_memory_bytes, warm_pool_reserved_slots, profiles, operations) \
         VALUES ('tenant-a', 'runner-a', '00000000-0000-4000-8000-000000000002', 1, clock_timestamp(), 1, 2, 2, 1, 2, 0, 0, 1, '[\"standard\"]'::jsonb, '[\"create\"]'::jsonb)",
    )
    .await;
    assert!(invalid_capacity.to_string().contains("check constraint"));

    let contradictory_capacity_generation = owner_error(
        &pool,
        &schema,
        "INSERT INTO runner_capacity_current (tenant_id, runner_id, session_id, session_generation, accepted_at, revision, configured_workspace_ceiling, registered_workspaces, resident_workspaces, runnable_workspaces, allocated_cpu_millicores, allocated_memory_bytes, warm_pool_reserved_slots, profiles, operations) \
         VALUES ('tenant-a', 'runner-a', '00000000-0000-4000-8000-000000000002', 2, clock_timestamp(), 1, 1, 0, 0, 0, 0, 0, 0, '[\"standard\"]'::jsonb, '[\"create\"]'::jsonb)",
    )
    .await;
    assert!(
        contradictory_capacity_generation
            .to_string()
            .contains("foreign key")
    );

    let invalid_digest = owner_error(
        &pool,
        &schema,
        "INSERT INTO runner_poll_receipts (tenant_id, runner_id, process_instance_id, request_id, sequence, request_sha256, result_core, accepted_at, expires_at) \
         VALUES ('tenant-a', 'runner-a', '00000000-0000-4000-8000-000000000001', '00000000-0000-4000-8000-000000000004', 2, decode('11', 'hex'), '{}'::jsonb, clock_timestamp(), clock_timestamp() + interval '1 second')",
    )
    .await;
    assert!(invalid_digest.to_string().contains("check constraint"));

    let invalid_tombstone_range = owner_error(
        &pool,
        &schema,
        "INSERT INTO runner_process_instances (tenant_id, runner_id, process_instance_id, first_seen_at, first_session_generation, last_session_generation, closed_at) \
         VALUES ('tenant-a', 'runner-a', '00000000-0000-4000-8000-000000000005', clock_timestamp(), 2, 1, NULL)",
    )
    .await;
    assert!(
        invalid_tombstone_range
            .to_string()
            .contains("check constraint")
    );

    raw(
        &pool,
        format!(
            "SET search_path TO \"{schema}\"; SET ROLE cp_control_plane_owner; \
             INSERT INTO runner_process_instances (tenant_id, runner_id, process_instance_id, first_seen_at, first_session_generation, last_session_generation, closed_at) \
             VALUES ('tenant-a', 'runner-a', '00000000-0000-4000-8000-000000000006', clock_timestamp(), 2, 3, NULL); \
             RESET ROLE"
        ),
    )
    .await
    .unwrap();
    let decreasing_tombstone_range = owner_error(
        &pool,
        &schema,
        "UPDATE runner_process_instances SET last_session_generation = 2 \
         WHERE process_instance_id = '00000000-0000-4000-8000-000000000006'",
    )
    .await;
    assert!(
        decreasing_tombstone_range
            .to_string()
            .contains("process generation range cannot decrease")
    );

    raw(
        &pool,
        format!(
            "SET search_path TO \"{schema}\"; SET ROLE cp_control_plane_owner; \
             INSERT INTO runner_process_instances VALUES \
             ('tenant-a','runner-a','00000000-0000-4000-8000-000000000011',clock_timestamp(),3,4,clock_timestamp()); \
             INSERT INTO runner_sessions VALUES \
             ('tenant-a','runner-a','00000000-0000-4000-8000-000000000011','00000000-0000-4000-8000-000000000012',3,1,clock_timestamp(),clock_timestamp(),'closed'); \
             RESET ROLE"
        ),
    )
    .await
    .unwrap();
    let out_of_range_session_generation = owner_error(
        &pool,
        &schema,
        "INSERT INTO runner_sessions VALUES ('tenant-a','runner-a','00000000-0000-4000-8000-000000000011','00000000-0000-4000-8000-000000000013',2,1,clock_timestamp(),clock_timestamp(),'closed')",
    )
    .await;
    assert!(
        out_of_range_session_generation
            .to_string()
            .contains("session generation is outside process tombstone range")
    );
    let tombstone_reopen = owner_error(
        &pool,
        &schema,
        "UPDATE runner_process_instances SET closed_at = NULL WHERE process_instance_id = '00000000-0000-4000-8000-000000000011'",
    )
    .await;
    assert!(
        tombstone_reopen
            .to_string()
            .contains("closed process tombstone")
    );
    let tombstone_range_rewrite = owner_error(
        &pool,
        &schema,
        "UPDATE runner_process_instances SET last_session_generation = 5 WHERE process_instance_id = '00000000-0000-4000-8000-000000000011'",
    )
    .await;
    assert!(
        tombstone_range_rewrite
            .to_string()
            .contains("closed process tombstone")
    );
    raw(
        &pool,
        format!(
            "SET search_path TO \"{schema}\"; SET ROLE cp_control_plane_owner; \
             DELETE FROM runner_sessions WHERE session_id = '00000000-0000-4000-8000-000000000012'; RESET ROLE"
        ),
    )
    .await
    .unwrap();
    let tombstone_delete = owner_error(
        &pool,
        &schema,
        "DELETE FROM runner_process_instances WHERE process_instance_id = '00000000-0000-4000-8000-000000000011'",
    )
    .await;
    assert!(
        tombstone_delete
            .to_string()
            .contains("closed process tombstone")
    );

    raw(
        &pool,
        format!(
            "SET search_path TO \"{schema}\"; SET ROLE cp_control_plane_owner; \
             INSERT INTO jobs (tenant_id, job_id, contract_id, contract_version, payload_sha256, required_slots, priority, ready_at, max_attempts, state, closed_at) \
             VALUES ('tenant-a', 'job-constraint', 'ne.test.job', 'v1', decode(repeat('33',32),'hex'), 1, 0, clock_timestamp(), 3, 'leased', NULL), \
                    ('tenant-a', 'job-terminal', 'ne.test.job', 'v1', decode(repeat('33',32),'hex'), 1, 0, clock_timestamp(), 3, 'leased', NULL); \
             INSERT INTO job_attempts (tenant_id, job_id, session_id, runner_id, lease_id, attempt_generation, leased_at, lease_expires_at, state, closed_at, terminal_result_code, cpu_milliseconds, output_bytes) \
             VALUES ('tenant-a', 'job-constraint', '00000000-0000-4000-8000-000000000002', 'runner-a', '00000000-0000-4000-8000-000000000007', 1, clock_timestamp(), clock_timestamp()+interval '1 hour', 'leased', NULL, NULL, NULL, NULL); \
             RESET ROLE"
        ),
    )
    .await
    .unwrap();
    let duplicate_current_attempt = owner_error(
        &pool,
        &schema,
        "INSERT INTO job_attempts VALUES ('tenant-a', 'job-constraint', '00000000-0000-4000-8000-000000000002', 'runner-a', '00000000-0000-4000-8000-000000000008', 2, clock_timestamp(), clock_timestamp()+interval '1 hour', 'leased', NULL, NULL, NULL, NULL)",
    )
    .await;
    assert!(
        duplicate_current_attempt
            .to_string()
            .contains("duplicate key")
    );
    let generation_gap = owner_error(
        &pool,
        &schema,
        "INSERT INTO job_attempts VALUES ('tenant-a', 'job-terminal', '00000000-0000-4000-8000-000000000002', 'runner-a', '00000000-0000-4000-8000-000000000009', 2, clock_timestamp(), clock_timestamp()+interval '1 hour', 'leased', NULL, NULL, NULL, NULL)",
    )
    .await;
    assert!(
        generation_gap
            .to_string()
            .contains("attempt generation must be contiguous")
    );
    let invalid_attempt_terminal = owner_error(
        &pool,
        &schema,
        "INSERT INTO job_attempts VALUES ('tenant-a', 'job-terminal', '00000000-0000-4000-8000-000000000002', 'runner-a', '00000000-0000-4000-8000-000000000010', 1, clock_timestamp(), clock_timestamp()+interval '1 hour', 'succeeded', clock_timestamp(), NULL, NULL, NULL)",
    )
    .await;
    assert!(
        invalid_attempt_terminal
            .to_string()
            .contains("check constraint")
    );
    let invalid_job_state = owner_error(
        &pool,
        &schema,
        "INSERT INTO jobs VALUES ('tenant-a', 'job-invalid-state', 'ne.test.job', 'v1', decode(repeat('33',32),'hex'), 1, 0, clock_timestamp(), 1, 'ready', clock_timestamp())",
    )
    .await;
    assert!(invalid_job_state.to_string().contains("check constraint"));
    let parent_before_children = owner_error(
        &pool,
        &schema,
        "DELETE FROM runner_process_instances WHERE process_instance_id = '00000000-0000-4000-8000-000000000001'",
    )
    .await;
    assert!(parent_before_children.to_string().contains("foreign key"));

    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn owner_path_rejects_session_identity_move_outside_process_range() {
    let (pool, schema) = migrated_pool().await;
    create_authorized_runner(&pool, &schema).await;
    raw(
        &pool,
        format!(
            "SET search_path TO \"{schema}\"; \
             INSERT INTO runners (runner_id, tenant_id, state, created_at, updated_at, revoked_at) \
             VALUES ('runner-range', 'tenant-a', 'active', 1, 1, NULL)"
        ),
    )
    .await
    .expect("create alternate runner through the authorization setup path");
    raw(
        &pool,
        format!(
            "SET search_path TO \"{schema}\"; SET ROLE cp_control_plane_owner; \
             INSERT INTO runner_process_instances VALUES \
             ('tenant-a','runner-a','00000000-0000-4000-8000-000000000021',clock_timestamp(),1,1,NULL), \
             ('tenant-a','runner-range','00000000-0000-4000-8000-000000000021',clock_timestamp(),2,2,NULL); \
             INSERT INTO runner_sessions VALUES \
             ('tenant-a','runner-a','00000000-0000-4000-8000-000000000021','00000000-0000-4000-8000-000000000022',1,1,clock_timestamp(),NULL,NULL); \
             RESET ROLE"
        ),
    )
    .await
    .expect("create session and alternate process ranges through the owner path");

    let error = owner_error(
        &pool,
        &schema,
        "UPDATE runner_sessions SET runner_id = 'runner-range' \
         WHERE tenant_id = 'tenant-a' AND runner_id = 'runner-a' \
           AND session_id = '00000000-0000-4000-8000-000000000022'",
    )
    .await;
    assert!(
        error
            .to_string()
            .contains("session generation is outside process tombstone range")
    );
    let actual_runner: String = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT runner_id FROM \"{schema}\".runner_sessions \
         WHERE tenant_id = 'tenant-a' \
           AND session_id = '00000000-0000-4000-8000-000000000022'"
    )))
    .fetch_one(&pool)
    .await
    .expect("read unchanged session row");
    assert_eq!(actual_runner, "runner-a");

    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn owner_path_rejects_closed_tombstone_identity_rewrites_after_child_cleanup() {
    let (pool, schema) = migrated_pool().await;
    create_authorized_runner(&pool, &schema).await;
    raw(
        &pool,
        format!(
            "SET search_path TO \"{schema}\"; \
             INSERT INTO runners (runner_id, tenant_id, state, created_at, updated_at, revoked_at) \
             VALUES ('runner-other', 'tenant-a', 'active', 1, 1, NULL)"
        ),
    )
    .await
    .expect("create alternate runner through the authorization setup path");
    raw(
        &pool,
        format!(
            "SET search_path TO \"{schema}\"; SET ROLE cp_control_plane_owner; \
             INSERT INTO runner_process_instances VALUES \
             ('tenant-a','runner-a','00000000-0000-4000-8000-000000000031',clock_timestamp(),3,4,clock_timestamp()); \
             INSERT INTO runner_sessions VALUES \
             ('tenant-a','runner-a','00000000-0000-4000-8000-000000000031','00000000-0000-4000-8000-000000000032',3,1,clock_timestamp(),clock_timestamp(),'closed'); \
             DELETE FROM runner_sessions WHERE tenant_id = 'tenant-a' AND runner_id = 'runner-a' \
               AND session_id = '00000000-0000-4000-8000-000000000032'; \
             RESET ROLE"
        ),
    )
    .await
    .expect("clean detailed session rows while retaining the closed tombstone");

    for assignment in [
        "runner_id = 'runner-other'",
        "process_instance_id = '00000000-0000-4000-8000-000000000033'",
        "first_seen_at = first_seen_at + interval '1 second'",
        "tenant_id = 'tenant-b'",
        "first_session_generation = 2",
        "last_session_generation = 5",
        "closed_at = NULL",
    ] {
        let error = owner_error(
            &pool,
            &schema,
            &format!(
                "UPDATE runner_process_instances SET {assignment} \
                 WHERE tenant_id = 'tenant-a' AND runner_id = 'runner-a' \
                   AND process_instance_id = '00000000-0000-4000-8000-000000000031'"
            ),
        )
        .await;
        assert!(
            error.to_string().contains("closed process tombstone"),
            "assignment {assignment} must be rejected by the tombstone guard: {error}"
        );
    }

    let tombstone: (String, String, String, i64, i64, bool) =
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT tenant_id, runner_id, process_instance_id::text, \
                first_session_generation, last_session_generation, closed_at IS NOT NULL \
         FROM \"{schema}\".runner_process_instances \
         WHERE tenant_id = 'tenant-a' AND runner_id = 'runner-a' \
           AND process_instance_id = '00000000-0000-4000-8000-000000000031'"
        )))
        .fetch_one(&pool)
        .await
        .expect("read retained closed tombstone");
    assert_eq!(
        tombstone,
        (
            "tenant-a".to_owned(),
            "runner-a".to_owned(),
            "00000000-0000-4000-8000-000000000031".to_owned(),
            3,
            4,
            true,
        )
    );
    let reuse = owner_error(
        &pool,
        &schema,
        "INSERT INTO runner_process_instances VALUES \
         ('tenant-a','runner-a','00000000-0000-4000-8000-000000000031',clock_timestamp(),5,5,NULL)",
    )
    .await;
    assert!(reuse.to_string().contains("duplicate key"));

    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn runtime_settings_reject_null_zero_overflow_and_preserve_exact_milliseconds() {
    let (pool, schema) = migrated_pool().await;
    create_authorized_runner(&pool, &schema).await;
    raw(
        &pool,
        format!(
            "SET search_path TO \"{schema}\"; SET ROLE cp_control_plane_owner; \
             INSERT INTO runner_process_instances VALUES ('tenant-a','runner-a','00000000-0000-4000-8000-000000000014',clock_timestamp(),1,1,NULL); \
             INSERT INTO runner_poll_receipts VALUES ('tenant-a','runner-a','00000000-0000-4000-8000-000000000014','00000000-0000-4000-8000-000000000015',1,decode(repeat('aa',32),'hex'),'{{}}'::jsonb,clock_timestamp()-interval '2 hours',clock_timestamp()-interval '1 hour'); \
             INSERT INTO jobs VALUES ('tenant-a','duration-job','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),2,'ready',NULL); RESET ROLE"
        ),
    )
    .await
    .unwrap();

    let mut conn = pool.acquire().await.unwrap();
    for call in [
        "SELECT cp_fleet_maintain(NULL::INTEGER,1,600,1)::text",
        "SELECT cp_fleet_maintain(1,NULL::INTEGER,600,1)::text",
        "SELECT cp_fleet_maintain(1,1,NULL::BIGINT,1)::text",
        "SELECT cp_fleet_maintain(1,1,600,NULL::INTEGER)::text",
        "SELECT cp_fleet_maintain(0,1,600,1)::text",
        "SELECT cp_fleet_maintain(10001,1,600,1)::text",
        "SELECT cp_fleet_maintain(1,1,31536001,1)::text",
        "SELECT cp_fleet_maintain(1,1,9223372036854775807,1)::text",
    ] {
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "SET search_path TO \"{schema}\"; SET ROLE cp_server_runtime"
        )))
        .execute(&mut *conn)
        .await
        .unwrap();
        let result: String = sqlx::query_scalar(sqlx::AssertSqlSafe(call.to_owned()))
            .fetch_one(&mut *conn)
            .await
            .unwrap();
        sqlx::raw_sql("RESET ROLE")
            .execute(&mut *conn)
            .await
            .unwrap();
        assert!(result.contains("invalid_input"), "{call}: {result}");
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "SET search_path TO \"{schema}\"; SET ROLE cp_control_plane_owner"
        )))
        .execute(&mut *conn)
        .await
        .unwrap();
        let receipts: i64 = sqlx::query_scalar("SELECT count(*)::BIGINT FROM runner_poll_receipts")
            .fetch_one(&mut *conn)
            .await
            .unwrap();
        sqlx::raw_sql("RESET ROLE")
            .execute(&mut *conn)
            .await
            .unwrap();
        assert_eq!(
            receipts, 1,
            "rejected maintenance call must not delete rows"
        );
    }

    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SET search_path TO \"{schema}\"; SET ROLE cp_server_runtime"
    )))
    .execute(&mut *conn)
    .await
    .unwrap();
    let maximum_maintenance: String =
        sqlx::query_scalar("SELECT cp_fleet_maintain(10000,10000,31536000,31536000)::text")
            .fetch_one(&mut *conn)
            .await
            .unwrap();
    sqlx::raw_sql("RESET ROLE")
        .execute(&mut *conn)
        .await
        .unwrap();
    drop(conn);
    assert!(!maximum_maintenance.contains("invalid_input"));

    for settings in [
        "NULL,15001,600",
        "5000,NULL,600",
        "5000,15001,NULL",
        "5000,86400001,600",
        "5000,15001,31536001",
    ] {
        let sql = basic_poll_sql(
            "11",
            "b1",
            "00000000-0000-4000-8000-000000000016",
            "00000000-0000-4000-8000-000000000017",
            1,
            None,
        )
        .replace("5000,15000,600", settings);
        let result = runtime_poll(&pool, &schema, sql).await.unwrap();
        assert!(result.contains("invalid_input"), "{settings}: {result}");
    }

    let exact_lease_sql = basic_poll_sql(
        "11",
        "b2",
        "00000000-0000-4000-8000-000000000016",
        "00000000-0000-4000-8000-000000000018",
        1,
        None,
    )
    .replace(
        "'supported_contracts','[]'::jsonb",
        "'supported_contracts',jsonb_build_array(jsonb_build_object('id','ne.test.job','version','v1'))",
    )
    .replace("5000,15000,600", "5000,15001,600");
    let exact_lease = runtime_poll(&pool, &schema, exact_lease_sql).await.unwrap();
    assert!(exact_lease.contains("duration-job"));
    let lease_milliseconds: i64 = sqlx::query_scalar(
        "SELECT round(extract(epoch FROM lease_expires_at - leased_at) * 1000)::BIGINT \
         FROM job_attempts WHERE job_id = 'duration-job'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(lease_milliseconds, 15001);
    let exact_duration_boundaries: (bool, bool, bool) = sqlx::query_as(
        "SELECT leased_at + interval '15001 milliseconds' - interval '1 microsecond' < lease_expires_at, \
                leased_at + interval '15001 milliseconds' = lease_expires_at, \
                leased_at + interval '15001 milliseconds' + interval '1 microsecond' > lease_expires_at \
         FROM job_attempts WHERE job_id = 'duration-job'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(exact_duration_boundaries, (true, true, true));
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn maintenance_keeps_live_retry_history_and_assignment_uses_job_max_attempts() {
    let (pool, schema) = migrated_pool().await;
    create_authorized_runner(&pool, &schema).await;
    raw(
        &pool,
        format!(
            "SET search_path TO \"{schema}\"; SET ROLE cp_control_plane_owner; \
             INSERT INTO runner_process_instances VALUES ('tenant-a','runner-a','00000000-0000-4000-8000-000000000019',clock_timestamp(),1,1,NULL); \
             INSERT INTO runner_sessions VALUES ('tenant-a','runner-a','00000000-0000-4000-8000-000000000019','00000000-0000-4000-8000-000000000020',1,1,clock_timestamp(),NULL,NULL); \
             INSERT INTO jobs VALUES \
             ('tenant-a','history-job','ne.test.job','v1',decode(repeat('33',32),'hex'),1,1,clock_timestamp(),2,'ready',NULL), \
             ('tenant-a','max-one-job','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),1,'ready',NULL); \
             INSERT INTO job_attempts VALUES \
             ('tenant-a','history-job','00000000-0000-4000-8000-000000000020','runner-a','00000000-0000-4000-8000-000000000021',1,clock_timestamp()-interval '2 days',clock_timestamp()-interval '2 days'+interval '1 second','failed_retryable',clock_timestamp()-interval '2 days','RETRY',0,0), \
             ('tenant-a','max-one-job','00000000-0000-4000-8000-000000000020','runner-a','00000000-0000-4000-8000-000000000022',1,clock_timestamp()-interval '2 days',clock_timestamp()-interval '2 days'+interval '1 second','failed_retryable',clock_timestamp()-interval '2 days','RETRY',0,0); \
             RESET ROLE"
        ),
    )
    .await
    .unwrap();
    raw(
        &pool,
        format!("SET search_path TO \"{schema}\"; SET ROLE cp_server_runtime"),
    )
    .await
    .unwrap();
    let _: String = sqlx::query_scalar("SELECT cp_fleet_maintain(100,100,600,1)::text")
        .fetch_one(&pool)
        .await
        .unwrap();
    raw(&pool, "RESET ROLE".to_owned()).await.unwrap();
    let retained_history: i64 = sqlx::query_scalar(
        "SELECT count(*)::BIGINT FROM job_attempts WHERE job_id IN ('history-job','max-one-job')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        retained_history, 2,
        "live jobs retain closed attempt history"
    );

    let assignment_sql = basic_poll_sql(
        "11",
        "b3",
        "00000000-0000-4000-8000-000000000019",
        "00000000-0000-4000-8000-000000000023",
        2,
        Some(("00000000-0000-4000-8000-000000000020", 1)),
    )
    .replace(
        "'supported_contracts','[]'::jsonb",
        "'supported_contracts',jsonb_build_array(jsonb_build_object('id','ne.test.job','version','v1'))",
    );
    let assignment = runtime_poll(&pool, &schema, assignment_sql).await.unwrap();
    assert!(assignment.contains("history-job"));
    let attempts_and_state: (i64, String) = sqlx::query_as(
        "SELECT (SELECT max(attempt_generation)::BIGINT FROM job_attempts WHERE job_id='history-job'), \
                (SELECT state FROM jobs WHERE job_id='max-one-job')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(attempts_and_state, (2, "dead_letter".to_owned()));
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn poll_assigns_ready_jobs_and_persists_immutable_lease_receipts() {
    let (pool, schema) = migrated_pool().await;
    create_authorized_runner(&pool, &schema).await;
    raw(
        &pool,
        format!(
            "SET search_path TO \"{schema}\"; SET ROLE cp_control_plane_owner; \
             INSERT INTO jobs (tenant_id, job_id, contract_id, contract_version, payload_sha256, required_slots, priority, ready_at, max_attempts, state, closed_at) \
             VALUES ('tenant-a', 'job-first', 'ne.test.job', 'v1', decode(repeat('33', 32), 'hex'), 1, 10, clock_timestamp(), 2, 'ready', NULL); \
             RESET ROLE"
        ),
    )
    .await
    .expect("create ready job");

    raw(
        &pool,
        format!("SET search_path TO \"{schema}\"; SET ROLE cp_server_runtime"),
    )
    .await
    .expect("set runtime role");
    let response: String = sqlx::query_scalar(sqlx::AssertSqlSafe(
        "SELECT cp_fleet_poll(decode(repeat('11', 32), 'hex'), decode(repeat('44', 32), 'hex'), \
         '{\"protocol\":{\"min_version\":1,\"max_version\":1},\"process_instance_id\":\"00000000-0000-4000-8000-000000000011\",\"session\":null,\"request_id\":\"00000000-0000-4000-8000-000000000012\",\"sequence\":1,\"capacity\":{\"revision\":1,\"configured_workspace_ceiling\":1,\"registered_workspaces\":0,\"resident_workspaces\":0,\"runnable_workspaces\":0,\"allocated_cpu_millicores\":0,\"allocated_memory_bytes\":0,\"warm_pool_reserved_slots\":0,\"profiles\":[\"standard\"],\"operations\":[\"create\"]},\"supported_contracts\":[{\"id\":\"ne.test.job\",\"version\":\"v1\"}],\"renewals\":[],\"releases\":[],\"terminal_reports\":[]}'::jsonb, 5000, 15000, 600)::text"
            .to_owned(),
    ))
    .fetch_one(&pool)
    .await
    .expect("fleet poll accepts ready-job assignment");
    assert!(
        response.contains("job-first"),
        "response carries a lease header"
    );
    raw(&pool, "RESET ROLE".to_owned())
        .await
        .expect("reset runtime role before inspection");
    let leased: i64 =
        sqlx::query_scalar("SELECT count(*)::BIGINT FROM job_attempts WHERE state = 'leased'")
            .fetch_one(&pool)
            .await
            .expect("inspect durable attempt");
    assert_eq!(leased, 1, "assignment is durable before response");
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn poll_uses_only_pre_time_locked_candidate_identities() {
    let (pool, schema) = migrated_pool().await;
    create_authorized_runner(&pool, &schema).await;
    raw(
        &pool,
        format!(
            "SET search_path TO \"{schema}\"; SET ROLE cp_control_plane_owner; \
             INSERT INTO runner_process_instances VALUES \
             ('tenant-a','runner-a','00000000-0000-4000-8000-000000000301',clock_timestamp(),1,1,NULL); \
             INSERT INTO runner_sessions VALUES \
             ('tenant-a','runner-a','00000000-0000-4000-8000-000000000301','00000000-0000-4000-8000-000000000302',1,1,clock_timestamp(),NULL,NULL); \
             INSERT INTO jobs VALUES \
             ('tenant-a','job-retained','ne.test.job','v1',decode(repeat('33',32),'hex'),1,10,clock_timestamp()-interval '1 second',2,'ready',NULL), \
             ('tenant-a','job-newly-ready','ne.test.job','v1',decode(repeat('33',32),'hex'),1,1,clock_timestamp()-interval '1 second',2,'leased',NULL); \
             INSERT INTO job_attempts VALUES \
             ('tenant-a','job-newly-ready','00000000-0000-4000-8000-000000000302','runner-a','00000000-0000-4000-8000-000000000303',1,clock_timestamp(),clock_timestamp()+interval '1 hour','leased',NULL,NULL,NULL,NULL); \
             RESET ROLE"
        ),
    )
    .await
    .expect("create candidate race fixture");

    let mut blocker = PgConnection::connect(&test_database_url())
        .await
        .expect("connect owner lock holder");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "BEGIN; SET LOCAL search_path TO \"{schema}\"; SET LOCAL ROLE cp_control_plane_owner; \
         SELECT 1 FROM job_attempts \
         WHERE lease_id = '00000000-0000-4000-8000-000000000303'::uuid FOR UPDATE"
    )))
    .execute(&mut blocker)
    .await
    .expect("hold the not-yet-ready lease row lock");

    let mut poll_connection = PgConnection::connect(&test_database_url())
        .await
        .expect("connect production runtime poller");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SET search_path TO \"{schema}\"; SET ROLE cp_server_runtime"
    )))
    .execute(&mut poll_connection)
    .await
    .expect("set production runtime role on poll connection");
    let poll_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut poll_connection)
        .await
        .expect("read poll backend id");
    let poll_sql = candidate_assignment_poll_sql("d5", "00000000-0000-4000-8000-000000000304", 2);
    let poll_task = tokio::spawn(async move {
        sqlx::query_scalar::<_, String>(sqlx::AssertSqlSafe(poll_sql))
            .fetch_one(&mut poll_connection)
            .await
    });

    let mut observed_wait = false;
    for _ in 0..20 {
        let waiting: bool = sqlx::query_scalar(
            "SELECT COALESCE((SELECT wait_event_type = 'Lock' \
                              FROM pg_stat_activity WHERE pid = $1), false)",
        )
        .bind(poll_pid)
        .fetch_one(&pool)
        .await
        .expect("inspect poll lock wait");
        if waiting {
            observed_wait = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        observed_wait,
        "poll waits only after it has locked its pre-time candidate set"
    );

    sqlx::raw_sql(
        "UPDATE job_attempts SET state = 'released', closed_at = clock_timestamp() \
         WHERE lease_id = '00000000-0000-4000-8000-000000000303'::uuid; \
         UPDATE jobs SET state = 'ready', closed_at = NULL WHERE job_id = 'job-newly-ready'; COMMIT",
    )
    .execute(&mut blocker)
    .await
    .expect("make the blocked job ready and release its lock");

    let response = poll_task
        .await
        .expect("join blocked poll")
        .expect("poll completes below its lock timeout");
    assert!(response.contains("job-retained"), "{response}");
    assert!(
        !response.contains("job-newly-ready"),
        "a job made ready after the retained pre-time set is excluded: {response}"
    );
    let retained_after_release: bool = sqlx::query_scalar(
        "SELECT retained.leased_at >= released.closed_at \
         FROM job_attempts retained CROSS JOIN job_attempts released \
         WHERE retained.job_id = 'job-retained' AND retained.attempt_generation = 1 \
           AND released.job_id = 'job-newly-ready' AND released.attempt_generation = 1",
    )
    .fetch_one(&pool)
    .await
    .expect("compare retained lease time to causative release");
    assert!(
        retained_after_release,
        "the authoritative lease time is sampled after the causative release"
    );
    let second_response = runtime_poll(
        &pool,
        &schema,
        candidate_assignment_poll_sql("d6", "00000000-0000-4000-8000-000000000305", 3),
    )
    .await
    .expect("later poll accepts the newly ready job");
    assert!(
        second_response.contains("job-newly-ready"),
        "later poll may select the formerly excluded job: {second_response}"
    );
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn poll_assigns_currently_ready_job_when_future_candidates_fill_pre_time_order() {
    let (pool, schema) = migrated_pool().await;
    create_authorized_runner(&pool, &schema).await;
    raw(
        &pool,
        format!(
            "SET search_path TO \"{schema}\"; SET ROLE cp_control_plane_owner; \
             INSERT INTO runner_process_instances VALUES \
             ('tenant-a','runner-a','00000000-0000-4000-8000-000000000301',clock_timestamp(),1,1,NULL); \
             INSERT INTO runner_sessions VALUES \
             ('tenant-a','runner-a','00000000-0000-4000-8000-000000000301','00000000-0000-4000-8000-000000000302',1,1,clock_timestamp(),NULL,NULL); \
             INSERT INTO jobs (tenant_id,job_id,contract_id,contract_version,payload_sha256,required_slots,priority,ready_at,max_attempts,state,closed_at) \
             SELECT 'tenant-a','future-' || lpad(value::text,2,'0'),'ne.test.job','v1',decode(repeat('33',32),'hex'),1,100,clock_timestamp()+interval '1 hour',2,'ready',NULL \
             FROM generate_series(1,16) value; \
             INSERT INTO jobs VALUES \
             ('tenant-a','currently-ready','ne.test.job','v1',decode(repeat('33',32),'hex'),1,1,clock_timestamp()-interval '1 second',2,'ready',NULL); \
             RESET ROLE"
        ),
    )
    .await
    .expect("create future-candidate starvation fixture");

    let response = runtime_poll(
        &pool,
        &schema,
        candidate_assignment_poll_sql("d7", "00000000-0000-4000-8000-000000000306", 2),
    )
    .await
    .expect("poll accepts a currently ready compatible job");
    assert!(
        response.contains("currently-ready"),
        "an eligible lower-priority job is assigned: {response}"
    );
    assert!(
        !response.contains("future-"),
        "future-ready jobs are not leased: {response}"
    );
    let states: Vec<(String, String)> =
        sqlx::query_as("SELECT job_id, state FROM jobs ORDER BY job_id")
            .fetch_all(&pool)
            .await
            .expect("inspect assignment states");
    assert!(
        states
            .iter()
            .all(|(job_id, state)| job_id == "currently-ready" || state == "ready"),
        "all future-ready jobs remain ready: {states:?}"
    );
    assert!(
        states
            .iter()
            .any(|(job_id, state)| job_id == "currently-ready" && state == "leased"),
        "the currently-ready job becomes leased: {states:?}"
    );
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn poll_assigns_exactly_16_jobs_in_stable_order() {
    let (pool, schema) = migrated_pool().await;
    create_authorized_runner(&pool, &schema).await;
    raw(
        &pool,
        format!(
            "SET search_path TO \"{schema}\"; SET ROLE cp_control_plane_owner; \
             INSERT INTO runner_process_instances VALUES \
             ('tenant-a','runner-a','00000000-0000-4000-8000-000000000301',clock_timestamp(),1,1,NULL); \
             INSERT INTO runner_sessions VALUES \
             ('tenant-a','runner-a','00000000-0000-4000-8000-000000000301','00000000-0000-4000-8000-000000000302',1,1,clock_timestamp(),NULL,NULL); \
             INSERT INTO jobs (tenant_id,job_id,contract_id,contract_version,payload_sha256,required_slots,priority,ready_at,max_attempts,state,closed_at) \
             SELECT 'tenant-a','job-' || lpad(value::text,2,'0'),'ne.test.job','v1',decode(repeat('33',32),'hex'),1, \
                    CASE WHEN value <= 3 THEN 10 WHEN value <= 16 THEN 9 ELSE 0 END, \
                    CASE WHEN value <= 2 THEN clock_timestamp()-interval '3 seconds' \
                         WHEN value = 3 THEN clock_timestamp()-interval '2 seconds' \
                         ELSE clock_timestamp()-interval '1 second' END, \
                    2,'ready',NULL \
             FROM generate_series(1,17) value; RESET ROLE"
        ),
    )
    .await
    .expect("create ordered seventeen-job queue");

    let response = runtime_poll(
        &pool,
        &schema,
        candidate_assignment_poll_sql("d8", "00000000-0000-4000-8000-000000000307", 2),
    )
    .await
    .expect("poll assigns the bounded queue prefix");
    let expected: Vec<String> = (1..=16).map(|value| format!("job-{value:02}")).collect();
    let mut previous_position = 0;
    for job_id in &expected {
        let position = response.find(job_id);
        assert!(position.is_some(), "response omits {job_id}: {response}");
        let position = position.unwrap();
        assert!(
            position > previous_position,
            "response lease order must follow priority, ready time, then job id: {response}"
        );
        previous_position = position;
    }
    assert!(
        !response.contains("job-17"),
        "the seventeenth job is outside the 16-lease response cap: {response}"
    );
    let leased: Vec<String> =
        sqlx::query_scalar("SELECT job_id FROM jobs WHERE state = 'leased' ORDER BY job_id")
            .fetch_all(&pool)
            .await
            .expect("inspect durable bounded leases");
    assert_eq!(leased, expected, "durable leases match the response prefix");
    let seventeenth_state: String =
        sqlx::query_scalar("SELECT state FROM jobs WHERE job_id = 'job-17'")
            .fetch_one(&pool)
            .await
            .expect("inspect the seventeenth job");
    assert_eq!(seventeenth_state, "ready");
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn same_tenant_runners_skip_locked_candidates_without_duplicate_leases() {
    let (pool, schema) = migrated_pool().await;
    create_authorized_runner(&pool, &schema).await;
    raw(
        &pool,
        format!(
            "SET search_path TO \"{schema}\"; \
             INSERT INTO runners (runner_id,tenant_id,state,created_at,updated_at,revoked_at) \
             VALUES ('runner-other','tenant-a','active',1,1,NULL); \
             INSERT INTO runner_certificates (certificate_sha256,runner_id,tenant_id,state,created_at,revoked_at) \
             VALUES (decode(repeat('22',32),'hex'),'runner-other','tenant-a','active',1,NULL); \
             SET ROLE cp_control_plane_owner; \
             INSERT INTO runner_process_instances VALUES \
             ('tenant-a','runner-a','00000000-0000-4000-8000-000000000301',clock_timestamp(),1,1,NULL), \
             ('tenant-a','runner-other','00000000-0000-4000-8000-000000000311',clock_timestamp(),1,1,NULL); \
             INSERT INTO runner_sessions VALUES \
             ('tenant-a','runner-a','00000000-0000-4000-8000-000000000301','00000000-0000-4000-8000-000000000302',1,1,clock_timestamp(),NULL,NULL), \
             ('tenant-a','runner-other','00000000-0000-4000-8000-000000000311','00000000-0000-4000-8000-000000000312',1,1,clock_timestamp(),NULL,NULL); \
             INSERT INTO jobs (tenant_id,job_id,contract_id,contract_version,payload_sha256,required_slots,priority,ready_at,max_attempts,state,closed_at) \
             SELECT 'tenant-a','shared-' || lpad(value::text,2,'0'),'ne.test.job','v1',decode(repeat('33',32),'hex'),1,1,clock_timestamp()-interval '1 second',2,'ready',NULL \
             FROM generate_series(1,17) value; \
             INSERT INTO jobs VALUES ('tenant-a','recovery-blocker','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),2,'leased',NULL); \
             INSERT INTO job_attempts VALUES \
             ('tenant-a','recovery-blocker','00000000-0000-4000-8000-000000000302','runner-a','00000000-0000-4000-8000-000000000313',1,clock_timestamp()-interval '1 hour',clock_timestamp()-interval '1 second','leased',NULL,NULL,NULL,NULL); \
             RESET ROLE"
        ),
    )
    .await
    .expect("create same-tenant candidate contention fixture");

    let mut blocker = PgConnection::connect(&test_database_url())
        .await
        .expect("connect owner recovery lock holder");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "BEGIN; SET LOCAL search_path TO \"{schema}\"; SET LOCAL ROLE cp_control_plane_owner; \
         SELECT 1 FROM job_attempts \
         WHERE lease_id = '00000000-0000-4000-8000-000000000313'::uuid FOR UPDATE"
    )))
    .execute(&mut blocker)
    .await
    .expect("hold recovery row after the first poll locks candidate jobs");

    let mut first_connection = PgConnection::connect(&test_database_url())
        .await
        .expect("connect first production runtime poller");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SET search_path TO \"{schema}\"; SET ROLE cp_server_runtime"
    )))
    .execute(&mut first_connection)
    .await
    .expect("set first production runtime role");
    let first_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut first_connection)
        .await
        .expect("read first poll backend id");
    let first_sql = candidate_assignment_poll_sql("e1", "00000000-0000-4000-8000-000000000314", 2)
        .replace(
            "'configured_workspace_ceiling',1",
            "'configured_workspace_ceiling',16",
        );
    let mut cancellation = PgConnection::connect(&test_database_url())
        .await
        .expect("connect management cancellation caller");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SET search_path TO \"{schema}\"; SET ROLE cp_job_management"
    )))
    .execute(&mut cancellation)
    .await
    .expect("set management role for future-job cancellation");

    let first_poll = tokio::spawn(async move {
        sqlx::query_scalar::<_, String>(sqlx::AssertSqlSafe(first_sql))
            .fetch_one(&mut first_connection)
            .await
    });
    let mut observed_recovery_wait = false;
    for _ in 0..20 {
        let waiting: bool = sqlx::query_scalar(
            "SELECT COALESCE((SELECT wait_event_type = 'Lock' FROM pg_stat_activity WHERE pid = $1), false)",
        )
        .bind(first_pid)
        .fetch_one(&pool)
        .await
        .expect("inspect first poll wait");
        if waiting {
            observed_recovery_wait = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        observed_recovery_wait,
        "first poll holds the complete candidate set before it waits on recovery"
    );

    let second_sql = basic_poll_sql(
        "22",
        "e2",
        "00000000-0000-4000-8000-000000000311",
        "00000000-0000-4000-8000-000000000315",
        2,
        Some(("00000000-0000-4000-8000-000000000312", 1)),
    )
    .replace(
        "'supported_contracts','[]'::jsonb",
        "'supported_contracts',jsonb_build_array(jsonb_build_object('id','ne.test.job','version','v1'))",
    );
    let mut second_connection = PgConnection::connect(&test_database_url())
        .await
        .expect("connect second production runtime poller");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SET search_path TO \"{schema}\"; SET ROLE cp_server_runtime"
    )))
    .execute(&mut second_connection)
    .await
    .expect("set second production runtime role");
    let second_response = tokio::time::timeout(
        Duration::from_millis(500),
        sqlx::query_scalar::<_, String>(sqlx::AssertSqlSafe(second_sql))
            .fetch_one(&mut second_connection),
    )
    .await
    .expect("second runner is not blocked by the shared tenant authorization lock")
    .expect("second production poll succeeds while candidates are skip-locked");
    sqlx::raw_sql("RESET ROLE")
        .execute(&mut second_connection)
        .await
        .expect("reset second production runtime role");
    assert!(
        second_response.contains("\"leases\": []"),
        "the full candidate superset is skip-locked by the first poll: {second_response}"
    );
    let second_runner_leases: i64 = sqlx::query_scalar(
        "SELECT count(*)::BIGINT FROM job_attempts \
         WHERE runner_id = 'runner-other' AND job_id LIKE 'shared-%'",
    )
    .fetch_one(&pool)
    .await
    .expect("inspect no cross-runner lease mutation");
    assert_eq!(second_runner_leases, 0);

    sqlx::raw_sql(
        "UPDATE job_attempts SET state = 'expired', closed_at = clock_timestamp() \
         WHERE lease_id = '00000000-0000-4000-8000-000000000313'::uuid; \
         UPDATE jobs SET state = 'dead_letter', closed_at = clock_timestamp() \
         WHERE job_id = 'recovery-blocker'; COMMIT",
    )
    .execute(&mut blocker)
    .await
    .expect("release recovery blocker without exposing a ready job");
    let first_response = first_poll
        .await
        .expect("join first poll")
        .expect("first poll completes after recovery lock release");
    assert_eq!(
        first_response.matches("\"job_id\"").count(),
        16,
        "first poll leases the bounded durable candidate prefix: {first_response}"
    );
    let first_runner_leases: i64 = sqlx::query_scalar(
        "SELECT count(*)::BIGINT FROM job_attempts \
         WHERE runner_id = 'runner-a' AND job_id LIKE 'shared-%' AND state = 'leased'",
    )
    .fetch_one(&pool)
    .await
    .expect("inspect first runner leases");
    assert_eq!(first_runner_leases, 16);

    let later_sql = basic_poll_sql(
        "22",
        "e3",
        "00000000-0000-4000-8000-000000000311",
        "00000000-0000-4000-8000-000000000316",
        3,
        Some(("00000000-0000-4000-8000-000000000312", 1)),
    )
    .replace(
        "'supported_contracts','[]'::jsonb",
        "'supported_contracts',jsonb_build_array(jsonb_build_object('id','ne.test.job','version','v1'))",
    );
    let mut later_connection = PgConnection::connect(&test_database_url())
        .await
        .expect("connect later second-runner poller");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SET search_path TO \"{schema}\"; SET ROLE cp_server_runtime"
    )))
    .execute(&mut later_connection)
    .await
    .expect("set later production runtime role");
    let later_response: String = sqlx::query_scalar(sqlx::AssertSqlSafe(later_sql))
        .fetch_one(&mut later_connection)
        .await
        .expect("second runner leases remaining work after the first commits");
    sqlx::raw_sql("RESET ROLE")
        .execute(&mut later_connection)
        .await
        .expect("reset later production runtime role");
    assert!(later_response.contains("shared-17"), "{later_response}");
    let remaining_runner: String = sqlx::query_scalar(
        "SELECT runner_id FROM job_attempts WHERE job_id = 'shared-17' AND state = 'leased'",
    )
    .fetch_one(&pool)
    .await
    .expect("inspect durable remaining lease owner");
    assert_eq!(remaining_runner, "runner-other");
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn poll_applies_terminal_reports_before_new_assignment() {
    let (pool, schema) = migrated_pool().await;
    let mut connection = pool.acquire().await.unwrap();
    let outcome: Result<(String, String, String), sqlx::Error> = async {
        raw_connection(
            &mut connection,
            format!(
                "RESET ROLE; SET search_path TO \"{schema}\"; \
                 INSERT INTO tenants (tenant_id, state, created_at, disabled_at) \
                 VALUES ('tenant-a', 'active', 1, NULL), ('tenant-b', 'active', 1, NULL); \
                 INSERT INTO runners (runner_id, tenant_id, state, created_at, updated_at, revoked_at) \
                 VALUES ('runner-a', 'tenant-a', 'active', 1, 1, NULL), \
                        ('runner-b', 'tenant-b', 'active', 1, 1, NULL); \
                 INSERT INTO runner_certificates (certificate_sha256, runner_id, tenant_id, state, created_at, revoked_at) \
                 VALUES (decode(repeat('11', 32), 'hex'), 'runner-a', 'tenant-a', 'active', 1, NULL); \
                 SET ROLE cp_control_plane_owner; \
                 INSERT INTO jobs (tenant_id, job_id, contract_id, contract_version, payload_sha256, required_slots, priority, ready_at, max_attempts, state, closed_at) \
                 VALUES ('tenant-a', 'job-report', 'ne.test.job', 'v1', decode(repeat('33', 32), 'hex'), 1, 10, clock_timestamp(), 2, 'ready', NULL); \
                 RESET ROLE; SET ROLE cp_server_runtime"
            ),
        )
        .await?;
        let first: String = sqlx::query_scalar(sqlx::AssertSqlSafe(
            "SELECT cp_fleet_poll(decode(repeat('11',32),'hex'),decode(repeat('55',32),'hex'),'{\"protocol\":{\"min_version\":1,\"max_version\":1},\"process_instance_id\":\"00000000-0000-4000-8000-000000000021\",\"session\":null,\"request_id\":\"00000000-0000-4000-8000-000000000022\",\"sequence\":1,\"capacity\":{\"revision\":1,\"configured_workspace_ceiling\":1,\"registered_workspaces\":0,\"resident_workspaces\":0,\"runnable_workspaces\":0,\"allocated_cpu_millicores\":0,\"allocated_memory_bytes\":0,\"warm_pool_reserved_slots\":0,\"profiles\":[\"standard\"],\"operations\":[\"create\"]},\"supported_contracts\":[{\"id\":\"ne.test.job\",\"version\":\"v1\"}],\"renewals\":[],\"releases\":[],\"terminal_reports\":[]}'::jsonb,5000,15000,600)::text".to_owned(),
        ))
        .fetch_one(&mut *connection)
        .await?;
        raw_connection(&mut connection, "RESET ROLE".to_owned()).await?;
        let session_id: String =
            sqlx::query_scalar("SELECT session_id::TEXT FROM runner_sessions WHERE closed_at IS NULL")
                .fetch_one(&mut *connection)
                .await?;
        let lease_id: String =
            sqlx::query_scalar("SELECT lease_id::TEXT FROM job_attempts WHERE state = 'leased'")
                .fetch_one(&mut *connection)
                .await?;
        raw_connection(&mut connection, "SET ROLE cp_server_runtime".to_owned()).await?;
        let second_sql = format!(
            "SELECT cp_fleet_poll(decode(repeat('11',32),'hex'),decode(repeat('66',32),'hex'),'{{\"protocol\":{{\"min_version\":1,\"max_version\":1}},\"process_instance_id\":\"00000000-0000-4000-8000-000000000021\",\"session\":{{\"session_id\":\"{session_id}\",\"generation\":1}},\"request_id\":\"00000000-0000-4000-8000-000000000023\",\"sequence\":2,\"capacity\":{{\"revision\":2,\"configured_workspace_ceiling\":1,\"registered_workspaces\":0,\"resident_workspaces\":0,\"runnable_workspaces\":0,\"allocated_cpu_millicores\":0,\"allocated_memory_bytes\":0,\"warm_pool_reserved_slots\":0,\"profiles\":[\"standard\"],\"operations\":[\"create\"]}},\"supported_contracts\":[{{\"id\":\"ne.test.job\",\"version\":\"v1\"}}],\"renewals\":[],\"releases\":[],\"terminal_reports\":[{{\"job_id\":\"job-report\",\"lease_id\":\"{lease_id}\",\"attempt_generation\":1,\"outcome\":\"failed_retryable\",\"result_code\":\"RETRYABLE\",\"cpu_milliseconds\":1,\"output_bytes\":2}}]}}'::jsonb,5000,15000,600)::text"
        );
        let _: String = sqlx::query_scalar(sqlx::AssertSqlSafe(second_sql))
            .fetch_one(&mut *connection)
            .await?;
        raw_connection(&mut connection, "RESET ROLE".to_owned()).await?;
        let state: String = sqlx::query_scalar("SELECT state FROM jobs WHERE job_id = 'job-report'")
            .fetch_one(&mut *connection)
            .await?;
        let attempt_state: String =
            sqlx::query_scalar("SELECT state FROM job_attempts WHERE job_id = 'job-report'")
                .fetch_one(&mut *connection)
                .await?;
        Ok((first, state, attempt_state))
    }
    .await;
    let cleanup = raw_connection(
        &mut connection,
        format!("RESET ROLE; SET search_path TO \"{schema}\""),
    )
    .await;
    drop(connection);
    drop_schema(&pool, &schema).await;

    cleanup.expect("reset runtime role after terminal-report poll");
    let (first, state, attempt_state) = outcome.unwrap();
    assert!(first.contains("job-report"));
    assert_eq!(
        state, "ready",
        "retryable report makes the job ready after processing"
    );
    assert_eq!(attempt_state, "failed_retryable");
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn poll_rejects_more_than_64_terminal_reports_before_mutation() {
    let (pool, schema) = migrated_pool().await;
    create_report_failure_fixture(&pool, &schema).await;
    let before = durable_poll_state(&pool, &schema).await;
    let response = runtime_poll(
        &pool,
        &schema,
        "SELECT cp_fleet_poll( \
             decode(repeat('11',32),'hex'), decode(repeat('aa',32),'hex'), \
             jsonb_set( \
                 jsonb_build_object( \
                     'process_instance_id','00000000-0000-4000-8000-000000000101', \
                     'request_id','00000000-0000-4000-8000-000000000106', \
                     'sequence',2, \
                     'capacity',jsonb_build_object('revision',2,'configured_workspace_ceiling',1,'registered_workspaces',0,'resident_workspaces',0,'runnable_workspaces',0,'allocated_cpu_millicores',0,'allocated_memory_bytes',0,'warm_pool_reserved_slots',0,'profiles',jsonb_build_array('standard'),'operations',jsonb_build_array('create')), \
                     'supported_contracts','[]'::jsonb,'renewals','[]'::jsonb,'releases','[]'::jsonb,'terminal_reports','[]'::jsonb \
                 ), \
                 '{terminal_reports}', \
                 (SELECT jsonb_agg(jsonb_build_object('job_id','a-valid','lease_id','00000000-0000-4000-8000-000000000201','attempt_generation',1,'outcome','succeeded','result_code','DONE','cpu_milliseconds',1,'output_bytes',1) ORDER BY value) FROM generate_series(1,65) value) \
             ), \
             5000,15000,600 \
         )::text"
            .to_owned(),
    )
    .await
    .unwrap();
    assert!(response.contains("invalid_input"));
    let after = durable_poll_state(&pool, &schema).await;
    assert_eq!(
        after, before,
        "65 reports are rejected before durable mutation"
    );
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn poll_rolls_back_valid_report_when_later_identity_mismatch_is_rejected() {
    let (pool, schema) = migrated_pool().await;
    create_report_failure_fixture(&pool, &schema).await;

    for (name, job_id, lease_id, generation) in [
        (
            "wrong_runner",
            "b-runner",
            "00000000-0000-4000-8000-000000000202",
            1,
        ),
        (
            "wrong_session",
            "c-session",
            "00000000-0000-4000-8000-000000000203",
            1,
        ),
        (
            "wrong_lease",
            "d-lease",
            "00000000-0000-4000-8000-0000000002ff",
            1,
        ),
        (
            "wrong_generation",
            "e-generation",
            "00000000-0000-4000-8000-000000000205",
            2,
        ),
    ] {
        let before = durable_poll_state(&pool, &schema).await;
        let request_id = match name {
            "wrong_runner" => "00000000-0000-4000-8000-000000000111",
            "wrong_session" => "00000000-0000-4000-8000-000000000112",
            "wrong_lease" => "00000000-0000-4000-8000-000000000113",
            "wrong_generation" => "00000000-0000-4000-8000-000000000114",
            _ => unreachable!("fixed mismatch fixture name"),
        };
        let sql = format!(
            "SELECT cp_fleet_poll( \
                 decode(repeat('11',32),'hex'), decode(repeat('bb',32),'hex'), \
                 jsonb_build_object( \
                     'process_instance_id','00000000-0000-4000-8000-000000000101', \
                     'session',jsonb_build_object('session_id','00000000-0000-4000-8000-000000000102','generation',1), \
                     'request_id','{request_id}', \
                     'sequence',2, \
                     'capacity',jsonb_build_object('revision',2,'configured_workspace_ceiling',1,'registered_workspaces',0,'resident_workspaces',0,'runnable_workspaces',0,'allocated_cpu_millicores',0,'allocated_memory_bytes',0,'warm_pool_reserved_slots',0,'profiles',jsonb_build_array('standard'),'operations',jsonb_build_array('create')), \
                     'supported_contracts','[]'::jsonb,'renewals','[]'::jsonb,'releases','[]'::jsonb, \
                     'terminal_reports',jsonb_build_array( \
                         jsonb_build_object('job_id','a-valid','lease_id','00000000-0000-4000-8000-000000000201','attempt_generation',1,'outcome','succeeded','result_code','DONE','cpu_milliseconds',1,'output_bytes',1), \
                         jsonb_build_object('job_id','{job_id}','lease_id','{lease_id}','attempt_generation',{generation},'outcome','succeeded','result_code','DONE','cpu_milliseconds',1,'output_bytes',1) \
                     ) \
                 ), \
                 5000,15000,600 \
             )::text"
        );
        let error = runtime_poll_error(&pool, &schema, sql).await;
        assert!(
            error.contains("terminal report does not match a live attempt"),
            "{name} reaches the report ownership/session/lease/generation check: {error}"
        );
        let after = durable_poll_state(&pool, &schema).await;
        assert_eq!(
            after, before,
            "{name} rolls back the earlier valid report, receipt, sequence, and capacity"
        );
    }
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn poll_renews_and_releases_live_leases_with_exact_milliseconds() {
    let (pool, schema) = migrated_pool().await;
    create_lease_operation_fixture(&pool, &schema).await;

    let response = runtime_poll(
        &pool,
        &schema,
        lease_operation_poll_sql(
            "a1",
            "00000000-0000-4000-8000-000000000231",
            2,
            "[{\"job_id\":\"job-renew\",\"lease_id\":\"00000000-0000-4000-8000-000000000221\",\"attempt_generation\":1}]",
            "[{\"job_id\":\"job-release-last\",\"lease_id\":\"00000000-0000-4000-8000-000000000225\",\"attempt_generation\":1},{\"job_id\":\"job-release\",\"lease_id\":\"00000000-0000-4000-8000-000000000222\",\"attempt_generation\":1}]",
            "[]",
        ),
    )
    .await
    .expect("production runtime renews and releases its live leases");
    assert!(response.contains("accepted"));

    let renewed_milliseconds: i64 = sqlx::query_scalar(
        "SELECT round(extract(epoch FROM attempt.lease_expires_at - receipt.accepted_at) * 1000)::BIGINT \
         FROM job_attempts attempt JOIN runner_poll_receipts receipt \
           ON receipt.request_id = '00000000-0000-4000-8000-000000000231'::uuid \
         WHERE attempt.job_id = 'job-renew'",
    )
    .fetch_one(&pool)
    .await
    .expect("read renewed exact lease duration");
    assert_eq!(renewed_milliseconds, 15001);
    let released: (String, bool, String) = sqlx::query_as(
        "SELECT attempt.state, attempt.closed_at IS NOT NULL, job.state \
         FROM job_attempts attempt JOIN jobs job \
           ON job.tenant_id = attempt.tenant_id AND job.job_id = attempt.job_id \
         WHERE attempt.job_id = 'job-release'",
    )
    .fetch_one(&pool)
    .await
    .expect("read released attempt and job");
    assert_eq!(released, ("released".to_owned(), true, "ready".to_owned()));
    let exhausted_release_state: String =
        sqlx::query_scalar("SELECT state FROM jobs WHERE job_id = 'job-release-last'")
            .fetch_one(&pool)
            .await
            .expect("read exhausted released job");
    assert_eq!(exhausted_release_state, "dead_letter");

    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn poll_rejects_invalid_or_conflicting_lease_operations_atomically() {
    let (pool, schema) = migrated_pool().await;
    create_lease_operation_fixture(&pool, &schema).await;
    let before = durable_poll_state(&pool, &schema).await;

    for (name, renewals, releases) in [
        (
            "wrong_runner",
            "[{\"job_id\":\"job-other-runner\",\"lease_id\":\"00000000-0000-4000-8000-000000000224\",\"attempt_generation\":1}]",
            "[]",
        ),
        (
            "wrong_session",
            "[{\"job_id\":\"job-wrong-session\",\"lease_id\":\"00000000-0000-4000-8000-000000000223\",\"attempt_generation\":1}]",
            "[]",
        ),
        (
            "wrong_lease",
            "[{\"job_id\":\"job-renew\",\"lease_id\":\"00000000-0000-4000-8000-000000000299\",\"attempt_generation\":1}]",
            "[]",
        ),
        (
            "wrong_generation",
            "[{\"job_id\":\"job-renew\",\"lease_id\":\"00000000-0000-4000-8000-000000000221\",\"attempt_generation\":2}]",
            "[]",
        ),
        (
            "duplicate_renewal",
            "[{\"job_id\":\"job-renew\",\"lease_id\":\"00000000-0000-4000-8000-000000000221\",\"attempt_generation\":1},{\"job_id\":\"job-renew\",\"lease_id\":\"00000000-0000-4000-8000-000000000221\",\"attempt_generation\":1}]",
            "[]",
        ),
        (
            "renewal_release_conflict",
            "[{\"job_id\":\"job-renew\",\"lease_id\":\"00000000-0000-4000-8000-000000000221\",\"attempt_generation\":1}]",
            "[{\"job_id\":\"job-renew\",\"lease_id\":\"00000000-0000-4000-8000-000000000221\",\"attempt_generation\":1}]",
        ),
    ] {
        let error = runtime_poll_error(
            &pool,
            &schema,
            lease_operation_poll_sql(
                "a2",
                "00000000-0000-4000-8000-000000000232",
                2,
                renewals,
                releases,
                "[]",
            ),
        )
        .await;
        assert!(error.contains("lease operation"), "{name}: {error}");
        assert_eq!(
            durable_poll_state(&pool, &schema).await,
            before,
            "{name} rolls back every poll mutation"
        );
    }

    let oversized = format!(
        "[{}]",
        std::iter::repeat_n(
            "{\"job_id\":\"job-renew\",\"lease_id\":\"00000000-0000-4000-8000-000000000221\",\"attempt_generation\":1}",
            65,
        )
            .collect::<Vec<_>>()
            .join(",")
    );
    let response = runtime_poll(
        &pool,
        &schema,
        lease_operation_poll_sql(
            "a3",
            "00000000-0000-4000-8000-000000000233",
            2,
            &oversized,
            "[]",
            "[]",
        ),
    )
    .await
    .expect("oversized operation list returns the fixed invalid-input response");
    assert!(response.contains("invalid_input"));
    assert_eq!(durable_poll_state(&pool, &schema).await, before);

    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn poll_enforces_first_sequence_exact_replay_and_forward_sequence_rules() {
    let (pool, schema) = migrated_pool().await;
    create_authorized_runner(&pool, &schema).await;
    let before = durable_poll_state(&pool, &schema).await;
    let first_gap = runtime_poll(
        &pool,
        &schema,
        basic_poll_sql(
            "11",
            "c1",
            "00000000-0000-4000-8000-000000000121",
            "00000000-0000-4000-8000-000000000122",
            2,
            None,
        ),
    )
    .await
    .expect("first sequence gap returns a response");
    assert!(first_gap.contains("sequence_gap"));
    assert_eq!(durable_poll_state(&pool, &schema).await, before);

    let first = runtime_poll(
        &pool,
        &schema,
        basic_poll_sql(
            "11",
            "c5",
            "00000000-0000-4000-8000-000000000121",
            "00000000-0000-4000-8000-000000000126",
            1,
            None,
        ),
    )
    .await
    .expect("first sequence is accepted");
    assert!(first.contains("accepted"));
    let session_id: String =
        sqlx::query_scalar("SELECT session_id::TEXT FROM runner_sessions WHERE closed_at IS NULL")
            .fetch_one(&pool)
            .await
            .unwrap();
    let generations: (i64, i64) = sqlx::query_as(
        "SELECT first_session_generation, last_session_generation FROM runner_process_instances",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(generations, (1, 1));

    let forward = runtime_poll(
        &pool,
        &schema,
        basic_poll_sql(
            "11",
            "c3",
            "00000000-0000-4000-8000-000000000121",
            "00000000-0000-4000-8000-000000000124",
            3,
            Some((&session_id, 1)),
        ),
    )
    .await
    .expect("forward gap returns a stable result");
    assert!(forward.contains("sequence_gap"));
    assert!(forward.contains("expected_sequence"));
    let missing = runtime_poll(
        &pool,
        &schema,
        basic_poll_sql(
            "11",
            "c2",
            "00000000-0000-4000-8000-000000000121",
            "00000000-0000-4000-8000-000000000123",
            2,
            Some((&session_id, 1)),
        ),
    )
    .await
    .expect("missing sequence commits");
    assert!(missing.contains("accepted"));
    let forward = runtime_poll(
        &pool,
        &schema,
        basic_poll_sql(
            "11",
            "c3",
            "00000000-0000-4000-8000-000000000121",
            "00000000-0000-4000-8000-000000000124",
            3,
            Some((&session_id, 1)),
        ),
    )
    .await
    .expect("pending forward request succeeds after the missing sequence");
    assert!(forward.contains("accepted"), "{forward}");
    let forward_state = durable_poll_state(&pool, &schema).await;

    let exact = runtime_poll(
        &pool,
        &schema,
        basic_poll_sql(
            "11",
            "c3",
            "00000000-0000-4000-8000-000000000121",
            "00000000-0000-4000-8000-000000000124",
            3,
            Some((&session_id, 1)),
        ),
    )
    .await
    .expect("exact retry replays");
    assert!(forward.contains("\"replay_status\": \"fresh\""));
    assert!(exact.contains("\"replay_status\": \"replayed\""));
    assert_ne!(exact, forward, "exact retry overlays its immutable core");
    assert_eq!(durable_poll_state(&pool, &schema).await, forward_state);

    let stale = runtime_poll(
        &pool,
        &schema,
        basic_poll_sql(
            "11",
            "c4",
            "00000000-0000-4000-8000-000000000121",
            "00000000-0000-4000-8000-000000000125",
            2,
            Some((&session_id, 1)),
        ),
    )
    .await
    .expect("stale sequence returns a response");
    assert!(stale.contains("sequence_gap"));
    assert_eq!(durable_poll_state(&pool, &schema).await, forward_state);
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn takeover_eligibility_helper_proves_exact_server_side_boundaries() {
    let (pool, schema) = migrated_pool().await;
    let mut connection = pool
        .acquire()
        .await
        .expect("acquire one connection for internal boundary helper");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SET search_path TO \"{schema}\"; SET ROLE cp_control_plane_owner"
    )))
    .execute(&mut *connection)
    .await
    .expect("set owner role for internal boundary helper");
    let before_boundary: bool = sqlx::query_scalar(
        "SELECT cp_takeover_eligible( \
         '2040-01-01 00:00:00+00'::timestamptz, \
         '2040-01-01 00:00:04.999+00'::timestamptz)",
    )
    .fetch_one(&mut *connection)
    .await
    .expect("evaluate the exact sub-five-second boundary");
    let at_boundary: bool = sqlx::query_scalar(
        "SELECT cp_takeover_eligible( \
         '2040-01-01 00:00:00+00'::timestamptz, \
         '2040-01-01 00:00:05+00'::timestamptz)",
    )
    .fetch_one(&mut *connection)
    .await
    .expect("evaluate the exact five-second boundary");
    sqlx::raw_sql("RESET ROLE")
        .execute(&mut *connection)
        .await
        .expect("reset owner role after internal boundary helper");
    assert!(!before_boundary, "4.999 seconds must remain rate limited");
    assert!(at_boundary, "exactly 5.000 seconds must permit takeover");
    drop(connection);
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn poll_takeover_obeys_boundary_fences_old_process_and_keeps_tombstone_after_cleanup() {
    let (pool, schema) = migrated_pool().await;
    create_authorized_runner(&pool, &schema).await;
    let old_process = "00000000-0000-4000-8000-000000000131";
    let old_request = "00000000-0000-4000-8000-000000000132";
    let _: String = runtime_poll(
        &pool,
        &schema,
        basic_poll_sql("11", "d1", old_process, old_request, 1, None),
    )
    .await
    .expect("create first process");
    let old_session: String =
        sqlx::query_scalar("SELECT session_id::TEXT FROM runner_sessions WHERE closed_at IS NULL")
            .fetch_one(&pool)
            .await
            .unwrap();
    let poll_uses_takeover_helper: bool = sqlx::query_scalar(
        "SELECT pg_catalog.pg_get_functiondef( \
         pg_catalog.to_regprocedure(pg_catalog.format('%I.cp_fleet_poll(bytea,bytea,jsonb,integer,integer,bigint)', $1))) \
         LIKE pg_catalog.format('%%%I.cp_takeover_eligible(v_current_session_opened_at, v_now)%%', $1)",
    )
    .bind(&schema)
    .fetch_one(&pool)
    .await
    .expect("inspect production takeover helper call");
    assert!(
        poll_uses_takeover_helper,
        "production poll must pass its post-lock authoritative timestamp to the helper"
    );

    let before_rate_limit = durable_poll_state(&pool, &schema).await;
    let mut connection = pool.acquire().await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SET search_path TO \"{schema}\"; \
         CREATE TEMP TABLE takeover_result (boundary TEXT NOT NULL, response TEXT NOT NULL); \
         DO $takeover$ \
         DECLARE v_response JSONB; \
         BEGIN \
             SET LOCAL ROLE cp_control_plane_owner; \
             UPDATE \"{schema}\".runner_sessions \
             SET opened_at = clock_timestamp() - interval '4.9 seconds' \
             WHERE session_id = '{old_session}'::uuid; \
             SET LOCAL ROLE cp_server_runtime; \
             SELECT \"{schema}\".cp_fleet_poll( \
                 decode(repeat('11',32),'hex'),decode(repeat('d2',32),'hex'), \
                 jsonb_build_object( \
                     'process_instance_id','00000000-0000-4000-8000-000000000133', \
                     'session','null'::jsonb,'request_id','00000000-0000-4000-8000-000000000134','sequence',1, \
                     'capacity',jsonb_build_object('revision',1,'configured_workspace_ceiling',1,'registered_workspaces',0,'resident_workspaces',0,'runnable_workspaces',0,'allocated_cpu_millicores',0,'allocated_memory_bytes',0,'warm_pool_reserved_slots',0,'profiles',jsonb_build_array('standard'),'operations',jsonb_build_array('create')), \
                     'supported_contracts','[]'::jsonb,'renewals','[]'::jsonb,'releases','[]'::jsonb,'terminal_reports','[]'::jsonb \
                 ),5000,15000,600 \
             ) INTO v_response; \
             RESET ROLE; \
             INSERT INTO takeover_result VALUES ('4.900', v_response::TEXT); \
         END $takeover$"
    )))
    .execute(&mut *connection)
    .await
    .unwrap();
    let limited: String =
        sqlx::query_scalar("SELECT response FROM takeover_result WHERE boundary = '4.900'")
            .fetch_one(&mut *connection)
            .await
            .unwrap();
    assert!(limited.contains("takeover_rate_limited"), "{limited}");
    assert_eq!(durable_poll_state(&pool, &schema).await, before_rate_limit);

    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SET search_path TO \"{schema}\"; \
         DO $takeover$ \
         DECLARE v_response JSONB; \
         BEGIN \
             SET LOCAL ROLE cp_control_plane_owner; \
             UPDATE \"{schema}\".runner_sessions \
             SET opened_at = clock_timestamp() - interval '5 seconds' \
             WHERE session_id = '{old_session}'::uuid; \
             SET LOCAL ROLE cp_server_runtime; \
             SELECT \"{schema}\".cp_fleet_poll( \
                 decode(repeat('11',32),'hex'),decode(repeat('d3',32),'hex'), \
                 jsonb_build_object( \
                     'process_instance_id','00000000-0000-4000-8000-000000000133', \
                     'session','null'::jsonb,'request_id','00000000-0000-4000-8000-000000000135','sequence',1, \
                     'capacity',jsonb_build_object('revision',1,'configured_workspace_ceiling',1,'registered_workspaces',0,'resident_workspaces',0,'runnable_workspaces',0,'allocated_cpu_millicores',0,'allocated_memory_bytes',0,'warm_pool_reserved_slots',0,'profiles',jsonb_build_array('standard'),'operations',jsonb_build_array('create')), \
                     'supported_contracts','[]'::jsonb,'renewals','[]'::jsonb,'releases','[]'::jsonb,'terminal_reports','[]'::jsonb \
                 ),5000,15000,600 \
             ) INTO v_response; \
             RESET ROLE; \
             INSERT INTO takeover_result VALUES ('5.000', v_response::TEXT); \
         END $takeover$"
    )))
    .execute(&mut *connection)
    .await
    .unwrap();

    let takeover: String =
        sqlx::query_scalar("SELECT response FROM takeover_result WHERE boundary = '5.000'")
            .fetch_one(&mut *connection)
            .await
            .expect("read server-side five-second takeover result");
    assert!(takeover.contains("accepted"));
    let generations: Vec<(String, i64, i64, bool)> = sqlx::query_as(
        "SELECT process_instance_id::TEXT, first_session_generation, last_session_generation, closed_at IS NOT NULL \
         FROM runner_process_instances ORDER BY process_instance_id",
    )
    .fetch_all(&mut *connection)
    .await
    .unwrap();
    assert_eq!(
        generations,
        vec![
            (old_process.to_owned(), 1, 1, true),
            (
                "00000000-0000-4000-8000-000000000133".to_owned(),
                2,
                2,
                false
            ),
        ]
    );
    drop(connection);
    let old_closed: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT closed_at IS NOT NULL FROM \"{schema}\".runner_sessions WHERE session_id = $1::uuid"
    )))
    .bind(&old_session)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(old_closed);

    let before_fenced = durable_poll_state(&pool, &schema).await;
    let fenced = runtime_poll(
        &pool,
        &schema,
        basic_poll_sql(
            "11",
            "d4",
            old_process,
            "00000000-0000-4000-8000-000000000136",
            2,
            Some((&old_session, 1)),
        ),
    )
    .await
    .expect("old process is fenced with a response");
    assert!(fenced.contains("session_fenced"));
    assert_eq!(durable_poll_state(&pool, &schema).await, before_fenced);

    raw(
        &pool,
        format!(
            "SET search_path TO \"{schema}\"; SET ROLE cp_control_plane_owner; \
         UPDATE runner_sessions \
         SET opened_at = clock_timestamp() - interval '2 days 1 second', \
             closed_at = clock_timestamp() - interval '2 days' \
         WHERE session_id = '{old_session}'::uuid; RESET ROLE"
        ),
    )
    .await
    .unwrap();
    raw(
        &pool,
        format!("SET search_path TO \"{schema}\"; SET ROLE cp_server_runtime"),
    )
    .await
    .unwrap();
    let _: String = sqlx::query_scalar("SELECT cp_fleet_maintain(100,100,600,1)::TEXT")
        .fetch_one(&pool)
        .await
        .unwrap();
    raw(&pool, "RESET ROLE".to_owned()).await.unwrap();
    let old_session_count: i64 = sqlx::query_scalar(
        "SELECT count(*)::BIGINT FROM runner_sessions WHERE session_id = $1::uuid",
    )
    .bind(&old_session)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(old_session_count, 0, "maintenance removes old detail rows");
    let reopen_before = durable_poll_state(&pool, &schema).await;
    let reopen = runtime_poll(
        &pool,
        &schema,
        basic_poll_sql(
            "11",
            "d5",
            old_process,
            "00000000-0000-4000-8000-000000000137",
            1,
            None,
        ),
    )
    .await
    .expect("closed process ID returns a fenced response");
    assert!(reopen.contains("session_fenced"));
    assert_eq!(durable_poll_state(&pool, &schema).await, reopen_before);
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn poll_lifecycle_precedes_replay_and_suspension_is_sanitized() {
    let (pool, schema) = migrated_pool().await;
    create_authorized_runner(&pool, &schema).await;
    let process_id = "00000000-0000-4000-8000-000000000141";
    let request_id = "00000000-0000-4000-8000-000000000142";
    let accepted = runtime_poll(
        &pool,
        &schema,
        basic_poll_sql("11", "e1", process_id, request_id, 1, None),
    )
    .await
    .expect("create replay target");
    assert!(accepted.contains("accepted"));
    let stable = durable_poll_state(&pool, &schema).await;

    for (name, mutation, expected) in [
        (
            "disabled_tenant",
            "UPDATE tenants SET state = 'disabled', disabled_at = 2 WHERE tenant_id = 'tenant-a'",
            "lifecycle_denied",
        ),
        (
            "suspended_runner",
            "UPDATE runners SET state = 'suspended' WHERE tenant_id = 'tenant-a' AND runner_id = 'runner-a'",
            "suspended_ack",
        ),
        (
            "suspended_runner_with_revoked_certificate",
            "UPDATE runners SET state = 'suspended' WHERE tenant_id = 'tenant-a' AND runner_id = 'runner-a'; \
             UPDATE runner_certificates SET state = 'revoked', revoked_at = 2 \
             WHERE certificate_sha256 = decode(repeat('11',32),'hex')",
            "lifecycle_denied",
        ),
        (
            "revoked_certificate",
            "UPDATE runner_certificates SET state = 'revoked', revoked_at = 2 WHERE certificate_sha256 = decode(repeat('11',32),'hex')",
            "lifecycle_denied",
        ),
    ] {
        raw(&pool, format!(
            "SET search_path TO \"{schema}\"; SET ROLE cp_control_plane_owner; {mutation}; RESET ROLE"
        )).await.unwrap();
        let response = runtime_poll(
            &pool,
            &schema,
            basic_poll_sql("11", "e1", process_id, request_id, 1, None),
        )
        .await
        .expect("lifecycle result precedes receipt replay");
        assert!(response.contains(expected), "{name}: {response}");
        if name == "suspended_runner" {
            let value: serde_json::Value =
                serde_json::from_str(&response).expect("suspended acknowledgement has JSON shape");
            assert_eq!(value["protocol_version"], 1);
            assert_eq!(value["request_id"], request_id);
            assert_eq!(value["accepted_sequence"], 1);
            assert_eq!(value["replay_status"], "suspended_ack");
            assert_eq!(value["leases"], serde_json::json!([]));
            assert!(value.get("terminal_reports").is_none());
            assert!(value.get("result").is_none());
        }
        assert_eq!(
            durable_poll_state(&pool, &schema).await,
            stable,
            "{name} is read-only"
        );
        raw(&pool, format!(
            "SET search_path TO \"{schema}\"; SET ROLE cp_control_plane_owner; \
             UPDATE tenants SET state = 'active', disabled_at = NULL WHERE tenant_id = 'tenant-a'; \
             UPDATE runners SET state = 'active' WHERE tenant_id = 'tenant-a' AND runner_id = 'runner-a'; \
             UPDATE runner_certificates SET state = 'active', revoked_at = NULL WHERE certificate_sha256 = decode(repeat('11',32),'hex'); \
             RESET ROLE"
        )).await.unwrap();
    }
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn maintenance_is_bounded_child_first_and_retains_tombstones_and_live_tenants() {
    let (pool, schema) = migrated_pool().await;
    create_authorized_runner(&pool, &schema).await;
    raw(&pool, format!(
        "SET search_path TO \"{schema}\"; SET ROLE cp_control_plane_owner; \
         INSERT INTO runner_process_instances VALUES \
         ('tenant-a','runner-a','00000000-0000-4000-8000-000000000151',clock_timestamp()-interval '3 days',4,6,clock_timestamp()-interval '2 days'), \
         ('tenant-a','runner-a','00000000-0000-4000-8000-000000000153',clock_timestamp(),5,5,NULL), \
         ('tenant-b','runner-b','00000000-0000-4000-8000-000000000155',clock_timestamp(),1,1,NULL); \
         INSERT INTO runner_sessions VALUES \
         ('tenant-a','runner-a','00000000-0000-4000-8000-000000000151','00000000-0000-4000-8000-000000000152',4,1,clock_timestamp()-interval '3 days',clock_timestamp()-interval '2 days','closed'), \
         ('tenant-a','runner-a','00000000-0000-4000-8000-000000000153','00000000-0000-4000-8000-000000000154',5,1,clock_timestamp(),NULL,NULL), \
         ('tenant-b','runner-b','00000000-0000-4000-8000-000000000155','00000000-0000-4000-8000-000000000156',1,1,clock_timestamp(),NULL,NULL); \
         INSERT INTO runner_poll_receipts VALUES \
         ('tenant-a','runner-a','00000000-0000-4000-8000-000000000151','00000000-0000-4000-8000-000000000161',1,decode(repeat('f1',32),'hex'),'{{}}'::jsonb,clock_timestamp()-interval '3 days',clock_timestamp()-interval '2 days'), \
         ('tenant-a','runner-a','00000000-0000-4000-8000-000000000151','00000000-0000-4000-8000-000000000162',2,decode(repeat('f2',32),'hex'),'{{}}'::jsonb,clock_timestamp()-interval '2 days',clock_timestamp()-interval '1 day'), \
         ('tenant-a','runner-a','00000000-0000-4000-8000-000000000153','00000000-0000-4000-8000-000000000163',1,decode(repeat('f3',32),'hex'),'{{}}'::jsonb,clock_timestamp(),clock_timestamp()+interval '1 day'), \
         ('tenant-b','runner-b','00000000-0000-4000-8000-000000000155','00000000-0000-4000-8000-000000000164',1,decode(repeat('f4',32),'hex'),'{{}}'::jsonb,clock_timestamp(),clock_timestamp()+interval '1 day'); \
         INSERT INTO jobs VALUES \
         ('tenant-a','cleanup-a','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp()-interval '3 days',1,'dead_letter',clock_timestamp()-interval '2 days'), \
         ('tenant-a','live-a','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),2,'leased',NULL), \
         ('tenant-b','live-b','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),2,'leased',NULL); \
         INSERT INTO job_attempts VALUES \
         ('tenant-a','cleanup-a','00000000-0000-4000-8000-000000000152','runner-a','00000000-0000-4000-8000-000000000171',1,clock_timestamp()-interval '3 days',clock_timestamp()-interval '2 days','expired',clock_timestamp()-interval '2 days',NULL,NULL,NULL), \
         ('tenant-a','live-a','00000000-0000-4000-8000-000000000154','runner-a','00000000-0000-4000-8000-000000000172',1,clock_timestamp(),clock_timestamp()+interval '1 day','leased',NULL,NULL,NULL,NULL), \
         ('tenant-b','live-b','00000000-0000-4000-8000-000000000156','runner-b','00000000-0000-4000-8000-000000000173',1,clock_timestamp(),clock_timestamp()+interval '1 day','leased',NULL,NULL,NULL,NULL); \
         RESET ROLE"
    )).await.unwrap();
    let mut maintenance = pool.acquire().await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SET search_path TO \"{schema}\"; SET ROLE cp_server_runtime"
    )))
    .execute(&mut *maintenance)
    .await
    .unwrap();
    let first: String = sqlx::query_scalar("SELECT cp_fleet_maintain(1,1,600,1)::TEXT")
        .fetch_one(&mut *maintenance)
        .await
        .unwrap();
    sqlx::raw_sql("RESET ROLE")
        .execute(&mut *maintenance)
        .await
        .unwrap();
    assert!(first.contains("\"receipts_deleted\": 1"));
    assert!(first.contains("\"attempts_deleted\": 1"));
    assert!(first.contains("\"jobs_deleted\": 0"));
    assert!(first.contains("\"sessions_deleted\": 0"));
    let expired_receipts: i64 = sqlx::query_scalar(
        "SELECT count(*)::BIGINT FROM runner_poll_receipts WHERE expires_at <= clock_timestamp()",
    )
    .fetch_one(&mut *maintenance)
    .await
    .unwrap();
    assert_eq!(
        expired_receipts, 1,
        "receipt limit leaves one expired receipt"
    );
    let cleanup_children_after_first: (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*)::BIGINT FROM job_attempts WHERE job_id='cleanup-a'), \
                (SELECT count(*)::BIGINT FROM jobs WHERE job_id='cleanup-a'), \
                (SELECT count(*)::BIGINT FROM runner_sessions WHERE session_id='00000000-0000-4000-8000-000000000152')",
    )
    .fetch_one(&mut *maintenance)
    .await
    .unwrap();
    assert_eq!(cleanup_children_after_first, (0, 1, 1));
    sqlx::raw_sql("SET ROLE cp_server_runtime")
        .execute(&mut *maintenance)
        .await
        .unwrap();
    let second: String = sqlx::query_scalar("SELECT cp_fleet_maintain(1,1,600,1)::TEXT")
        .fetch_one(&mut *maintenance)
        .await
        .unwrap();
    let third: String = sqlx::query_scalar("SELECT cp_fleet_maintain(10,1,600,1)::TEXT")
        .fetch_one(&mut *maintenance)
        .await
        .unwrap();
    sqlx::raw_sql("RESET ROLE")
        .execute(&mut *maintenance)
        .await
        .unwrap();
    assert!(second.contains("\"receipts_deleted\": 1"));
    assert!(second.contains("\"attempts_deleted\": 0"));
    assert!(second.contains("\"jobs_deleted\": 1"));
    assert!(second.contains("\"sessions_deleted\": 0"));
    assert!(third.contains("\"receipts_deleted\": 0"));
    assert!(third.contains("\"attempts_deleted\": 0"));
    assert!(third.contains("\"jobs_deleted\": 0"));
    assert!(third.contains("\"sessions_deleted\": 1"));
    let cleanup_children: (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*)::BIGINT FROM job_attempts WHERE job_id='cleanup-a'), \
                (SELECT count(*)::BIGINT FROM jobs WHERE job_id='cleanup-a'), \
                (SELECT count(*)::BIGINT FROM runner_sessions WHERE session_id='00000000-0000-4000-8000-000000000152')",
    )
    .fetch_one(&mut *maintenance)
    .await
    .unwrap();
    assert_eq!(cleanup_children, (0, 0, 0));
    let tombstone: (i64, i64, bool) = sqlx::query_as(
        "SELECT first_session_generation,last_session_generation,closed_at IS NOT NULL \
         FROM runner_process_instances WHERE process_instance_id='00000000-0000-4000-8000-000000000151'",
    )
    .fetch_one(&mut *maintenance)
    .await
    .unwrap();
    assert_eq!(tombstone, (4, 6, true));
    let live_rows: (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT \
             (SELECT count(*)::BIGINT FROM jobs WHERE job_id='live-a' AND state='leased'), \
             (SELECT count(*)::BIGINT FROM jobs WHERE job_id='live-b' AND state='leased'), \
             (SELECT count(*)::BIGINT FROM runner_sessions WHERE session_id='00000000-0000-4000-8000-000000000154' AND closed_at IS NULL), \
             (SELECT count(*)::BIGINT FROM runner_sessions WHERE session_id='00000000-0000-4000-8000-000000000156' AND closed_at IS NULL)",
    )
    .fetch_one(&mut *maintenance)
    .await
    .unwrap();
    assert_eq!(live_rows, (1, 1, 1, 1));
    let tombstone_count: i64 = sqlx::query_scalar(
        "SELECT count(*)::BIGINT FROM runner_process_instances WHERE closed_at IS NOT NULL",
    )
    .fetch_one(&mut *maintenance)
    .await
    .unwrap();
    assert_eq!(
        tombstone_count, 1,
        "maintenance never deletes process tombstones"
    );
    drop(maintenance);
    drop_schema(&pool, &schema).await;
}

/// Two production-role maintenance sessions must divide locked receipt work
/// without exceeding either call's independent deletion budgets.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn concurrent_maintenance_skips_locked_rows_and_keeps_shared_child_budget() {
    let (pool, schema) = migrated_pool().await;
    create_authorized_runner(&pool, &schema).await;
    raw(
        &pool,
        format!(
            "SET search_path TO \"{schema}\"; SET ROLE cp_control_plane_owner; \
             INSERT INTO runner_process_instances VALUES \
             ('tenant-a','runner-a','00000000-0000-4000-8000-000000000401',clock_timestamp()-interval '3 days',1,1,clock_timestamp()-interval '2 days'); \
             INSERT INTO runner_sessions VALUES \
             ('tenant-a','runner-a','00000000-0000-4000-8000-000000000401','00000000-0000-4000-8000-000000000402',1,1,clock_timestamp()-interval '3 days',clock_timestamp()-interval '2 days','closed'); \
             INSERT INTO runner_poll_receipts \
             SELECT 'tenant-a','runner-a','00000000-0000-4000-8000-000000000401', \
                    ('00000000-0000-4000-8000-' || lpad(value::TEXT,12,'0'))::UUID, \
                    value,decode(repeat('a1',32),'hex'),'{{}}'::jsonb,clock_timestamp()-interval '3 days',clock_timestamp()-interval '2 days' \
             FROM generate_series(1,4) value; \
             INSERT INTO jobs VALUES ('tenant-a','maintenance-child-first','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp()-interval '3 days',1,'dead_letter',clock_timestamp()-interval '2 days'); \
             INSERT INTO job_attempts VALUES ('tenant-a','maintenance-child-first','00000000-0000-4000-8000-000000000402','runner-a','00000000-0000-4000-8000-000000000403',1,clock_timestamp()-interval '3 days',clock_timestamp()-interval '2 days','expired',clock_timestamp()-interval '2 days',NULL,NULL,NULL); \
             RESET ROLE; \
             CREATE FUNCTION maintenance_receipt_delete_pause() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_catalog.pg_sleep(0.25); RETURN OLD; END $$; \
             CREATE TRIGGER maintenance_receipt_delete_pause BEFORE DELETE ON runner_poll_receipts FOR EACH ROW EXECUTE FUNCTION maintenance_receipt_delete_pause()"
        ),
    )
    .await
    .unwrap();

    let database_url = test_database_url();
    let separator = if database_url.contains('?') { '&' } else { '?' };
    let scoped_url = format!("{database_url}{separator}options%5Bsearch_path%5D={schema}");
    let mut first = PgConnection::connect(&scoped_url)
        .await
        .expect("connect first maintenance instance");
    let mut second = PgConnection::connect(&scoped_url)
        .await
        .expect("connect second maintenance instance");
    sqlx::raw_sql("SET ROLE cp_server_runtime; SET application_name = 'maintenance-first'")
        .execute(&mut first)
        .await
        .expect("configure first production maintenance instance");
    sqlx::raw_sql("SET ROLE cp_server_runtime; SET application_name = 'maintenance-second'")
        .execute(&mut second)
        .await
        .expect("configure second production maintenance instance");

    let first_task = tokio::spawn(async move {
        sqlx::query_scalar::<_, String>("SELECT cp_fleet_maintain(2,3,600,1)::TEXT")
            .fetch_one(&mut first)
            .await
    });
    let mut first_has_locked_receipts = false;
    for _ in 0..100 {
        let sleeping: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE application_name = 'maintenance-first' AND wait_event_type = 'Timeout')",
        )
        .fetch_one(&pool)
        .await
        .expect("observe first receipt deletion pause");
        if sleeping {
            first_has_locked_receipts = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        first_has_locked_receipts,
        "first instance locked receipt victims"
    );
    let second_task = tokio::spawn(async move {
        sqlx::query_scalar::<_, String>("SELECT cp_fleet_maintain(2,3,600,1)::TEXT")
            .fetch_one(&mut second)
            .await
    });
    let first: serde_json::Value = serde_json::from_str(
        &first_task
            .await
            .expect("join first maintenance instance")
            .expect("first maintenance result"),
    )
    .expect("first maintenance result is JSON");
    let second: serde_json::Value = serde_json::from_str(
        &second_task
            .await
            .expect("join second maintenance instance")
            .expect("second maintenance result"),
    )
    .expect("second maintenance result is JSON");
    for result in [&first, &second] {
        assert_eq!(result["receipts_deleted"], 2);
        let other_deleted = result["attempts_deleted"].as_i64().unwrap()
            + result["jobs_deleted"].as_i64().unwrap()
            + result["sessions_deleted"].as_i64().unwrap();
        assert!(other_deleted <= 3, "one call shares its non-receipt budget");
    }
    let total_deleted = first["receipts_deleted"].as_i64().unwrap()
        + second["receipts_deleted"].as_i64().unwrap()
        + first["attempts_deleted"].as_i64().unwrap()
        + first["jobs_deleted"].as_i64().unwrap()
        + first["sessions_deleted"].as_i64().unwrap()
        + second["attempts_deleted"].as_i64().unwrap()
        + second["jobs_deleted"].as_i64().unwrap()
        + second["sessions_deleted"].as_i64().unwrap();
    assert!(
        total_deleted <= 10,
        "two calls never exceed their combined limits"
    );
    let referentially_valid: bool = sqlx::query_scalar(
        "SELECT NOT EXISTS ( \
             SELECT 1 FROM job_attempts a \
             LEFT JOIN jobs j ON (j.tenant_id, j.job_id) = (a.tenant_id, a.job_id) \
             LEFT JOIN runner_sessions s ON (s.tenant_id, s.runner_id, s.session_id) = (a.tenant_id, a.runner_id, a.session_id) \
             WHERE j.job_id IS NULL OR s.session_id IS NULL \
         )",
    )
    .fetch_one(&pool)
    .await
    .expect("check child-first maintenance state");
    assert!(
        referentially_valid,
        "maintenance leaves no orphaned children"
    );
    let tombstones: i64 = sqlx::query_scalar(
        "SELECT count(*)::BIGINT FROM runner_process_instances WHERE closed_at IS NOT NULL",
    )
    .fetch_one(&pool)
    .await
    .expect("count process tombstones");
    assert_eq!(tombstones, 1, "maintenance retains process tombstones");
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn poll_recovers_only_the_first_32_expired_attempts_in_stable_order() {
    let (pool, schema) = migrated_pool().await;
    create_authorized_runner(&pool, &schema).await;
    raw(&pool, format!(
        "SET search_path TO \"{schema}\"; SET ROLE cp_control_plane_owner; \
         INSERT INTO runner_process_instances (tenant_id, runner_id, process_instance_id, first_seen_at, first_session_generation, last_session_generation, closed_at) \
         VALUES ('tenant-a','runner-a','00000000-0000-4000-8000-000000000031',clock_timestamp(),1,1,NULL); \
         INSERT INTO runner_sessions (tenant_id,runner_id,process_instance_id,session_id,session_generation,last_sequence,opened_at,closed_at,close_reason) \
         VALUES ('tenant-a','runner-a','00000000-0000-4000-8000-000000000031','00000000-0000-4000-8000-000000000032',1,1,clock_timestamp(),NULL,NULL); \
         INSERT INTO jobs (tenant_id,job_id,contract_id,contract_version,payload_sha256,required_slots,priority,ready_at,max_attempts,state,closed_at) \
         SELECT 'tenant-a', 'job-' || lpad(value::text,2,'0'), 'ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),CASE WHEN value=1 THEN 1 ELSE 2 END,'leased',NULL FROM generate_series(1,33) value; \
         INSERT INTO job_attempts (tenant_id,job_id,session_id,runner_id,lease_id,attempt_generation,leased_at,lease_expires_at,state,closed_at,terminal_result_code,cpu_milliseconds,output_bytes) \
         SELECT 'tenant-a','job-' || lpad(value::text,2,'0'),'00000000-0000-4000-8000-000000000032','runner-a',('00000000-0000-4000-8000-' || lpad(value::text,12,'0'))::uuid,1,clock_timestamp()-interval '2 seconds',clock_timestamp()-interval '1 second','leased',NULL,NULL,NULL,NULL FROM generate_series(1,33) value; RESET ROLE"
    )).await.unwrap();
    raw(
        &pool,
        format!("SET search_path TO \"{schema}\"; SET ROLE cp_server_runtime"),
    )
    .await
    .unwrap();
    let poll_sql = "SELECT cp_fleet_poll(decode(repeat('11',32),'hex'),decode(repeat('77',32),'hex'),'{\"protocol\":{\"min_version\":1,\"max_version\":1},\"process_instance_id\":\"00000000-0000-4000-8000-000000000031\",\"session\":{\"session_id\":\"00000000-0000-4000-8000-000000000032\",\"generation\":1},\"request_id\":\"00000000-0000-4000-8000-000000000033\",\"sequence\":2,\"capacity\":{\"revision\":1,\"configured_workspace_ceiling\":1,\"registered_workspaces\":0,\"resident_workspaces\":0,\"runnable_workspaces\":0,\"allocated_cpu_millicores\":0,\"allocated_memory_bytes\":0,\"warm_pool_reserved_slots\":0,\"profiles\":[\"standard\"],\"operations\":[\"create\"]},\"supported_contracts\":[],\"renewals\":[],\"releases\":[],\"terminal_reports\":[]}'::jsonb,5000,15000,600)::text".to_owned();
    let first: String = sqlx::query_scalar(sqlx::AssertSqlSafe(poll_sql.clone()))
        .fetch_one(&pool)
        .await
        .unwrap();
    let first: serde_json::Value = serde_json::from_str(&first).unwrap();
    assert_eq!(first["_assigned_leases"], 0);
    assert_eq!(first["_renewed_leases"], 0);
    assert_eq!(first["_released_leases"], 0);
    assert_eq!(first["_completed_leases"], 0);
    assert_eq!(first["_expired_leases"], 32);
    raw(&pool, "RESET ROLE".to_owned()).await.unwrap();
    let receipt: serde_json::Value =
        sqlx::query_scalar("SELECT result_core FROM runner_poll_receipts")
            .fetch_one(&pool)
            .await
            .unwrap();
    let mut public_first = first.clone();
    for key in [
        "_assigned_leases",
        "_renewed_leases",
        "_released_leases",
        "_completed_leases",
        "_expired_leases",
    ] {
        public_first.as_object_mut().unwrap().remove(key);
    }
    assert_eq!(public_first, receipt);
    raw(&pool, "SET ROLE cp_server_runtime".to_owned())
        .await
        .unwrap();
    let replay: String = sqlx::query_scalar(sqlx::AssertSqlSafe(poll_sql))
        .fetch_one(&pool)
        .await
        .unwrap();
    let replay: serde_json::Value = serde_json::from_str(&replay).unwrap();
    for key in [
        "_assigned_leases",
        "_renewed_leases",
        "_released_leases",
        "_completed_leases",
        "_expired_leases",
    ] {
        assert!(replay.get(key).is_none());
    }
    raw(&pool, "RESET ROLE".to_owned()).await.unwrap();
    let expired: i64 =
        sqlx::query_scalar("SELECT count(*)::BIGINT FROM job_attempts WHERE state = 'expired'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let leased: i64 =
        sqlx::query_scalar("SELECT count(*)::BIGINT FROM job_attempts WHERE state = 'leased'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let first: String = sqlx::query_scalar("SELECT state FROM jobs WHERE job_id = 'job-01'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let retry: String = sqlx::query_scalar("SELECT state FROM jobs WHERE job_id = 'job-02'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let untouched: String = sqlx::query_scalar("SELECT state FROM jobs WHERE job_id = 'job-33'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(expired, 32);
    assert_eq!(leased, 1);
    assert_eq!(first, "dead_letter");
    assert_eq!(retry, "ready");
    assert_eq!(untouched, "leased");
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn poll_recovery_reclaims_same_tenant_attempts_but_not_other_tenants() {
    let (pool, schema) = migrated_pool().await;
    create_authorized_runner(&pool, &schema).await;
    raw(&pool, format!(
        "SET search_path TO \"{schema}\"; \
         INSERT INTO runners (runner_id,tenant_id,state,created_at,updated_at,revoked_at) VALUES ('runner-same','tenant-a','active',1,1,NULL); \
         INSERT INTO runner_certificates (certificate_sha256,runner_id,tenant_id,state,created_at,revoked_at) VALUES (decode(repeat('22',32),'hex'),'runner-same','tenant-a','active',1,NULL)"
    )).await.unwrap();
    raw(&pool, format!(
        "SET search_path TO \"{schema}\"; SET ROLE cp_control_plane_owner; \
         INSERT INTO runner_process_instances (tenant_id,runner_id,process_instance_id,first_seen_at,first_session_generation,last_session_generation,closed_at) VALUES \
         ('tenant-a','runner-a','00000000-0000-4000-8000-000000000041',clock_timestamp(),1,1,NULL),('tenant-a','runner-same','00000000-0000-4000-8000-000000000042',clock_timestamp(),1,1,NULL),('tenant-b','runner-b','00000000-0000-4000-8000-000000000043',clock_timestamp(),1,1,NULL); \
         INSERT INTO runner_sessions (tenant_id,runner_id,process_instance_id,session_id,session_generation,last_sequence,opened_at,closed_at,close_reason) VALUES \
         ('tenant-a','runner-a','00000000-0000-4000-8000-000000000041','00000000-0000-4000-8000-000000000051',1,1,clock_timestamp(),NULL,NULL),('tenant-a','runner-same','00000000-0000-4000-8000-000000000042','00000000-0000-4000-8000-000000000052',1,1,clock_timestamp(),NULL,NULL),('tenant-b','runner-b','00000000-0000-4000-8000-000000000043','00000000-0000-4000-8000-000000000053',1,1,clock_timestamp(),NULL,NULL); \
         INSERT INTO jobs (tenant_id,job_id,contract_id,contract_version,payload_sha256,required_slots,priority,ready_at,max_attempts,state,closed_at) VALUES ('tenant-a','job-own','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),2,'leased',NULL),('tenant-a','job-same','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),2,'leased',NULL),('tenant-b','job-other','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),2,'leased',NULL); \
         INSERT INTO job_attempts (tenant_id,job_id,session_id,runner_id,lease_id,attempt_generation,leased_at,lease_expires_at,state,closed_at,terminal_result_code,cpu_milliseconds,output_bytes) VALUES ('tenant-a','job-own','00000000-0000-4000-8000-000000000051','runner-a','00000000-0000-4000-8000-000000000061',1,clock_timestamp()-interval '2 seconds',clock_timestamp()-interval '1 second','leased',NULL,NULL,NULL,NULL),('tenant-a','job-same','00000000-0000-4000-8000-000000000052','runner-same','00000000-0000-4000-8000-000000000062',1,clock_timestamp()-interval '2 seconds',clock_timestamp()-interval '1 second','leased',NULL,NULL,NULL,NULL),('tenant-b','job-other','00000000-0000-4000-8000-000000000053','runner-b','00000000-0000-4000-8000-000000000063',1,clock_timestamp()-interval '2 seconds',clock_timestamp()-interval '1 second','leased',NULL,NULL,NULL,NULL); RESET ROLE"
    )).await.unwrap();
    raw(
        &pool,
        format!("SET search_path TO \"{schema}\"; SET ROLE cp_server_runtime"),
    )
    .await
    .unwrap();
    let _: String = sqlx::query_scalar(sqlx::AssertSqlSafe(
        "SELECT cp_fleet_poll(decode(repeat('11',32),'hex'),decode(repeat('88',32),'hex'),'{\"protocol\":{\"min_version\":1,\"max_version\":1},\"process_instance_id\":\"00000000-0000-4000-8000-000000000041\",\"session\":{\"session_id\":\"00000000-0000-4000-8000-000000000051\",\"generation\":1},\"request_id\":\"00000000-0000-4000-8000-000000000044\",\"sequence\":2,\"capacity\":{\"revision\":1,\"configured_workspace_ceiling\":1,\"registered_workspaces\":0,\"resident_workspaces\":0,\"runnable_workspaces\":0,\"allocated_cpu_millicores\":0,\"allocated_memory_bytes\":0,\"warm_pool_reserved_slots\":0,\"profiles\":[\"standard\"],\"operations\":[\"create\"]},\"supported_contracts\":[],\"renewals\":[],\"releases\":[],\"terminal_reports\":[]}'::jsonb,5000,15000,600)::text".to_owned()
    )).fetch_one(&pool).await.unwrap();
    raw(&pool, "RESET ROLE".to_owned()).await.unwrap();
    let own: String = sqlx::query_scalar("SELECT state FROM job_attempts WHERE job_id='job-own'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let same: String = sqlx::query_scalar("SELECT state FROM job_attempts WHERE job_id='job-same'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let other: String =
        sqlx::query_scalar("SELECT state FROM job_attempts WHERE job_id='job-other'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(own, "expired");
    assert_eq!(same, "expired");
    assert_eq!(other, "leased");
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn exact_retry_replays_live_immutable_result_core() {
    let (pool, schema) = migrated_pool().await;
    create_authorized_runner(&pool, &schema).await;
    raw(&pool, format!(
        "SET search_path TO \"{schema}\"; SET ROLE cp_control_plane_owner; \
         INSERT INTO runner_process_instances VALUES ('tenant-a','runner-a','00000000-0000-4000-8000-000000000071',clock_timestamp(),1,1,NULL); \
         INSERT INTO runner_sessions VALUES ('tenant-a','runner-a','00000000-0000-4000-8000-000000000071','00000000-0000-4000-8000-000000000072',1,1,clock_timestamp(),NULL,NULL); \
         INSERT INTO jobs VALUES ('tenant-a','job-replay-a','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),2,'leased',NULL),('tenant-a','job-replay-b','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),2,'leased',NULL); \
         INSERT INTO job_attempts VALUES ('tenant-a','job-replay-a','00000000-0000-4000-8000-000000000072','runner-a','00000000-0000-4000-8000-000000000081',1,clock_timestamp(),clock_timestamp()+interval '1 hour','leased',NULL,NULL,NULL,NULL),('tenant-a','job-replay-b','00000000-0000-4000-8000-000000000072','runner-a','00000000-0000-4000-8000-000000000082',1,clock_timestamp(),clock_timestamp()+interval '1 hour','leased',NULL,NULL,NULL,NULL); \
         INSERT INTO runner_poll_receipts VALUES ('tenant-a','runner-a','00000000-0000-4000-8000-000000000071','00000000-0000-4000-8000-000000000073',1,decode(repeat('99',32),'hex'),'{{\"status\":\"accepted\",\"marker\":\"immutable\",\"replay_status\":\"fresh\",\"leases\":[{{\"lease_id\":\"00000000-0000-4000-8000-000000000081\"}},{{\"lease_id\":\"00000000-0000-4000-8000-000000000082\"}}]}}'::jsonb,clock_timestamp(),clock_timestamp()+interval '1 hour'); RESET ROLE"
    )).await.unwrap();
    let before: String = sqlx::query_scalar(
        "SELECT jsonb_build_object( \
             'receipt', (SELECT result_core FROM runner_poll_receipts), \
             'attempts', (SELECT jsonb_agg(jsonb_build_object('job_id', job_id, 'state', state, 'lease_expires_at', lease_expires_at) ORDER BY job_id) FROM job_attempts), \
             'jobs', (SELECT jsonb_agg(jsonb_build_object('job_id', job_id, 'state', state, 'closed_at', closed_at) ORDER BY job_id) FROM jobs) \
         )::TEXT",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    raw(
        &pool,
        format!("SET search_path TO \"{schema}\"; SET ROLE cp_server_runtime"),
    )
    .await
    .unwrap();
    let response: String = sqlx::query_scalar(sqlx::AssertSqlSafe(
        "SELECT cp_fleet_poll(decode(repeat('11',32),'hex'),decode(repeat('99',32),'hex'),'{\"process_instance_id\":\"00000000-0000-4000-8000-000000000071\",\"request_id\":\"00000000-0000-4000-8000-000000000073\",\"sequence\":1,\"capacity\":{},\"supported_contracts\":[],\"renewals\":[],\"releases\":[],\"terminal_reports\":[]}'::jsonb,5000,15000,600)::text".to_owned()
    )).fetch_one(&pool).await.unwrap();
    raw(&pool, "RESET ROLE".to_owned()).await.unwrap();
    let stored: String = sqlx::query_scalar("SELECT result_core::TEXT FROM runner_poll_receipts")
        .fetch_one(&pool)
        .await
        .unwrap();
    let stored_replay_status: String =
        sqlx::query_scalar("SELECT result_core ->> 'replay_status' FROM runner_poll_receipts")
            .fetch_one(&pool)
            .await
            .expect("read stored immutable replay status");
    let response_replay_status: String = sqlx::query_scalar("SELECT $1::jsonb ->> 'replay_status'")
        .bind(&response)
        .fetch_one(&pool)
        .await
        .expect("read response replay status");
    let response_core: String = sqlx::query_scalar(
        "SELECT ($1::jsonb - ARRAY['replay_status', 'server_time_unix_ms'])::TEXT",
    )
    .bind(&response)
    .fetch_one(&pool)
    .await
    .expect("remove response replay and fresh-time overlays");
    let stored_core: String = sqlx::query_scalar(
        "SELECT (result_core - 'replay_status')::TEXT FROM runner_poll_receipts",
    )
    .fetch_one(&pool)
    .await
    .expect("remove stored replay status");
    assert_eq!(stored_replay_status, "fresh");
    assert_eq!(response_replay_status, "replayed");
    let response_time: i64 =
        sqlx::query_scalar("SELECT ($1::jsonb ->> 'server_time_unix_ms')::BIGINT")
            .bind(&response)
            .fetch_one(&pool)
            .await
            .expect("replay supplies fresh post-lock server time");
    assert!(response_time > 0);
    assert_eq!(response_core, stored_core);
    assert_ne!(response, stored, "response overlays immutable result core");
    let after: String = sqlx::query_scalar(
        "SELECT jsonb_build_object( \
             'receipt', (SELECT result_core FROM runner_poll_receipts), \
             'attempts', (SELECT jsonb_agg(jsonb_build_object('job_id', job_id, 'state', state, 'lease_expires_at', lease_expires_at) ORDER BY job_id) FROM job_attempts), \
             'jobs', (SELECT jsonb_agg(jsonb_build_object('job_id', job_id, 'state', state, 'closed_at', closed_at) ORDER BY job_id) FROM jobs) \
         )::TEXT",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        after, before,
        "live exact retry does not mutate durable state"
    );
    let attempts: i64 =
        sqlx::query_scalar("SELECT count(*)::BIGINT FROM job_attempts WHERE state='leased'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(attempts, 2);
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn exact_retry_locks_lease_before_sampling_expiry_time() {
    let (pool, schema) = migrated_pool().await;
    create_authorized_runner(&pool, &schema).await;
    raw(
        &pool,
        format!(
            "SET search_path TO \"{schema}\"; SET ROLE cp_control_plane_owner; \
             INSERT INTO runner_process_instances VALUES ('tenant-a','runner-a','00000000-0000-4000-8000-000000000101',clock_timestamp(),1,1,NULL); \
             INSERT INTO runner_sessions VALUES ('tenant-a','runner-a','00000000-0000-4000-8000-000000000101','00000000-0000-4000-8000-000000000102',1,1,clock_timestamp(),NULL,NULL); \
             INSERT INTO jobs VALUES ('tenant-a','job-replay-boundary','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),2,'leased',NULL); \
             INSERT INTO job_attempts VALUES ('tenant-a','job-replay-boundary','00000000-0000-4000-8000-000000000102','runner-a','00000000-0000-4000-8000-000000000103',1,clock_timestamp(),clock_timestamp()+interval '100 milliseconds','leased',NULL,NULL,NULL,NULL); \
             INSERT INTO runner_poll_receipts VALUES ('tenant-a','runner-a','00000000-0000-4000-8000-000000000101','00000000-0000-4000-8000-000000000104',1,decode(repeat('ab',32),'hex'),'{{\"status\":\"accepted\",\"replay_status\":\"fresh\",\"leases\":[{{\"lease_id\":\"00000000-0000-4000-8000-000000000103\"}}]}}'::jsonb,clock_timestamp(),clock_timestamp()+interval '1 hour'); \
             RESET ROLE"
        ),
    )
    .await
    .expect("create replay expiry-boundary fixture");

    let mut blocker = PgConnection::connect(&test_database_url())
        .await
        .expect("connect owner lock holder");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "BEGIN; SET LOCAL search_path TO \"{schema}\"; SET LOCAL ROLE cp_control_plane_owner; \
         SELECT 1 FROM job_attempts \
         WHERE lease_id = '00000000-0000-4000-8000-000000000103'::uuid FOR UPDATE"
    )))
    .execute(&mut blocker)
    .await
    .expect("hold the replay lease row lock");

    let mut poll_connection = PgConnection::connect(&test_database_url())
        .await
        .expect("connect production runtime poller");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SET search_path TO \"{schema}\"; SET ROLE cp_server_runtime"
    )))
    .execute(&mut poll_connection)
    .await
    .expect("set production runtime role on poll connection");
    let poll_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut poll_connection)
        .await
        .expect("read poll backend id");
    let poll_task = tokio::spawn(async move {
        sqlx::query_scalar::<_, String>(sqlx::AssertSqlSafe(
            "SELECT cp_fleet_poll(decode(repeat('11',32),'hex'),decode(repeat('ab',32),'hex'), \
             '{\"process_instance_id\":\"00000000-0000-4000-8000-000000000101\",\"request_id\":\"00000000-0000-4000-8000-000000000104\",\"sequence\":1,\"capacity\":{},\"supported_contracts\":[],\"renewals\":[],\"releases\":[],\"terminal_reports\":[]}'::jsonb,5000,15000,600)::text"
                .to_owned(),
        ))
        .fetch_one(&mut poll_connection)
        .await
    });

    let mut observed_wait = false;
    for _ in 0..20 {
        let waiting: bool = sqlx::query_scalar(
            "SELECT COALESCE((SELECT wait_event_type = 'Lock' \
                              FROM pg_stat_activity WHERE pid = $1), false)",
        )
        .bind(poll_pid)
        .fetch_one(&pool)
        .await
        .expect("inspect poll lock wait");
        if waiting {
            observed_wait = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        observed_wait,
        "exact replay must wait on its referenced lease row"
    );
    tokio::time::sleep(Duration::from_millis(150)).await;
    sqlx::raw_sql(
        "UPDATE job_attempts SET state = 'expired', closed_at = clock_timestamp() \
         WHERE lease_id = '00000000-0000-4000-8000-000000000103'::uuid; COMMIT",
    )
    .execute(&mut blocker)
    .await
    .expect("close and release replay lease row lock");

    let response = poll_task
        .await
        .expect("join blocked poll")
        .expect("poll completes below its lock timeout");
    assert!(response.contains("receipt_obsolete"), "{response}");
    let stored_status: String =
        sqlx::query_scalar("SELECT result_core ->> 'replay_status' FROM runner_poll_receipts")
            .fetch_one(&pool)
            .await
            .expect("read unchanged receipt core");
    assert_eq!(stored_status, "fresh");

    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn exact_retry_is_obsolete_if_any_stored_lease_is_stale() {
    let (pool, schema) = migrated_pool().await;
    create_authorized_runner(&pool, &schema).await;
    raw(&pool, format!(
        "SET search_path TO \"{schema}\"; SET ROLE cp_control_plane_owner; \
         INSERT INTO runner_process_instances VALUES ('tenant-a','runner-a','00000000-0000-4000-8000-000000000091',clock_timestamp(),1,1,NULL); \
         INSERT INTO runner_sessions VALUES ('tenant-a','runner-a','00000000-0000-4000-8000-000000000091','00000000-0000-4000-8000-000000000092',1,1,clock_timestamp(),NULL,NULL); \
         INSERT INTO jobs VALUES ('tenant-a','job-stale-a','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),2,'leased',NULL),('tenant-a','job-stale-b','ne.test.job','v1',decode(repeat('33',32),'hex'),1,0,clock_timestamp(),2,'leased',NULL); \
         INSERT INTO job_attempts VALUES ('tenant-a','job-stale-a','00000000-0000-4000-8000-000000000092','runner-a','00000000-0000-4000-8000-0000000000a1',1,clock_timestamp(),clock_timestamp()+interval '1 hour','leased',NULL,NULL,NULL,NULL),('tenant-a','job-stale-b','00000000-0000-4000-8000-000000000092','runner-a','00000000-0000-4000-8000-0000000000a2',1,clock_timestamp()-interval '2 seconds',clock_timestamp()-interval '1 second','leased',NULL,NULL,NULL,NULL); \
         INSERT INTO runner_poll_receipts VALUES ('tenant-a','runner-a','00000000-0000-4000-8000-000000000091','00000000-0000-4000-8000-000000000093',1,decode(repeat('aa',32),'hex'),'{{\"status\":\"accepted\",\"marker\":\"mixed\",\"leases\":[{{\"lease_id\":\"00000000-0000-4000-8000-0000000000a1\"}},{{\"lease_id\":\"00000000-0000-4000-8000-0000000000a2\"}}]}}'::jsonb,clock_timestamp(),clock_timestamp()+interval '1 hour'); RESET ROLE"
    )).await.unwrap();
    let before: String = sqlx::query_scalar(
        "SELECT jsonb_build_object( \
             'receipt', (SELECT result_core FROM runner_poll_receipts), \
             'attempts', (SELECT jsonb_agg(jsonb_build_object('job_id', job_id, 'state', state, 'lease_expires_at', lease_expires_at) ORDER BY job_id) FROM job_attempts), \
             'jobs', (SELECT jsonb_agg(jsonb_build_object('job_id', job_id, 'state', state, 'closed_at', closed_at) ORDER BY job_id) FROM jobs) \
         )::TEXT",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let replay_poll_sql = "SELECT cp_fleet_poll(decode(repeat('11',32),'hex'),decode(repeat('aa',32),'hex'),'{\"process_instance_id\":\"00000000-0000-4000-8000-000000000091\",\"request_id\":\"00000000-0000-4000-8000-000000000093\",\"sequence\":1,\"capacity\":{},\"supported_contracts\":[],\"renewals\":[],\"releases\":[],\"terminal_reports\":[]}'::jsonb,5000,15000,600)::text".to_owned();
    raw(
        &pool,
        format!("SET search_path TO \"{schema}\"; SET ROLE cp_server_runtime"),
    )
    .await
    .unwrap();
    let stale: String = sqlx::query_scalar(sqlx::AssertSqlSafe(replay_poll_sql.clone()))
        .fetch_one(&pool)
        .await
        .unwrap();
    raw(&pool, "RESET ROLE".to_owned()).await.unwrap();
    assert!(stale.contains("receipt_obsolete"));
    assert!(stale.contains("\"leases\": []"));
    let after_stale: String = sqlx::query_scalar(
        "SELECT jsonb_build_object( \
             'receipt', (SELECT result_core FROM runner_poll_receipts), \
             'attempts', (SELECT jsonb_agg(jsonb_build_object('job_id', job_id, 'state', state, 'lease_expires_at', lease_expires_at) ORDER BY job_id) FROM job_attempts), \
             'jobs', (SELECT jsonb_agg(jsonb_build_object('job_id', job_id, 'state', state, 'closed_at', closed_at) ORDER BY job_id) FROM jobs) \
         )::TEXT",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        after_stale, before,
        "obsolete retry does not mutate receipt or leases"
    );

    raw(&pool, format!(
        "SET search_path TO \"{schema}\"; SET ROLE cp_control_plane_owner; \
         UPDATE runner_poll_receipts SET result_core = '{{\"status\":\"accepted\",\"marker\":\"missing\",\"leases\":[{{\"lease_id\":\"00000000-0000-4000-8000-0000000000ff\"}}]}}'::jsonb; RESET ROLE"
    )).await.unwrap();
    let missing_before: String =
        sqlx::query_scalar("SELECT result_core::TEXT FROM runner_poll_receipts")
            .fetch_one(&pool)
            .await
            .unwrap();
    let mut replay_conn = pool.acquire().await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SET search_path TO \"{schema}\"; SET ROLE cp_server_runtime"
    )))
    .execute(&mut *replay_conn)
    .await
    .unwrap();
    let missing: String = sqlx::query_scalar(sqlx::AssertSqlSafe(replay_poll_sql))
        .fetch_one(&mut *replay_conn)
        .await
        .unwrap();
    sqlx::raw_sql("RESET ROLE")
        .execute(&mut *replay_conn)
        .await
        .unwrap();
    drop(replay_conn);
    assert!(missing.contains("receipt_obsolete"));
    let missing_after: String =
        sqlx::query_scalar("SELECT result_core::TEXT FROM runner_poll_receipts")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        missing_after, missing_before,
        "missing lease does not alter receipt"
    );
    let attempts: i64 = sqlx::query_scalar("SELECT count(*)::BIGINT FROM job_attempts")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(attempts, 2, "missing lease does not issue a replacement");
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn runtime_role_uses_only_the_two_fleet_routines() {
    let (pool, schema) = migrated_pool().await;
    create_authorized_runner(&pool, &schema).await;

    let direct_table_access = raw(
        &pool,
        format!(
            "SET search_path TO \"{schema}\"; SET ROLE cp_server_runtime; \
             INSERT INTO runner_process_instances (tenant_id, runner_id, process_instance_id, first_seen_at, first_session_generation, last_session_generation, closed_at) \
             VALUES ('tenant-a', 'runner-a', '00000000-0000-4000-8000-000000000001', clock_timestamp(), 1, 1, NULL)"
        ),
    )
    .await
    .expect_err("runtime role has no direct fleet-table mutation privilege");
    assert!(
        direct_table_access
            .to_string()
            .contains("permission denied")
    );

    raw(
        &pool,
        format!("SET search_path TO \"{schema}\"; SET ROLE cp_server_runtime"),
    )
    .await
    .expect("set runtime role for fleet routines");
    let poll_result: String = sqlx::query_scalar(sqlx::AssertSqlSafe(
        "SELECT cp_fleet_poll(decode(repeat('11', 32), 'hex'), decode(repeat('22', 32), 'hex'), \
         '{\"protocol\":{\"min_version\":1,\"max_version\":1},\"process_instance_id\":\"00000000-0000-4000-8000-000000000001\",\"session\":null,\"request_id\":\"00000000-0000-4000-8000-000000000004\",\"sequence\":1,\"capacity\":{\"revision\":1,\"configured_workspace_ceiling\":1,\"registered_workspaces\":0,\"resident_workspaces\":0,\"runnable_workspaces\":0,\"allocated_cpu_millicores\":0,\"allocated_memory_bytes\":0,\"warm_pool_reserved_slots\":0,\"profiles\":[\"standard\"],\"operations\":[\"create\"]},\"supported_contracts\":[],\"renewals\":[],\"releases\":[],\"terminal_reports\":[]}'::jsonb, 5000, 15000, 600)::text"
            .to_owned(),
    ))
    .fetch_one(&pool)
    .await
    .expect("runtime role executes fleet poll through security definer");
    assert!(poll_result.contains("status"));

    let maintain_result: String =
        sqlx::query_scalar("SELECT cp_fleet_maintain(1, 1, 600, 15)::text")
            .fetch_one(&pool)
            .await
            .expect("runtime role executes fleet maintenance through security definer");
    assert!(maintain_result.contains("receipts_deleted"));
    raw(&pool, "RESET ROLE".to_owned())
        .await
        .expect("reset runtime role");

    drop_schema(&pool, &schema).await;
}
