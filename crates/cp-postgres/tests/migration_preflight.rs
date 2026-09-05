//! Clean-cluster regression tests for capability-role migration preflight.
//!
//! These cases mutate cluster-global roles and default ACLs, so they run only
//! against an explicitly provisioned disposable PostgreSQL cluster.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::env;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use sqlx::{Connection, PgConnection, PgPool};

static NEXT_VALUE: AtomicU64 = AtomicU64::new(0);
const MIGRATION_0001: &str = include_str!("../migrations/0001_spent_attestation_nonces.sql");
const MIGRATION_0002: &str = include_str!("../migrations/0002_runner_authorization.sql");
const MIGRATION_0003: &str = include_str!("../migrations/0003_runtime_role_and_runner_updates.sql");
const MIGRATION_0004: &str = include_str!("../migrations/0004_fleet_registry_lease_control.sql");
const MIGRATION_0005: &str = include_str!("../migrations/0005_job_intake_lifecycle.sql");

#[test]
fn migration_inventory_ends_at_job_intake_lifecycle() {
    assert!(MIGRATION_0005.contains("job_intake_keys"));
    assert!(MIGRATION_0005.contains("cp_job_management"));
    assert!(MIGRATION_0005.contains("ACCESS EXCLUSIVE"));
    assert!(MIGRATION_0005.contains("legacy_migration"));
}

fn clean_cluster_url() -> String {
    env::var("TEST_ROLE_PREFLIGHT_DATABASE_URL").expect(
        "TEST_ROLE_PREFLIGHT_DATABASE_URL must point to a clean disposable PostgreSQL cluster",
    )
}

fn unique_name(prefix: &str) -> String {
    let unique = NEXT_VALUE.fetch_add(1, Ordering::Relaxed);
    let started_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is after the Unix epoch")
        .as_nanos();
    format!("{prefix}_{started_at}_{unique}")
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

async fn create_schema_with_0001_and_0002(pool: &PgPool, schema: &str) {
    raw(
        pool,
        format!(
            "CREATE SCHEMA \"{schema}\"; SET search_path TO \"{schema}\"; \
             CREATE TABLE _sqlx_migrations (version BIGINT PRIMARY KEY, description TEXT NOT NULL, \
             installed_on TIMESTAMPTZ NOT NULL DEFAULT now(), success BOOLEAN NOT NULL, \
             checksum BYTEA NOT NULL, execution_time BIGINT NOT NULL);\n{MIGRATION_0001}\n{MIGRATION_0002}"
        ),
    )
    .await
    .expect("create target schema through 0002");
}

async fn migration_0003_error(pool: &PgPool, schema: &str) -> String {
    raw(
        pool,
        format!("SET search_path TO \"{schema}\";\n{MIGRATION_0003}"),
    )
    .await
    .expect_err("unsafe preflight state must reject 0003")
    .to_string()
}

async fn create_schema_through_0003(pool: &PgPool, schema: &str) {
    create_schema_with_0001_and_0002(pool, schema).await;
    raw(
        pool,
        format!("SET search_path TO \"{schema}\";\n{MIGRATION_0003}"),
    )
    .await
    .expect("create target schema through 0003");
}

async fn apply_0004(pool: &PgPool, schema: &str) {
    raw(
        pool,
        format!("SET search_path TO \"{schema}\";\n{MIGRATION_0004}"),
    )
    .await
    .expect("apply fleet migration");
}

async fn apply_0004_result(pool: &PgPool, schema: &str) -> Result<(), sqlx::Error> {
    raw(
        pool,
        format!("SET search_path TO \"{schema}\";\n{MIGRATION_0004}"),
    )
    .await
}

async fn apply_0005_result(pool: &PgPool, schema: &str) -> Result<(), sqlx::Error> {
    raw(
        pool,
        format!("SET search_path TO \"{schema}\";\n{MIGRATION_0005}"),
    )
    .await
}

async fn create_schema_through_0004(pool: &PgPool, schema: &str) {
    create_schema_through_0003(pool, schema).await;
    apply_0004(pool, schema).await;
}

async fn create_capability_roles(pool: &PgPool) {
    raw(
        pool,
        "CREATE ROLE cp_server_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE \
         NOINHERIT NOREPLICATION NOBYPASSRLS; \
         CREATE ROLE cp_control_plane_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE \
         NOINHERIT NOREPLICATION NOBYPASSRLS"
            .to_owned(),
    )
    .await
    .expect("create clean capability roles");
}

async fn drop_capability_roles(pool: &PgPool) {
    raw(
        pool,
        "DROP ROLE IF EXISTS cp_job_management; DROP ROLE cp_server_runtime; DROP ROLE cp_control_plane_owner"
            .to_owned(),
    )
    .await
    .expect("remove clean capability roles");
}

#[tokio::test]
#[ignore = "requires TEST_ROLE_PREFLIGHT_DATABASE_URL for a clean disposable PostgreSQL cluster"]
async fn job_intake_migration_rejects_open_legacy_jobs_without_partial_conversion() {
    let pool = PgPool::connect(&clean_cluster_url())
        .await
        .expect("connect clean job-intake migration cluster");
    create_capability_roles(&pool).await;

    for state in ["ready", "leased"] {
        let schema = unique_name(&format!("cp_job_intake_open_{state}"));
        create_schema_through_0004(&pool, &schema).await;
        raw(
            &pool,
            format!(
                r#"INSERT INTO "{schema}".tenants
                   (tenant_id, state, created_at, disabled_at)
                   VALUES ('tenant-a', 'active', 1, NULL);
                   INSERT INTO "{schema}".jobs
                   (tenant_id, job_id, contract_id, contract_version, payload_sha256,
                    required_slots, priority, ready_at, max_attempts, state, closed_at)
                   VALUES ('tenant-a', 'job-open', 'agent-run', '1',
                           decode(repeat('11', 32), 'hex'), 1, 0, now(), 3, '{state}', NULL)"#
            ),
        )
        .await
        .expect("create open legacy job");

        let error = apply_0005_result(&pool, &schema)
            .await
            .expect_err("open work must reject migration");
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
        .expect("inspect rolled-back job schema");
        assert_eq!(converted_columns, 0);
        drop_schema(&pool, &schema).await;
    }

    drop_capability_roles(&pool).await;
}

#[tokio::test]
#[ignore = "requires TEST_ROLE_PREFLIGHT_DATABASE_URL for a clean disposable PostgreSQL cluster"]
async fn job_intake_migration_preserves_terminal_legacy_jobs_keys_and_exact_role_scope() {
    let pool = PgPool::connect(&clean_cluster_url())
        .await
        .expect("connect clean terminal-upgrade cluster");
    let schema = unique_name("cp_job_intake_terminal");
    create_capability_roles(&pool).await;
    create_schema_through_0004(&pool, &schema).await;
    raw(
        &pool,
        format!(
            r#"INSERT INTO "{schema}".tenants
               (tenant_id, state, created_at, disabled_at)
               VALUES ('tenant-a', 'active', 1, NULL);
               INSERT INTO "{schema}".jobs
               (tenant_id, job_id, contract_id, contract_version, payload_sha256,
                required_slots, priority, ready_at, max_attempts, state, closed_at)
               SELECT 'tenant-a', 'job-' || state, 'agent-run', '1',
                      decode(repeat('22', 32), 'hex'), 1, 0,
                      TIMESTAMPTZ '2026-01-01 00:00:00+00', 3, state,
                      TIMESTAMPTZ '2026-01-02 00:00:00+00'
               FROM unnest(ARRAY['succeeded', 'failed_terminal', 'dead_letter', 'cancelled']) state"#
        ),
    )
    .await
    .expect("create terminal legacy jobs");

    apply_0005_result(&pool, &schema)
        .await
        .expect("upgrade terminal legacy jobs");

    let preserved: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        r#"SELECT count(*)::BIGINT FROM "{schema}".jobs j
           JOIN "{schema}".job_intake_keys k USING (tenant_id, job_id)
           WHERE j.intake_version = 0
             AND j.state_reason = 'legacy_migration'
             AND j.state_changed_at = j.closed_at
             AND j.intake_fingerprint_sha256 IS NULL
             AND k.intake_version = 0
             AND k.intake_fingerprint_sha256 IS NULL
             AND k.retired_at IS NULL"#
    )))
    .fetch_one(&pool)
    .await
    .expect("inspect preserved terminal rows");
    assert_eq!(preserved, 4);

    raw(
        &pool,
        format!("DELETE FROM \"{schema}\".jobs WHERE job_id = 'job-succeeded'"),
    )
    .await
    .expect("retire one migrated job");
    let retired: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        r#"SELECT retired_at IS NOT NULL FROM "{schema}".job_intake_keys
           WHERE tenant_id = 'tenant-a' AND job_id = 'job-succeeded'"#
    )))
    .fetch_one(&pool)
    .await
    .expect("inspect permanent retired key");
    assert!(retired);

    let unsafe_attributes: bool = sqlx::query_scalar(
        "SELECT rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole
                OR rolreplication OR rolbypassrls OR rolinherit
         FROM pg_catalog.pg_roles WHERE rolname = 'cp_job_management'",
    )
    .fetch_one(&pool)
    .await
    .expect("inspect management role attributes");
    assert!(!unsafe_attributes);
    let direct_table_rights: i64 = sqlx::query_scalar(
        "SELECT count(*)::BIGINT FROM pg_catalog.pg_class c
         CROSS JOIN LATERAL pg_catalog.aclexplode(c.relacl) privilege
         WHERE c.relnamespace = pg_catalog.to_regnamespace($1)
           AND privilege.grantee = (SELECT oid FROM pg_catalog.pg_roles
                                    WHERE rolname = 'cp_job_management')",
    )
    .bind(&schema)
    .fetch_one(&pool)
    .await
    .expect("inspect management table rights");
    assert_eq!(direct_table_rights, 0);
    assert!(
        sqlx::query_scalar::<_, bool>(
            "SELECT pg_catalog.has_schema_privilege('cp_job_management', $1, 'USAGE')
                    AND NOT pg_catalog.has_schema_privilege('cp_job_management', $1, 'CREATE')",
        )
        .bind(&schema)
        .fetch_one(&pool)
        .await
        .expect("inspect management schema scope")
    );
    for signature in [
        "cp_job_submit_v1(text,text,text,text,bytea,text,text,integer,bigint,integer,bytea)",
        "cp_job_get_v1(text,text)",
        "cp_job_attempts_v1(text,text)",
        "cp_job_cancel_v1(text,text,text)",
    ] {
        let safe: bool = sqlx::query_scalar(
            "SELECT p.proowner = (SELECT oid FROM pg_catalog.pg_roles \
                                  WHERE rolname = 'cp_control_plane_owner') \
                    AND p.prosecdef \
                    AND pg_catalog.pg_get_functiondef(p.oid) \
                        LIKE '%SET search_path TO ''pg_catalog''%' \
                    AND pg_catalog.has_function_privilege( \
                        'cp_job_management', p.oid, 'EXECUTE' \
                    ) \
                    AND NOT pg_catalog.has_function_privilege( \
                        'cp_server_runtime', p.oid, 'EXECUTE' \
                    ) \
                    AND NOT EXISTS ( \
                        SELECT 1 FROM pg_catalog.aclexplode( \
                            COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner)) \
                        ) privilege WHERE privilege.grantee = 0 \
                    ) \
             FROM pg_catalog.pg_proc p \
             WHERE p.oid = pg_catalog.to_regprocedure( \
                 pg_catalog.format('%I.%s', $1, $2) \
             )",
        )
        .bind(&schema)
        .bind(signature)
        .fetch_one(&pool)
        .await
        .expect("inspect job routine ownership and ACL");
        assert!(safe, "job routine {signature} has its exact safe ACL");
    }
    for forbidden in [
        "cp_fleet_poll(bytea,bytea,jsonb,integer,integer,bigint)",
        "cp_fleet_maintain(integer,integer,bigint,integer)",
        "cp_mark_job_intake_retired()",
    ] {
        let allowed: bool = sqlx::query_scalar(
            "SELECT pg_catalog.has_function_privilege( \
                 'cp_job_management', \
                 pg_catalog.to_regprocedure(pg_catalog.format('%I.%s', $1, $2)), \
                 'EXECUTE' \
             )",
        )
        .bind(&schema)
        .bind(forbidden)
        .fetch_one(&pool)
        .await
        .expect("inspect denied management routine");
        assert!(!allowed, "management role must not execute {forbidden}");
    }

    drop_schema(&pool, &schema).await;
    drop_capability_roles(&pool).await;
}

async fn assert_failed_0005_preserves_0004_schema(pool: &PgPool, schema: &str) {
    let job_intake_columns: i64 = sqlx::query_scalar(
        "SELECT count(*)::BIGINT FROM information_schema.columns \
         WHERE table_schema = $1 AND table_name = 'jobs' AND column_name = 'intake_version'",
    )
    .bind(schema)
    .fetch_one(pool)
    .await
    .expect("inspect 0005 rollback columns");
    assert_eq!(
        job_intake_columns, 0,
        "failed preflight must roll back 0005"
    );
    let job_intake_tables: i64 = sqlx::query_scalar(
        "SELECT count(*)::BIGINT FROM pg_catalog.pg_class relation_row \
         WHERE relation_row.relnamespace = pg_catalog.to_regnamespace($1) \
           AND relation_row.relname = 'job_intake_keys'",
    )
    .bind(schema)
    .fetch_one(pool)
    .await
    .expect("inspect 0005 rollback tables");
    assert_eq!(
        job_intake_tables, 0,
        "failed preflight must create no 0005 table"
    );
}

#[tokio::test]
#[ignore = "requires TEST_ROLE_PREFLIGHT_DATABASE_URL for a clean disposable PostgreSQL cluster"]
async fn job_intake_migration_rejects_preprovisioned_management_boundary_violations() {
    let pool = PgPool::connect(&clean_cluster_url())
        .await
        .expect("connect clean management-boundary cluster");
    let database_name: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&pool)
        .await
        .expect("read target database name");

    for (case, setup, expected_error) in [
        (
            "recursive_login_overlap",
            "CREATE ROLE preflight_login LOGIN; \
             CREATE ROLE preflight_runtime_bridge NOLOGIN; \
             CREATE ROLE preflight_management_bridge NOLOGIN; \
             GRANT cp_server_runtime TO preflight_runtime_bridge; \
             GRANT preflight_runtime_bridge TO preflight_login; \
             GRANT cp_job_management TO preflight_management_bridge; \
             GRANT preflight_management_bridge TO preflight_login"
                .to_owned(),
            "cp_job_management overlaps cp_server_runtime for a login role",
        ),
        (
            "target_database_privilege",
            format!("GRANT TEMPORARY ON DATABASE \"{database_name}\" TO cp_job_management"),
            "cp_job_management has unsafe direct privilege or ownership",
        ),
        (
            "target_schema_privilege",
            "GRANT CREATE ON SCHEMA CURRENT_SCHEMA TO cp_job_management".to_owned(),
            "cp_job_management has unsafe direct privilege or ownership",
        ),
        (
            "target_object_privilege",
            "GRANT SELECT ON tenants TO cp_job_management".to_owned(),
            "cp_job_management has unsafe direct privilege or ownership",
        ),
        (
            "target_default_acl",
            "ALTER DEFAULT PRIVILEGES IN SCHEMA CURRENT_SCHEMA \
             GRANT SELECT ON TABLES TO cp_job_management"
                .to_owned(),
            "cp_job_management has unsafe direct privilege or ownership",
        ),
    ] {
        let schema = unique_name(&format!("cp_job_management_{case}"));
        create_capability_roles(&pool).await;
        create_schema_through_0004(&pool, &schema).await;
        let setup = setup.replace("CURRENT_SCHEMA", &format!("\"{schema}\""));
        raw(
            &pool,
            format!(
                "CREATE ROLE cp_job_management NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE \
                 NOINHERIT NOREPLICATION NOBYPASSRLS; \
                 SET search_path TO \"{schema}\"; {setup}"
            ),
        )
        .await
        .expect("inject unsafe pre-provisioned management authority");

        let error = apply_0005_result(&pool, &schema)
            .await
            .expect_err("unsafe management authority must reject 0005");
        assert!(
            error.to_string().contains(expected_error),
            "{case} returned an unexpected migration error: {error}"
        );
        assert_failed_0005_preserves_0004_schema(&pool, &schema).await;

        raw(
            &pool,
            "DROP ROLE IF EXISTS preflight_login; \
             DROP ROLE IF EXISTS preflight_runtime_bridge; \
             DROP ROLE IF EXISTS preflight_management_bridge; \
             DROP OWNED BY cp_job_management; \
             DROP ROLE cp_job_management"
                .to_owned(),
        )
        .await
        .expect("remove unsafe management authority");
        drop_schema(&pool, &schema).await;
        drop_capability_roles(&pool).await;
    }
}

#[tokio::test]
#[ignore = "requires TEST_ROLE_PREFLIGHT_DATABASE_URL for a clean disposable PostgreSQL cluster"]
async fn job_intake_migration_accepts_safe_preprovisioned_management_role() {
    let pool = PgPool::connect(&clean_cluster_url())
        .await
        .expect("connect clean safe-management cluster");
    let schema = unique_name("cp_job_management_safe");
    create_capability_roles(&pool).await;
    raw(
        &pool,
        "CREATE ROLE cp_job_management NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE \
         NOINHERIT NOREPLICATION NOBYPASSRLS"
            .to_owned(),
    )
    .await
    .expect("pre-provision safe management role");
    create_schema_through_0004(&pool, &schema).await;

    apply_0005_result(&pool, &schema)
        .await
        .expect("safe pre-provisioned management role must migrate");
    let safe: bool = sqlx::query_scalar(
        "SELECT NOT (rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole \
                    OR rolreplication OR rolbypassrls OR rolinherit) \
         FROM pg_catalog.pg_roles WHERE rolname = 'cp_job_management'",
    )
    .fetch_one(&pool)
    .await
    .expect("inspect preserved safe management attributes");
    assert!(safe);

    drop_schema(&pool, &schema).await;
    drop_capability_roles(&pool).await;
}

async fn drop_schema(pool: &PgPool, schema: &str) {
    raw(pool, format!("DROP SCHEMA \"{schema}\" CASCADE"))
        .await
        .expect("remove isolated preflight schema");
}

/// PostgreSQL 17 expands a table owner's implicit default ACL with MAINTAIN.
/// 0004 must accept only that owner-derived privilege and keep both capability
/// roles unable to MAINTAIN baseline relations before ownership transfer.
#[tokio::test]
#[ignore = "requires TEST_ROLE_PREFLIGHT_DATABASE_URL for a clean disposable PostgreSQL cluster"]
async fn postgres_17_owner_default_maintain_acl_is_the_only_accepted_baseline_difference() {
    let pool = PgPool::connect(&clean_cluster_url())
        .await
        .expect("connect clean PostgreSQL 17 catalog cluster");
    let schema = unique_name("cp_fleet_postgres_17_maintain");

    create_capability_roles(&pool).await;
    create_schema_through_0003(&pool, &schema).await;

    let owner_maintain: i64 = sqlx::query_scalar(
        "SELECT count(*)::BIGINT FROM pg_catalog.pg_class c \
         CROSS JOIN LATERAL pg_catalog.aclexplode( \
             COALESCE(c.relacl, pg_catalog.acldefault('r', c.relowner)) \
         ) a \
         WHERE c.relnamespace = pg_catalog.to_regnamespace($1) \
           AND c.relkind = 'r' \
           AND a.grantee = c.relowner \
           AND a.privilege_type = 'MAINTAIN' \
           AND NOT a.is_grantable",
    )
    .bind(&schema)
    .fetch_one(&pool)
    .await
    .expect("inspect owner MAINTAIN default ACL rows");
    assert_eq!(
        owner_maintain, 8,
        "each retained 0003 table has owner MAINTAIN"
    );

    let capability_maintain: i64 = sqlx::query_scalar(
        "SELECT count(*)::BIGINT FROM pg_catalog.pg_class c \
         CROSS JOIN LATERAL pg_catalog.aclexplode( \
             COALESCE(c.relacl, pg_catalog.acldefault('r', c.relowner)) \
         ) a \
         WHERE c.relnamespace = pg_catalog.to_regnamespace($1) \
           AND c.relkind = 'r' \
           AND a.grantee IN ( \
               SELECT oid FROM pg_catalog.pg_roles \
               WHERE rolname IN ('cp_server_runtime', 'cp_control_plane_owner') \
           ) \
           AND a.privilege_type = 'MAINTAIN'",
    )
    .bind(&schema)
    .fetch_one(&pool)
    .await
    .expect("inspect capability-role MAINTAIN ACL rows");
    assert_eq!(
        capability_maintain, 0,
        "capability roles never receive MAINTAIN"
    );

    apply_0004(&pool, &schema).await;
    assert_exact_fleet_acl_inventory(&pool, &schema).await;

    drop_schema(&pool, &schema).await;
    drop_capability_roles(&pool).await;
}

fn assert_rejected(error: String, expected: &str) {
    assert!(
        error.contains(expected),
        "expected safe migration rejection {expected:?}, got {error:?}"
    );
}

async fn assert_exact_fleet_acl_inventory(pool: &PgPool, schema: &str) {
    let fleet_relations: String = sqlx::query_scalar(
        "SELECT COALESCE(string_agg(c.relname, ',' ORDER BY c.relname), '') \
         FROM pg_catalog.pg_class c \
         WHERE c.relnamespace = pg_catalog.to_regnamespace($1) \
           AND c.relkind IN ('r', 'S') \
           AND c.relname IN ('runner_process_instances', 'runner_sessions', \
                            'runner_capacity_current', 'runner_poll_receipts', 'jobs', 'job_attempts')",
    )
    .bind(schema)
    .fetch_one(pool)
    .await
    .expect("enumerate fleet tables and sequences");
    assert_eq!(
        fleet_relations,
        "job_attempts,jobs,runner_capacity_current,runner_poll_receipts,runner_process_instances,runner_sessions"
    );

    let unexpected_fleet_relations: i64 = sqlx::query_scalar(
        "SELECT count(*)::BIGINT FROM pg_catalog.pg_class c \
         WHERE c.relnamespace = pg_catalog.to_regnamespace($1) \
           AND c.relkind IN ('r', 'S') \
           AND c.relname IN ('runner_process_instances', 'runner_sessions', \
                            'runner_capacity_current', 'runner_poll_receipts', 'jobs', 'job_attempts') \
           AND (c.relowner <> (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = 'cp_control_plane_owner') \
                OR EXISTS (SELECT 1 FROM pg_catalog.aclexplode(COALESCE(c.relacl, pg_catalog.acldefault('r', c.relowner))) a \
                           WHERE a.grantee = 0) \
                OR pg_catalog.has_table_privilege('cp_server_runtime', c.oid, 'SELECT') \
                OR pg_catalog.has_table_privilege('cp_server_runtime', c.oid, 'INSERT') \
                OR pg_catalog.has_table_privilege('cp_server_runtime', c.oid, 'UPDATE') \
                OR pg_catalog.has_table_privilege('cp_server_runtime', c.oid, 'DELETE') \
                OR pg_catalog.has_table_privilege('cp_server_runtime', c.oid, 'TRUNCATE') \
                OR pg_catalog.has_table_privilege('cp_server_runtime', c.oid, 'REFERENCES') \
                OR pg_catalog.has_table_privilege('cp_server_runtime', c.oid, 'TRIGGER'))",
    )
    .bind(schema)
    .fetch_one(pool)
    .await
    .expect("inspect fleet relation ownership and ACLs");
    assert_eq!(unexpected_fleet_relations, 0);

    let fleet_functions: String = sqlx::query_scalar(
        "SELECT COALESCE(string_agg(p.proname || '(' || pg_catalog.oidvectortypes(p.proargtypes) || ')', ',' ORDER BY p.proname, p.oid), '') \
         FROM pg_catalog.pg_proc p \
        WHERE p.pronamespace = pg_catalog.to_regnamespace($1) \
           AND p.proname IN ('cp_fleet_poll', 'cp_fleet_maintain', \
                             'cp_guard_job_attempt_generation', 'cp_guard_process_generation_range', \
                             'cp_guard_runner_session_generation', 'cp_takeover_eligible')",
    )
    .bind(schema)
    .fetch_one(pool)
    .await
    .expect("enumerate fleet functions");
    assert_eq!(
        fleet_functions,
        "cp_fleet_maintain(integer, integer, bigint, integer),cp_fleet_poll(bytea, bytea, jsonb, integer, integer, bigint),cp_guard_job_attempt_generation(),cp_guard_process_generation_range(),cp_guard_runner_session_generation(),cp_takeover_eligible(timestamp with time zone, timestamp with time zone)"
    );

    for (signature, runtime_execute) in [
        (
            "cp_fleet_poll(bytea,bytea,jsonb,integer,integer,bigint)",
            true,
        ),
        ("cp_fleet_maintain(integer,integer,bigint,integer)", true),
        ("cp_guard_job_attempt_generation()", false),
        ("cp_guard_process_generation_range()", false),
        ("cp_guard_runner_session_generation()", false),
        (
            "cp_takeover_eligible(timestamp with time zone,timestamp with time zone)",
            false,
        ),
    ] {
        let safe: bool = sqlx::query_scalar(
            "SELECT p.proowner = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = 'cp_control_plane_owner') \
             AND p.prosecdef \
             AND pg_catalog.pg_get_functiondef(p.oid) LIKE '%SET search_path TO ''pg_catalog''%' \
             AND NOT EXISTS (SELECT 1 FROM pg_catalog.aclexplode(COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))) a WHERE a.grantee = 0) \
             AND pg_catalog.has_function_privilege('cp_server_runtime', p.oid, 'EXECUTE') = $3 \
             FROM pg_catalog.pg_proc p \
             WHERE p.oid = pg_catalog.to_regprocedure(pg_catalog.format('%I.%s', $1, $2))",
        )
        .bind(schema)
        .bind(signature)
        .bind(runtime_execute)
        .fetch_one(pool)
        .await
        .expect("inspect fleet function ownership and ACL");
        assert!(
            safe,
            "fleet function {signature} has exactly its intended ACL"
        );
    }

    let capability_drift: i64 = sqlx::query_scalar(
        "SELECT count(*)::BIGINT \
         FROM pg_catalog.pg_auth_members m \
         JOIN pg_catalog.pg_roles r ON r.oid = m.member \
         WHERE r.rolname IN ('cp_server_runtime', 'cp_control_plane_owner')",
    )
    .fetch_one(pool)
    .await
    .expect("inspect incoming capability memberships");
    assert_eq!(capability_drift, 0);

    let default_acl_drift: i64 = sqlx::query_scalar(
        "SELECT count(*)::BIGINT FROM pg_catalog.pg_default_acl d \
         CROSS JOIN LATERAL pg_catalog.aclexplode(d.defaclacl) a \
         WHERE d.defaclnamespace IN (0, pg_catalog.to_regnamespace($1)) \
           AND d.defaclobjtype IN ('r', 'f') \
           AND (d.defaclrole IN (SELECT oid FROM pg_catalog.pg_roles WHERE rolname IN ('cp_server_runtime', 'cp_control_plane_owner')) \
                OR a.grantee IN (SELECT oid FROM pg_catalog.pg_roles WHERE rolname IN ('cp_server_runtime', 'cp_control_plane_owner')))",
    )
    .bind(schema)
    .fetch_one(pool)
    .await
    .expect("inspect capability default ACL drift");
    assert_eq!(default_acl_drift, 0);

    let schema_safe: bool = sqlx::query_scalar(
        "SELECT pg_catalog.has_schema_privilege('cp_server_runtime', n.oid, 'USAGE') \
             AND NOT pg_catalog.has_schema_privilege('cp_server_runtime', n.oid, 'CREATE') \
             AND NOT pg_catalog.has_schema_privilege('cp_control_plane_owner', n.oid, 'CREATE') \
             AND NOT EXISTS (SELECT 1 FROM pg_catalog.aclexplode(n.nspacl) a WHERE a.grantee = 0 AND a.privilege_type = 'CREATE') \
         FROM pg_catalog.pg_namespace n WHERE n.oid = pg_catalog.to_regnamespace($1)",
    )
    .bind(schema)
    .fetch_one(pool)
    .await
    .expect("inspect fleet schema ACL");
    assert!(schema_safe);
}

async fn seed_representative_0003_data(pool: &PgPool, schema: &str) {
    raw(
        pool,
        format!(
            "SET search_path TO \"{schema}\"; \
             INSERT INTO tenants (tenant_id, state, created_at, disabled_at) VALUES ('tenant-upgrade', 'active', 1, NULL); \
             INSERT INTO runners (runner_id, tenant_id, state, created_at, updated_at, revoked_at) \
             VALUES ('runner-upgrade', 'tenant-upgrade', 'active', 1, 1, NULL); \
             INSERT INTO runner_certificates (certificate_sha256, runner_id, tenant_id, state, created_at, revoked_at) \
             VALUES (pg_catalog.decode(pg_catalog.repeat('aa', 32), 'hex'), 'runner-upgrade', 'tenant-upgrade', 'active', 1, NULL); \
             INSERT INTO spent_attestation_nonces (nonce_sha256, expires_at, claimed_at) \
             VALUES (pg_catalog.decode(pg_catalog.repeat('bb', 32), 'hex'), 20, 10)"
        ),
    )
    .await
    .expect("seed representative 0003 authorization data");
}

async fn assert_no_fleet_objects(pool: &PgPool, schema: &str) {
    let fleet_objects: i64 = sqlx::query_scalar(
        "SELECT ( \
             SELECT count(*) FROM pg_catalog.pg_class c \
             WHERE c.relnamespace = pg_catalog.to_regnamespace($1) \
               AND c.relname IN ('runner_process_instances', 'runner_sessions', \
                                 'runner_capacity_current', 'runner_poll_receipts', 'jobs', 'job_attempts') \
           ) + ( \
             SELECT count(*) FROM pg_catalog.pg_proc p \
             WHERE p.pronamespace = pg_catalog.to_regnamespace($1) \
               AND p.proname IN ('cp_fleet_poll', 'cp_fleet_maintain', \
                                 'cp_guard_job_attempt_generation', 'cp_guard_process_generation_range', \
                                 'cp_guard_runner_session_generation', 'cp_takeover_eligible') \
           )",
    )
    .bind(schema)
    .fetch_one(pool)
    .await
    .expect("inspect rollback object boundary");
    assert_eq!(
        fleet_objects, 0,
        "failed migration left fleet objects behind"
    );
}

async fn assert_failed_0004_preserves_0003_baseline(pool: &PgPool, schema: &str) {
    assert_no_fleet_objects(pool, schema).await;
    let runner_constraint: String = sqlx::query_scalar(
        "SELECT pg_catalog.pg_get_constraintdef(c.oid) \
         FROM pg_catalog.pg_constraint c \
         JOIN pg_catalog.pg_class r ON r.oid = c.conrelid \
         WHERE r.relnamespace = pg_catalog.to_regnamespace($1) \
           AND r.relname = 'runners' AND c.conname = 'runners_state_check'",
    )
    .bind(schema)
    .fetch_one(pool)
    .await
    .expect("inspect unchanged 0003 runner constraint");
    assert!(
        !runner_constraint.contains("draining"),
        "failed 0004 must not replace the 0003 runner constraint"
    );
    let owner_schema_create: bool = sqlx::query_scalar(
        "SELECT pg_catalog.has_schema_privilege('cp_control_plane_owner', n.oid, 'CREATE') \
         FROM pg_catalog.pg_namespace n WHERE n.oid = pg_catalog.to_regnamespace($1)",
    )
    .bind(schema)
    .fetch_one(pool)
    .await
    .expect("inspect failed migration schema privilege");
    assert!(
        !owner_schema_create,
        "failed 0004 must not broaden owner CREATE"
    );
}

async fn assert_new_baseline_drift_remains(pool: &PgPool, schema: &str, name: &str, probe: &str) {
    let unchanged: Option<bool> = match name {
        "runtime_direct_schema_usage" => Some(
            sqlx::query_scalar(
                "SELECT EXISTS ( \
                     SELECT 1 FROM pg_catalog.pg_namespace n \
                     CROSS JOIN LATERAL pg_catalog.aclexplode(n.nspacl) a \
                     WHERE n.oid = pg_catalog.to_regnamespace($1) \
                       AND a.grantee = 0 AND a.privilege_type = 'USAGE' \
                       AND NOT a.is_grantable \
                 ) AND NOT EXISTS ( \
                     SELECT 1 FROM pg_catalog.pg_namespace n \
                     CROSS JOIN LATERAL pg_catalog.aclexplode(n.nspacl) a \
                     WHERE n.oid = pg_catalog.to_regnamespace($1) \
                       AND a.grantee = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = 'cp_server_runtime') \
                       AND a.privilege_type = 'USAGE' \
                 )",
            )
            .bind(schema)
            .fetch_one(pool)
            .await
            .expect("inspect retained runtime direct-schema-usage drift"),
        ),
        "owner_direct_schema_usage" => Some(
            sqlx::query_scalar(
                "SELECT EXISTS ( \
                     SELECT 1 FROM pg_catalog.pg_namespace n \
                     CROSS JOIN LATERAL pg_catalog.aclexplode(n.nspacl) a \
                     WHERE n.oid = pg_catalog.to_regnamespace($1) \
                       AND a.grantee = 0 AND a.privilege_type = 'USAGE' \
                       AND NOT a.is_grantable \
                 ) AND NOT EXISTS ( \
                     SELECT 1 FROM pg_catalog.pg_namespace n \
                     CROSS JOIN LATERAL pg_catalog.aclexplode(n.nspacl) a \
                     WHERE n.oid = pg_catalog.to_regnamespace($1) \
                       AND a.grantee = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = 'cp_control_plane_owner') \
                       AND a.privilege_type = 'USAGE' \
                 )",
            )
            .bind(schema)
            .fetch_one(pool)
            .await
            .expect("inspect retained owner direct-schema-usage drift"),
        ),
        "owner_relation_grant_option" => Some(
            sqlx::query_scalar(
                "SELECT EXISTS ( \
                     SELECT 1 FROM pg_catalog.pg_class c \
                     CROSS JOIN LATERAL pg_catalog.aclexplode(c.relacl) a \
                     WHERE c.oid = pg_catalog.to_regclass(pg_catalog.format('%I.tenants', $1)) \
                       AND a.grantee = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = 'cp_control_plane_owner') \
                       AND a.privilege_type = 'SELECT' AND a.is_grantable \
                 )",
            )
            .bind(schema)
            .fetch_one(pool)
            .await
            .expect("inspect retained owner relation grant-option drift"),
        ),
        "ownership" => Some(
            sqlx::query_scalar(
                "SELECT c.relowner = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = $2) \
                 FROM pg_catalog.pg_class c \
                 WHERE c.oid = pg_catalog.to_regclass(pg_catalog.format('%I.runners', $1))",
            )
            .bind(schema)
            .bind(probe)
            .fetch_one(pool)
            .await
            .expect("inspect retained baseline relation-owner drift"),
        ),
        _ => None,
    };
    if let Some(unchanged) = unchanged {
        assert!(
            unchanged,
            "failed 0004 must leave the {name} baseline drift unchanged"
        );
    }
}

#[tokio::test]
#[ignore = "requires TEST_ROLE_PREFLIGHT_DATABASE_URL for a clean disposable PostgreSQL cluster"]
async fn fleet_migration_rejects_every_post_0003_capability_baseline_drift_then_retries() {
    let pool = PgPool::connect(&clean_cluster_url())
        .await
        .expect("connect clean capability-baseline cluster");
    let probe = unique_name("cp_fleet_baseline_probe");
    let database_name: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&pool)
        .await
        .expect("read test database name");

    create_capability_roles(&pool).await;
    raw(&pool, format!("CREATE ROLE \"{probe}\" NOLOGIN SUPERUSER"))
        .await
        .expect("create privileged capability-baseline parent probe");
    let mut accepted_drift_cases = Vec::new();

    let cases = [
        (
            "role_attribute",
            "ALTER ROLE cp_server_runtime LOGIN".to_owned(),
            "ALTER ROLE cp_server_runtime NOLOGIN".to_owned(),
        ),
        (
            "runtime_capability_privileged_parent_membership",
            format!("GRANT \"{probe}\" TO cp_server_runtime"),
            format!("REVOKE \"{probe}\" FROM cp_server_runtime"),
        ),
        (
            "owner_capability_privileged_parent_membership",
            format!("GRANT \"{probe}\" TO cp_control_plane_owner"),
            format!("REVOKE \"{probe}\" FROM cp_control_plane_owner"),
        ),
        (
            "database_privilege",
            format!("GRANT CREATE ON DATABASE \"{database_name}\" TO cp_server_runtime"),
            format!("REVOKE CREATE ON DATABASE \"{database_name}\" FROM cp_server_runtime"),
        ),
    ];

    for (name, drift, cleanup) in cases {
        let schema = unique_name(&format!("cp_fleet_baseline_{name}"));
        create_schema_through_0003(&pool, &schema).await;
        raw(&pool, drift).await.expect("inject capability drift");
        let rejected = apply_0004_result(&pool, &schema).await.is_err();
        if rejected {
            assert_new_baseline_drift_remains(&pool, &schema, name, &probe).await;
            assert_failed_0004_preserves_0003_baseline(&pool, &schema).await;
        } else {
            accepted_drift_cases.push(name);
        }
        raw(&pool, cleanup).await.expect("remove capability drift");
        if rejected {
            apply_0004_result(&pool, &schema)
                .await
                .expect("clean retry after capability drift");
            assert_exact_fleet_acl_inventory(&pool, &schema).await;
        }
        drop_schema(&pool, &schema).await;
    }

    for name in [
        "schema_privilege",
        "runtime_direct_schema_usage",
        "owner_direct_schema_usage",
        "relation_privilege",
        "owner_relation_grant_option",
        "sequence_privilege",
        "function_privilege",
        "ownership",
        "target_default_acl",
        "unknown_named_grantee",
    ] {
        let schema = unique_name(&format!("cp_fleet_baseline_{name}"));
        create_schema_through_0003(&pool, &schema).await;
        let (drift, cleanup) = match name {
            "schema_privilege" => (
                format!("GRANT CREATE ON SCHEMA \"{schema}\" TO cp_server_runtime"),
                format!("REVOKE CREATE ON SCHEMA \"{schema}\" FROM cp_server_runtime"),
            ),
            "runtime_direct_schema_usage" => (
                format!(
                    "GRANT USAGE ON SCHEMA \"{schema}\" TO PUBLIC; \
                     REVOKE USAGE ON SCHEMA \"{schema}\" FROM cp_server_runtime"
                ),
                format!(
                    "GRANT USAGE ON SCHEMA \"{schema}\" TO cp_server_runtime; \
                     REVOKE USAGE ON SCHEMA \"{schema}\" FROM PUBLIC"
                ),
            ),
            "owner_direct_schema_usage" => (
                format!(
                    "GRANT USAGE ON SCHEMA \"{schema}\" TO PUBLIC; \
                     REVOKE USAGE ON SCHEMA \"{schema}\" FROM cp_control_plane_owner"
                ),
                format!(
                    "GRANT USAGE ON SCHEMA \"{schema}\" TO cp_control_plane_owner; \
                     REVOKE USAGE ON SCHEMA \"{schema}\" FROM PUBLIC"
                ),
            ),
            "relation_privilege" => (
                format!("GRANT UPDATE ON \"{schema}\".tenants TO cp_server_runtime"),
                format!("REVOKE UPDATE ON \"{schema}\".tenants FROM cp_server_runtime"),
            ),
            "owner_relation_grant_option" => (
                format!(
                    "GRANT SELECT ON \"{schema}\".tenants \
                     TO cp_control_plane_owner WITH GRANT OPTION"
                ),
                format!(
                    "REVOKE GRANT OPTION FOR SELECT ON \"{schema}\".tenants \
                     FROM cp_control_plane_owner"
                ),
            ),
            "sequence_privilege" => (
                format!(
                    "CREATE SEQUENCE \"{schema}\".baseline_sequence; \
                     GRANT USAGE ON SEQUENCE \"{schema}\".baseline_sequence TO cp_server_runtime"
                ),
                format!(
                    "REVOKE USAGE ON SEQUENCE \"{schema}\".baseline_sequence FROM cp_server_runtime; \
                     DROP SEQUENCE \"{schema}\".baseline_sequence"
                ),
            ),
            "function_privilege" => (
                format!(
                    "CREATE FUNCTION \"{schema}\".baseline_probe() RETURNS INTEGER LANGUAGE sql AS 'SELECT 1'; \
                     REVOKE ALL ON FUNCTION \"{schema}\".baseline_probe() FROM PUBLIC; \
                     GRANT EXECUTE ON FUNCTION \"{schema}\".baseline_probe() TO cp_server_runtime"
                ),
                format!("DROP FUNCTION \"{schema}\".baseline_probe()"),
            ),
            "ownership" => (
                format!("ALTER TABLE \"{schema}\".runners OWNER TO \"{probe}\""),
                format!(
                    "ALTER TABLE \"{schema}\".runners OWNER TO CURRENT_USER; \
                     REVOKE ALL ON \"{schema}\".runners FROM cp_control_plane_owner; \
                     GRANT SELECT, UPDATE ON \"{schema}\".runners TO cp_control_plane_owner"
                ),
            ),
            "target_default_acl" => (
                format!(
                    "ALTER DEFAULT PRIVILEGES IN SCHEMA \"{schema}\" \
                     GRANT SELECT ON TABLES TO \"{probe}\""
                ),
                format!(
                    "ALTER DEFAULT PRIVILEGES IN SCHEMA \"{schema}\" \
                     REVOKE SELECT ON TABLES FROM \"{probe}\""
                ),
            ),
            "unknown_named_grantee" => (
                format!("GRANT SELECT ON \"{schema}\".tenants TO \"{probe}\""),
                format!("REVOKE SELECT ON \"{schema}\".tenants FROM \"{probe}\""),
            ),
            _ => unreachable!("fixed capability baseline case"),
        };
        raw(&pool, drift).await.expect("inject target-schema drift");
        let rejected = apply_0004_result(&pool, &schema).await.is_err();
        if rejected {
            assert_new_baseline_drift_remains(&pool, &schema, name, &probe).await;
            assert_failed_0004_preserves_0003_baseline(&pool, &schema).await;
        } else {
            accepted_drift_cases.push(name);
        }
        raw(&pool, cleanup)
            .await
            .expect("remove target-schema drift");
        if rejected {
            apply_0004_result(&pool, &schema)
                .await
                .expect("clean retry after target-schema drift");
            assert_exact_fleet_acl_inventory(&pool, &schema).await;
        }
        drop_schema(&pool, &schema).await;
    }
    let global_schema = unique_name("cp_fleet_baseline_global_default");
    create_schema_through_0003(&pool, &global_schema).await;
    raw(
        &pool,
        format!(
            "ALTER DEFAULT PRIVILEGES FOR ROLE cp_server_runtime \
             GRANT SELECT ON TABLES TO \"{probe}\""
        ),
    )
    .await
    .expect("inject global default ACL drift");
    let global_rejected = apply_0004_result(&pool, &global_schema).await.is_err();
    if global_rejected {
        assert_failed_0004_preserves_0003_baseline(&pool, &global_schema).await;
    } else {
        accepted_drift_cases.push("global_default_acl");
    }
    raw(
        &pool,
        format!(
            "ALTER DEFAULT PRIVILEGES FOR ROLE cp_server_runtime \
             REVOKE SELECT ON TABLES FROM \"{probe}\""
        ),
    )
    .await
    .expect("remove global default ACL drift");
    if global_rejected {
        apply_0004(&pool, &global_schema).await;
        assert_exact_fleet_acl_inventory(&pool, &global_schema).await;
    }
    drop_schema(&pool, &global_schema).await;

    raw(&pool, format!("DROP ROLE \"{probe}\""))
        .await
        .expect("remove capability-baseline probe");
    drop_capability_roles(&pool).await;
    assert!(
        accepted_drift_cases.is_empty(),
        "0004 accepted post-0003 capability baseline drift: {accepted_drift_cases:?}"
    );
}

/// The documented login topology makes each login a child of its capability
/// role.  That direction must remain compatible with the 0003 baseline.
#[tokio::test]
#[ignore = "requires TEST_ROLE_PREFLIGHT_DATABASE_URL for a clean disposable PostgreSQL cluster"]
async fn fleet_migration_permits_documented_capability_login_memberships() {
    let pool = PgPool::connect(&clean_cluster_url())
        .await
        .expect("connect clean documented-membership cluster");
    let migration_login = unique_name("cp_fleet_migration_login");
    let serving_login = unique_name("cp_fleet_serving_login");
    let schema = unique_name("cp_fleet_documented_membership");

    create_capability_roles(&pool).await;
    raw(
        &pool,
        format!(
            "CREATE ROLE \"{migration_login}\" LOGIN NOINHERIT; \
             CREATE ROLE \"{serving_login}\" LOGIN NOINHERIT; \
             GRANT cp_control_plane_owner TO \"{migration_login}\"; \
             GRANT cp_server_runtime TO \"{serving_login}\""
        ),
    )
    .await
    .expect("create documented capability-role login children");
    create_schema_through_0003(&pool, &schema).await;

    let migration_result = apply_0004_result(&pool, &schema).await;

    drop_schema(&pool, &schema).await;
    raw(
        &pool,
        format!("DROP ROLE \"{migration_login}\"; DROP ROLE \"{serving_login}\""),
    )
    .await
    .expect("remove documented capability-role login children");
    drop_capability_roles(&pool).await;

    migration_result.expect("0004 must permit documented capability-role login membership");
}

/// Runs all capability-role collision cases in one clean cluster. It is
/// intentionally ignored in normal suites because its role/default-ACL setup
/// is cluster-global; CI invokes it with a dedicated disposable URL.
#[tokio::test]
#[ignore = "requires TEST_ROLE_PREFLIGHT_DATABASE_URL for a clean disposable PostgreSQL cluster"]
async fn clean_cluster_rejects_unsafe_capability_role_preflight_states() {
    let pool = PgPool::connect(&clean_cluster_url())
        .await
        .expect("connect clean role-preflight cluster");
    let parent = unique_name("cp_role_parent");
    let probe = unique_name("cp_role_probe");
    let schema_membership = unique_name("cp_preflight_membership");
    let schema_database = unique_name("cp_preflight_database");
    let schema_schema_acl = unique_name("cp_preflight_schema_acl");
    let schema_table_acl = unique_name("cp_preflight_table_acl");
    let schema_function_acl = unique_name("cp_preflight_function_acl");
    let schema_ownership = unique_name("cp_preflight_ownership");
    let schema_default_global = unique_name("cp_preflight_default_global");
    let schema_default_local = unique_name("cp_preflight_default_local");
    let schema_public = unique_name("cp_preflight_public");

    create_capability_roles(&pool).await;
    raw(
        &pool,
        format!("CREATE ROLE \"{parent}\" NOLOGIN SUPERUSER; CREATE ROLE \"{probe}\" NOLOGIN"),
    )
    .await
    .expect("create clean collision probes");

    raw(&pool, format!("GRANT \"{parent}\" TO cp_server_runtime"))
        .await
        .unwrap();
    create_schema_with_0001_and_0002(&pool, &schema_membership).await;
    assert_rejected(
        migration_0003_error(&pool, &schema_membership).await,
        "existing capability role has unsafe membership",
    );
    raw(&pool, format!("REVOKE \"{parent}\" FROM cp_server_runtime"))
        .await
        .unwrap();
    drop_schema(&pool, &schema_membership).await;

    let database_name: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&pool)
        .await
        .unwrap();
    raw(
        &pool,
        format!("GRANT CONNECT ON DATABASE \"{database_name}\" TO cp_server_runtime"),
    )
    .await
    .unwrap();
    create_schema_with_0001_and_0002(&pool, &schema_database).await;
    assert_rejected(
        migration_0003_error(&pool, &schema_database).await,
        "existing capability role has unsafe direct privilege or ownership",
    );
    raw(
        &pool,
        format!("REVOKE CONNECT ON DATABASE \"{database_name}\" FROM cp_server_runtime"),
    )
    .await
    .unwrap();
    drop_schema(&pool, &schema_database).await;

    // Each remaining direct predicate gets a separate application schema and
    // a separate migration attempt. This keeps a future preflight regression
    // from being masked by an earlier unsafe predicate.
    create_schema_with_0001_and_0002(&pool, &schema_schema_acl).await;
    raw(
        &pool,
        format!("GRANT USAGE ON SCHEMA \"{schema_schema_acl}\" TO cp_server_runtime"),
    )
    .await
    .unwrap();
    assert_rejected(
        migration_0003_error(&pool, &schema_schema_acl).await,
        "existing capability role has unsafe direct privilege or ownership",
    );
    drop_schema(&pool, &schema_schema_acl).await;

    create_schema_with_0001_and_0002(&pool, &schema_table_acl).await;
    raw(
        &pool,
        format!("GRANT SELECT ON \"{schema_table_acl}\".tenants TO cp_server_runtime"),
    )
    .await
    .unwrap();
    assert_rejected(
        migration_0003_error(&pool, &schema_table_acl).await,
        "existing capability role has unsafe direct privilege or ownership",
    );
    drop_schema(&pool, &schema_table_acl).await;

    create_schema_with_0001_and_0002(&pool, &schema_function_acl).await;
    raw(
        &pool,
        format!(
            "CREATE FUNCTION \"{schema_function_acl}\".preflight_probe() RETURNS INTEGER \
             LANGUAGE sql AS 'SELECT 1'; \
             REVOKE ALL ON FUNCTION \"{schema_function_acl}\".preflight_probe() FROM PUBLIC; \
             GRANT EXECUTE ON FUNCTION \"{schema_function_acl}\".preflight_probe() TO cp_server_runtime"
        ),
    )
    .await
    .unwrap();
    assert_rejected(
        migration_0003_error(&pool, &schema_function_acl).await,
        "existing capability role has unsafe direct privilege or ownership",
    );
    drop_schema(&pool, &schema_function_acl).await;

    create_schema_with_0001_and_0002(&pool, &schema_ownership).await;
    raw(
        &pool,
        format!("ALTER TABLE \"{schema_ownership}\".runners OWNER TO cp_control_plane_owner"),
    )
    .await
    .unwrap();
    assert_rejected(
        migration_0003_error(&pool, &schema_ownership).await,
        "existing capability role has unsafe direct privilege or ownership",
    );
    drop_schema(&pool, &schema_ownership).await;

    raw(
        &pool,
        format!("ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO \"{probe}\""),
    )
    .await
    .unwrap();
    create_schema_with_0001_and_0002(&pool, &schema_default_global).await;
    assert_rejected(
        migration_0003_error(&pool, &schema_default_global).await,
        "snapshot recorder has unsafe execute privilege",
    );
    raw(
        &pool,
        format!("ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM \"{probe}\""),
    )
    .await
    .unwrap();
    drop_schema(&pool, &schema_default_global).await;

    create_schema_with_0001_and_0002(&pool, &schema_default_local).await;
    raw(
        &pool,
        format!(
            "ALTER DEFAULT PRIVILEGES IN SCHEMA \"{schema_default_local}\" \
             GRANT EXECUTE ON FUNCTIONS TO \"{probe}\""
        ),
    )
    .await
    .unwrap();
    assert_rejected(
        migration_0003_error(&pool, &schema_default_local).await,
        "snapshot recorder has unsafe execute privilege",
    );
    raw(
        &pool,
        format!(
            "ALTER DEFAULT PRIVILEGES IN SCHEMA \"{schema_default_local}\" \
             REVOKE EXECUTE ON FUNCTIONS FROM \"{probe}\""
        ),
    )
    .await
    .unwrap();
    drop_schema(&pool, &schema_default_local).await;

    create_schema_with_0001_and_0002(&pool, &schema_public).await;
    raw(
        &pool,
        format!("GRANT CREATE ON SCHEMA \"{schema_public}\" TO PUBLIC"),
    )
    .await
    .unwrap();
    assert_rejected(
        migration_0003_error(&pool, &schema_public).await,
        "application schema permits unsafe PUBLIC CREATE",
    );
    drop_schema(&pool, &schema_public).await;
    raw(
        &pool,
        format!("DROP ROLE \"{parent}\"; DROP ROLE \"{probe}\""),
    )
    .await
    .expect("remove clean collision probes");
    drop_capability_roles(&pool).await;
}

#[tokio::test]
#[ignore = "requires TEST_ROLE_PREFLIGHT_DATABASE_URL for a clean disposable PostgreSQL cluster"]
async fn clean_cluster_rejects_global_capability_role_default_acl() {
    let pool = PgPool::connect(&clean_cluster_url())
        .await
        .expect("connect clean role-preflight cluster");
    let probe = unique_name("cp_global_default_probe");

    create_capability_roles(&pool).await;
    raw(&pool, format!("CREATE ROLE \"{probe}\" NOLOGIN"))
        .await
        .expect("create probe role");
    for capability_role in ["cp_server_runtime", "cp_control_plane_owner"] {
        let schema = unique_name("cp_global_default_schema");
        raw(
            &pool,
            format!(
                "ALTER DEFAULT PRIVILEGES FOR ROLE {capability_role} \
                 GRANT EXECUTE ON FUNCTIONS TO \"{probe}\""
            ),
        )
        .await
        .expect("create global capability-role default ACL");
        create_schema_with_0001_and_0002(&pool, &schema).await;

        assert_rejected(
            migration_0003_error(&pool, &schema).await,
            "existing capability role has unsafe direct privilege or ownership",
        );

        raw(
            &pool,
            format!(
                "ALTER DEFAULT PRIVILEGES FOR ROLE {capability_role} \
                 REVOKE EXECUTE ON FUNCTIONS FROM \"{probe}\""
            ),
        )
        .await
        .expect("remove global capability-role default ACL");
        drop_schema(&pool, &schema).await;
    }
    raw(&pool, format!("DROP ROLE \"{probe}\""))
        .await
        .expect("remove global default probe");
    drop_capability_roles(&pool).await;
}

#[tokio::test]
#[ignore = "requires TEST_ROLE_PREFLIGHT_DATABASE_URL for a clean disposable PostgreSQL cluster"]
async fn clean_cluster_rejects_target_schema_capability_role_default_acl() {
    let pool = PgPool::connect(&clean_cluster_url())
        .await
        .expect("connect clean role-preflight cluster");
    let probe = unique_name("cp_schema_default_probe");

    create_capability_roles(&pool).await;
    raw(&pool, format!("CREATE ROLE \"{probe}\" NOLOGIN"))
        .await
        .expect("create probe role");
    for capability_role in ["cp_server_runtime", "cp_control_plane_owner"] {
        let schema = unique_name("cp_schema_default_schema");
        create_schema_with_0001_and_0002(&pool, &schema).await;
        raw(
            &pool,
            format!(
                "ALTER DEFAULT PRIVILEGES FOR ROLE {capability_role} IN SCHEMA \"{schema}\" \
                 GRANT EXECUTE ON FUNCTIONS TO \"{probe}\""
            ),
        )
        .await
        .expect("create target-schema capability-role default ACL");

        assert_rejected(
            migration_0003_error(&pool, &schema).await,
            "existing capability role has unsafe direct privilege or ownership",
        );

        raw(
            &pool,
            format!(
                "ALTER DEFAULT PRIVILEGES FOR ROLE {capability_role} IN SCHEMA \"{schema}\" \
                 REVOKE EXECUTE ON FUNCTIONS FROM \"{probe}\""
            ),
        )
        .await
        .expect("remove target-schema capability-role default ACL");
        drop_schema(&pool, &schema).await;
    }
    raw(&pool, format!("DROP ROLE \"{probe}\""))
        .await
        .expect("remove target-schema default probe");
    drop_capability_roles(&pool).await;
}

#[tokio::test]
#[ignore = "requires TEST_ROLE_PREFLIGHT_DATABASE_URL for a clean disposable PostgreSQL cluster"]
async fn clean_cluster_checks_the_exact_recorder_overload_for_unsafe_acl() {
    let pool = PgPool::connect(&clean_cluster_url())
        .await
        .expect("connect clean role-preflight cluster");
    let probe = unique_name("cp_overload_probe");
    let schema = unique_name("cp_overload_schema");

    create_capability_roles(&pool).await;
    raw(&pool, format!("CREATE ROLE \"{probe}\" NOLOGIN"))
        .await
        .expect("create probe role");
    create_schema_with_0001_and_0002(&pool, &schema).await;
    raw(
        &pool,
        format!(
            "CREATE FUNCTION \"{schema}\".cp_record_snapshot_binding(INTEGER) \
             RETURNS TEXT LANGUAGE sql AS 'SELECT ''overload'''; \
             REVOKE ALL ON FUNCTION \"{schema}\".cp_record_snapshot_binding(INTEGER) FROM PUBLIC; \
             ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO \"{probe}\""
        ),
    )
    .await
    .expect("create safe overload and unsafe default for the real recorder");

    let name_only_oid: i32 = sqlx::query_scalar(
        "SELECT p.oid::INTEGER FROM pg_catalog.pg_proc p \
         WHERE p.pronamespace = pg_catalog.to_regnamespace($1) \
           AND p.proname = 'cp_record_snapshot_binding'",
    )
    .bind(&schema)
    .fetch_one(&pool)
    .await
    .expect("old name-only lookup finds the pre-existing overload");
    let overload_oid: i32 = sqlx::query_scalar(
        "SELECT p.oid::INTEGER FROM pg_catalog.pg_proc p \
         WHERE p.oid = pg_catalog.to_regprocedure( \
           pg_catalog.format('%I.cp_record_snapshot_binding(integer)', $1) \
         )",
    )
    .bind(&schema)
    .fetch_one(&pool)
    .await
    .expect("resolve overload OID");
    assert_eq!(
        name_only_oid, overload_oid,
        "fixture must exercise name-only lookup"
    );

    assert_rejected(
        migration_0003_error(&pool, &schema).await,
        "snapshot recorder has unsafe execute privilege",
    );

    raw(
        &pool,
        format!(
            "ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM \"{probe}\"; \
             DROP SCHEMA \"{schema}\" CASCADE; DROP ROLE \"{probe}\""
        ),
    )
    .await
    .expect("remove overload fixture");
    drop_capability_roles(&pool).await;
}

/// Migration 0004 must extend the established capability roles in place and
/// expose only its two fixed security-definer entry points to the runtime.
#[tokio::test]
#[ignore = "requires TEST_ROLE_PREFLIGHT_DATABASE_URL for a clean disposable PostgreSQL cluster"]
async fn clean_cluster_fleet_migration_keeps_the_exact_capability_footprint() {
    let pool = PgPool::connect(&clean_cluster_url())
        .await
        .expect("connect clean fleet preflight cluster");
    let schema = unique_name("cp_fleet_preflight");

    create_capability_roles(&pool).await;
    create_schema_through_0003(&pool, &schema).await;
    apply_0004(&pool, &schema).await;

    let role_count: i64 = sqlx::query_scalar(
        "SELECT count(*)::BIGINT FROM pg_catalog.pg_roles \
         WHERE rolname IN ('cp_server_runtime', 'cp_control_plane_owner')",
    )
    .fetch_one(&pool)
    .await
    .expect("inspect capability roles");
    assert_eq!(
        role_count, 2,
        "0004 reuses rather than creates capability roles"
    );

    let runner_constraint: String = sqlx::query_scalar(
        "SELECT pg_catalog.pg_get_constraintdef(c.oid) \
         FROM pg_catalog.pg_constraint c \
         JOIN pg_catalog.pg_class r ON r.oid = c.conrelid \
         WHERE r.relnamespace = pg_catalog.to_regnamespace($1) \
           AND r.relname = 'runners' AND c.conname = 'runners_state_check'",
    )
    .bind(&schema)
    .fetch_one(&pool)
    .await
    .expect("runner state constraint");
    assert!(runner_constraint.contains("draining"));
    assert!(runner_constraint.contains("suspended"));
    assert!(runner_constraint.contains("revoked"));

    for signature in [
        "cp_fleet_poll(bytea,bytea,jsonb,integer,integer,bigint)",
        "cp_fleet_maintain(integer,integer,bigint,integer)",
    ] {
        let function_oid: i32 = sqlx::query_scalar(
            "SELECT p.oid::INTEGER FROM pg_catalog.pg_proc p \
             WHERE p.oid = pg_catalog.to_regprocedure( \
                 pg_catalog.format('%I.%s', $1, $2) \
             )",
        )
        .bind(&schema)
        .bind(signature)
        .fetch_one(&pool)
        .await
        .expect("resolve exact fleet function signature");
        let safe: bool = sqlx::query_scalar(
            "SELECT p.proowner = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = 'cp_control_plane_owner') \
             AND pg_catalog.has_function_privilege('cp_server_runtime', p.oid, 'EXECUTE') \
             AND NOT EXISTS ( \
                 SELECT 1 FROM pg_catalog.aclexplode( \
                     COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner)) \
                 ) privilege WHERE privilege.grantee = 0 AND privilege.privilege_type = 'EXECUTE' \
             ) AND p.prosecdef \
             AND pg_catalog.pg_get_functiondef(p.oid) LIKE '%SET search_path TO ''pg_catalog''%' \
             FROM pg_catalog.pg_proc p WHERE p.oid = $1",
        )
        .bind(function_oid)
        .fetch_one(&pool)
        .await
        .expect("inspect exact fleet function ACL");
        assert!(safe, "fleet signature {signature} has its fixed safe ACL");
    }

    let runtime_direct_fleet_access: i64 = sqlx::query_scalar(
        "SELECT count(*)::BIGINT \
         FROM pg_catalog.pg_class c \
         WHERE c.relnamespace = pg_catalog.to_regnamespace($1) \
           AND c.relname IN ('runner_process_instances', 'runner_sessions', \
                            'runner_capacity_current', 'runner_poll_receipts', 'jobs', 'job_attempts') \
           AND (EXISTS ( \
                    SELECT 1 FROM pg_catalog.aclexplode( \
                        COALESCE(c.relacl, pg_catalog.acldefault('r', c.relowner)) \
                    ) privilege WHERE privilege.grantee = 0 \
                ) OR pg_catalog.has_table_privilege('cp_server_runtime', c.oid, 'SELECT,INSERT,UPDATE,DELETE'))",
    )
    .bind(&schema)
    .fetch_one(&pool)
    .await
    .expect("inspect direct fleet relation privileges");
    assert_eq!(runtime_direct_fleet_access, 0);

    let owner_schema_create: bool = sqlx::query_scalar(
        "SELECT pg_catalog.has_schema_privilege('cp_control_plane_owner', n.oid, 'CREATE') \
         FROM pg_catalog.pg_namespace n WHERE n.oid = pg_catalog.to_regnamespace($1)",
    )
    .bind(&schema)
    .fetch_one(&pool)
    .await
    .expect("inspect temporary owner schema privilege");
    assert!(
        !owner_schema_create,
        "0004 revokes temporary owner CREATE before commit"
    );
    assert_exact_fleet_acl_inventory(&pool, &schema).await;

    drop_schema(&pool, &schema).await;
    drop_capability_roles(&pool).await;
}

#[tokio::test]
#[ignore = "requires TEST_ROLE_PREFLIGHT_DATABASE_URL for a clean disposable PostgreSQL cluster"]
async fn fleet_migration_rehearses_upgrade_from_0003_without_losing_authorization_data() {
    let pool = PgPool::connect(&clean_cluster_url())
        .await
        .expect("connect clean upgrade-rehearsal cluster");
    let schema = unique_name("cp_fleet_upgrade");

    create_capability_roles(&pool).await;
    create_schema_through_0003(&pool, &schema).await;
    seed_representative_0003_data(&pool, &schema).await;
    apply_0004(&pool, &schema).await;

    let surviving_rows: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM tenants WHERE tenant_id = 'tenant-upgrade') \
              + (SELECT count(*) FROM runners WHERE runner_id = 'runner-upgrade' AND tenant_id = 'tenant-upgrade') \
              + (SELECT count(*) FROM runner_certificates WHERE tenant_id = 'tenant-upgrade') \
              + (SELECT count(*) FROM spent_attestation_nonces WHERE nonce_sha256 = pg_catalog.decode(pg_catalog.repeat('bb', 32), 'hex'))",
    )
    .fetch_one(&pool)
    .await
    .expect("inspect pre-fleet authorization rows");
    assert_eq!(
        surviving_rows, 4,
        "0004 must preserve representative 0003 data"
    );

    raw(
        &pool,
        format!(
            "SET search_path TO \"{schema}\"; SET ROLE cp_server_runtime; \
             SELECT cp_fleet_maintain(1, 1, 600, 1); RESET ROLE"
        ),
    )
    .await
    .expect("runtime role executes the new maintenance signature after upgrade");
    assert_exact_fleet_acl_inventory(&pool, &schema).await;

    drop_schema(&pool, &schema).await;
    drop_capability_roles(&pool).await;
}

#[tokio::test]
#[ignore = "requires TEST_ROLE_PREFLIGHT_DATABASE_URL for a clean disposable PostgreSQL cluster"]
async fn fleet_migration_accepts_the_0003_compatible_public_usage_schema_acl() {
    let pool = PgPool::connect(&clean_cluster_url())
        .await
        .expect("connect clean public-usage baseline cluster");
    let schema = unique_name("cp_fleet_public_usage");

    create_capability_roles(&pool).await;
    create_schema_through_0003(&pool, &schema).await;
    raw(
        &pool,
        format!("GRANT USAGE ON SCHEMA \"{schema}\" TO PUBLIC"),
    )
    .await
    .expect("add the standard non-CREATE public schema usage privilege");

    apply_0004(&pool, &schema).await;
    assert_exact_fleet_acl_inventory(&pool, &schema).await;

    drop_schema(&pool, &schema).await;
    drop_capability_roles(&pool).await;
}

#[tokio::test]
#[ignore = "requires TEST_ROLE_PREFLIGHT_DATABASE_URL for a clean disposable PostgreSQL cluster"]
async fn fleet_migration_rejects_role_object_and_default_acl_collisions_without_drift() {
    let pool = PgPool::connect(&clean_cluster_url())
        .await
        .expect("connect clean collision-preflight cluster");
    let wrong_kind_schema = unique_name("cp_fleet_wrong_kind");
    let membership_schema = unique_name("cp_fleet_membership");
    let object_schema = unique_name("cp_fleet_object");
    let default_acl_schema = unique_name("cp_fleet_default_acl");
    let parent = unique_name("cp_fleet_parent");
    let probe = unique_name("cp_fleet_probe");

    create_capability_roles(&pool).await;

    create_schema_through_0003(&pool, &wrong_kind_schema).await;
    raw(&pool, "ALTER ROLE cp_server_runtime LOGIN".to_owned())
        .await
        .expect("make runtime role unsafe");
    assert_rejected(
        apply_0004_result(&pool, &wrong_kind_schema)
            .await
            .expect_err("wrong-kind runtime role must reject 0004")
            .to_string(),
        "fleet migration requires exact 0003 capability baseline",
    );
    assert_no_fleet_objects(&pool, &wrong_kind_schema).await;
    raw(&pool, "ALTER ROLE cp_server_runtime NOLOGIN".to_owned())
        .await
        .expect("restore runtime role kind");

    create_schema_through_0003(&pool, &membership_schema).await;
    raw(
        &pool,
        format!("CREATE ROLE \"{parent}\" NOLOGIN; GRANT \"{parent}\" TO cp_server_runtime"),
    )
    .await
    .expect("create unsafe runtime membership after 0003");
    assert_rejected(
        apply_0004_result(&pool, &membership_schema)
            .await
            .expect_err("incoming capability membership must reject 0004")
            .to_string(),
        "fleet migration requires exact 0003 capability baseline",
    );
    assert_no_fleet_objects(&pool, &membership_schema).await;
    raw(
        &pool,
        format!("REVOKE \"{parent}\" FROM cp_server_runtime; DROP ROLE \"{parent}\""),
    )
    .await
    .expect("remove unsafe runtime membership");

    create_schema_through_0003(&pool, &object_schema).await;
    raw(
        &pool,
        format!("CREATE TABLE \"{object_schema}\".jobs (collision INTEGER)"),
    )
    .await
    .expect("create fleet object collision");
    assert_rejected(
        apply_0004_result(&pool, &object_schema)
            .await
            .expect_err("pre-existing fleet object must reject 0004")
            .to_string(),
        "fleet migration target already contains fleet objects",
    );
    let collision_functions: i64 = sqlx::query_scalar(
        "SELECT count(*)::BIGINT FROM pg_catalog.pg_proc p \
         WHERE p.pronamespace = pg_catalog.to_regnamespace($1) \
           AND p.proname IN ('cp_fleet_poll', 'cp_fleet_maintain', \
                             'cp_guard_job_attempt_generation', 'cp_guard_process_generation_range', \
                             'cp_guard_runner_session_generation', 'cp_takeover_eligible')",
    )
    .bind(&object_schema)
    .fetch_one(&pool)
    .await
    .expect("inspect fleet object-collision rollback");
    assert_eq!(
        collision_functions, 0,
        "collision must not create fleet functions"
    );

    raw(&pool, format!("CREATE ROLE \"{probe}\" NOLOGIN"))
        .await
        .expect("create default ACL probe");
    create_schema_through_0003(&pool, &default_acl_schema).await;
    raw(
        &pool,
        format!(
            "ALTER DEFAULT PRIVILEGES IN SCHEMA \"{default_acl_schema}\" \
             GRANT SELECT ON TABLES TO \"{probe}\""
        ),
    )
    .await
    .expect("create unsafe table default ACL");
    assert_rejected(
        apply_0004_result(&pool, &default_acl_schema)
            .await
            .expect_err("unsafe incoming default ACL must reject 0004")
            .to_string(),
        "fleet migration requires exact 0003 capability baseline",
    );
    assert_no_fleet_objects(&pool, &default_acl_schema).await;
    raw(
        &pool,
        format!(
            "ALTER DEFAULT PRIVILEGES IN SCHEMA \"{default_acl_schema}\" \
             REVOKE SELECT ON TABLES FROM \"{probe}\"; \
             ALTER DEFAULT PRIVILEGES IN SCHEMA \"{default_acl_schema}\" \
             GRANT EXECUTE ON FUNCTIONS TO \"{probe}\""
        ),
    )
    .await
    .expect("replace unsafe table default ACL with function default ACL");
    assert_rejected(
        apply_0004_result(&pool, &default_acl_schema)
            .await
            .expect_err("unsafe function default ACL must reject 0004")
            .to_string(),
        "fleet migration requires exact 0003 capability baseline",
    );
    assert_no_fleet_objects(&pool, &default_acl_schema).await;
    raw(
        &pool,
        format!(
            "ALTER DEFAULT PRIVILEGES IN SCHEMA \"{default_acl_schema}\" \
             REVOKE EXECUTE ON FUNCTIONS FROM \"{probe}\"; DROP ROLE \"{probe}\""
        ),
    )
    .await
    .expect("remove function default ACL probe");

    for schema in [
        &wrong_kind_schema,
        &membership_schema,
        &object_schema,
        &default_acl_schema,
    ] {
        let owner_schema_create: bool = sqlx::query_scalar(
            "SELECT pg_catalog.has_schema_privilege('cp_control_plane_owner', n.oid, 'CREATE') \
             FROM pg_catalog.pg_namespace n WHERE n.oid = pg_catalog.to_regnamespace($1)",
        )
        .bind(schema)
        .fetch_one(&pool)
        .await
        .expect("inspect failed migration schema privilege");
        assert!(
            !owner_schema_create,
            "failed 0004 must not broaden owner CREATE"
        );
        drop_schema(&pool, schema).await;
    }
    drop_capability_roles(&pool).await;
}

#[tokio::test]
#[ignore = "requires TEST_ROLE_PREFLIGHT_DATABASE_URL for a clean disposable PostgreSQL cluster"]
async fn fleet_migration_concurrent_application_leaves_one_usable_exact_schema() {
    let pool = PgPool::connect(&clean_cluster_url())
        .await
        .expect("connect clean concurrent-migration cluster");
    let schema = unique_name("cp_fleet_concurrent");

    create_capability_roles(&pool).await;
    create_schema_through_0003(&pool, &schema).await;
    let (first, second) = tokio::join!(
        apply_0004_result(&pool, &schema),
        apply_0004_result(&pool, &schema)
    );
    let success_count = usize::from(first.is_ok()) + usize::from(second.is_ok());
    assert_eq!(
        success_count, 1,
        "exactly one concurrent 0004 application must succeed: {first:?} / {second:?}"
    );
    let failure = [first, second]
        .into_iter()
        .find_map(Result::err)
        .expect("the other concurrent migration must fail deterministically");
    assert!(
        failure
            .to_string()
            .contains("fleet migration target already contains fleet objects"),
        "concurrent loser must fail only after the winner establishes the exact schema: {failure}"
    );
    assert_exact_fleet_acl_inventory(&pool, &schema).await;

    drop_schema(&pool, &schema).await;
    drop_capability_roles(&pool).await;
}

#[tokio::test]
#[ignore = "requires TEST_ROLE_PREFLIGHT_DATABASE_URL for a clean disposable PostgreSQL cluster"]
async fn fleet_migration_late_transaction_failure_rolls_back_all_0004_changes_then_retries() {
    let pool = PgPool::connect(&clean_cluster_url())
        .await
        .expect("connect clean rollback-boundary cluster");
    let schema = unique_name("cp_fleet_rollback");

    create_capability_roles(&pool).await;
    create_schema_through_0003(&pool, &schema).await;
    seed_representative_0003_data(&pool, &schema).await;

    let mut connection = PgConnection::connect(&clean_cluster_url())
        .await
        .expect("open dedicated rollback connection");
    let error = raw_connection(
        &mut connection,
        format!(
            "BEGIN; SET LOCAL search_path TO \"{schema}\"; {MIGRATION_0004}; \
             SELECT pg_catalog.this_function_does_not_exist(); COMMIT"
        ),
    )
    .await
    .expect_err("forced late migration failure must abort the transaction")
    .to_string();
    assert!(error.contains("this_function_does_not_exist"));
    raw_connection(&mut connection, "ROLLBACK".to_owned())
        .await
        .expect("clear deliberately aborted migration transaction");

    assert_no_fleet_objects(&pool, &schema).await;
    let old_runner_constraint: String = sqlx::query_scalar(
        "SELECT pg_catalog.pg_get_constraintdef(c.oid) FROM pg_catalog.pg_constraint c \
         JOIN pg_catalog.pg_class r ON r.oid = c.conrelid \
         WHERE r.relnamespace = pg_catalog.to_regnamespace($1) \
           AND r.relname = 'runners' AND c.conname = 'runners_state_check'",
    )
    .bind(&schema)
    .fetch_one(&pool)
    .await
    .expect("inspect rolled-back runner constraint");
    assert!(!old_runner_constraint.contains("draining"));
    let rollback_owner_create: bool = sqlx::query_scalar(
        "SELECT pg_catalog.has_schema_privilege('cp_control_plane_owner', n.oid, 'CREATE') \
         FROM pg_catalog.pg_namespace n WHERE n.oid = pg_catalog.to_regnamespace($1)",
    )
    .bind(&schema)
    .fetch_one(&pool)
    .await
    .expect("inspect rolled-back temporary owner schema privilege");
    assert!(
        !rollback_owner_create,
        "late failure must roll back the temporary owner CREATE grant"
    );
    let preserved_0003_data: i64 = sqlx::query_scalar(
        "SELECT count(*)::BIGINT FROM runners WHERE runner_id = 'runner-upgrade' AND tenant_id = 'tenant-upgrade'",
    )
    .fetch_one(&pool)
    .await
    .expect("inspect preserved 0003 data after rollback");
    assert_eq!(preserved_0003_data, 1);

    apply_0004(&pool, &schema).await;
    assert_exact_fleet_acl_inventory(&pool, &schema).await;

    drop_schema(&pool, &schema).await;
    drop_capability_roles(&pool).await;
}
