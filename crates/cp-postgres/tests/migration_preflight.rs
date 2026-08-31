//! Clean-cluster regression tests for capability-role migration preflight.
//!
//! These cases mutate cluster-global roles and default ACLs, so they run only
//! against an explicitly provisioned disposable PostgreSQL cluster.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::env;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use sqlx::PgPool;

static NEXT_VALUE: AtomicU64 = AtomicU64::new(0);
const MIGRATION_0001: &str = include_str!("../migrations/0001_spent_attestation_nonces.sql");
const MIGRATION_0002: &str = include_str!("../migrations/0002_runner_authorization.sql");
const MIGRATION_0003: &str = include_str!("../migrations/0003_runtime_role_and_runner_updates.sql");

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
        "DROP ROLE cp_server_runtime; DROP ROLE cp_control_plane_owner".to_owned(),
    )
    .await
    .expect("remove clean capability roles");
}

async fn drop_schema(pool: &PgPool, schema: &str) {
    raw(pool, format!("DROP SCHEMA \"{schema}\" CASCADE"))
        .await
        .expect("remove isolated preflight schema");
}

fn assert_rejected(error: String, expected: &str) {
    assert!(
        error.contains(expected),
        "expected safe migration rejection {expected:?}, got {error:?}"
    );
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
