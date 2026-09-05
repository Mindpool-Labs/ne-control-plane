//! Live PostgreSQL authorization-store tests.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::env;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use cp_api::auth::ClientPrincipal;
use cp_api::authorization::{
    AttestationBindingSelector, AuthorizationError, CertificateFingerprint, GrantId,
    NewSnapshotBinding, ReleaseAuthorization, RunnerAuthorizer, RunnerId, SnapshotId, TenantId,
    WorkspaceId,
};
use cp_attestation::{
    Evidence, EvidenceRequest, Measurement, Nonce, Proof, ProviderType, SealingPolicy,
    SealingTrustAnchor, VerifiedAttestationIdentity, verify_runner_evidence,
};
use cp_postgres::PostgresAuthorizationStore;
use ed25519_dalek::SigningKey;
use ne_attestation::{AttestationProvider, SoftwareProvider};
use p384::ecdsa::signature::RandomizedSigner as _;
use p384::ecdsa::{Signature as P384Signature, SigningKey as P384SigningKey};
use p384::pkcs8::DecodePrivateKey as _;
use rand::rngs::OsRng;
use rcgen::{CertificateParams, IsCa, KeyPair, PKCS_ECDSA_P384_SHA384};
use rsa::signature::SignatureEncoding as _;
use rsa::traits::PublicKeyParts as _;
use sha2::{Digest, Sha256, Sha512};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tokio::sync::Barrier;
use tokio::time::{Duration, sleep, timeout};

static NEXT_VALUE: AtomicU64 = AtomicU64::new(0);
const NOW: i64 = 1_700_000_000;
const SNAPSHOT_RACE_LOCK: i64 = 0x4e45_5241;
const ENROLLMENT_RACE_LOCK: i64 = 0x4e45_5243;

fn test_database_url() -> String {
    env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must point to the loopback PostgreSQL test database")
}

async fn migrated_store() -> PostgresAuthorizationStore {
    migrated_store_and_pool().await.0
}

async fn migrated_store_and_pool() -> (PostgresAuthorizationStore, PgPool) {
    let database_url = test_database_url();
    let unique = NEXT_VALUE.fetch_add(1, Ordering::Relaxed);
    let started_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is after the Unix epoch")
        .as_nanos();
    let schema = format!("cp_authorization_test_{started_at}_{unique}");
    let admin = PgPool::connect(&database_url)
        .await
        .expect("connect test database");
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA \"{schema}\"")))
        .execute(&admin)
        .await
        .expect("create isolated schema");
    let separator = if database_url.contains('?') { '&' } else { '?' };
    let scoped_url = format!("{database_url}{separator}options%5Bsearch_path%5D={schema}");
    let pool = PgPool::connect(&scoped_url)
        .await
        .expect("connect store pool");
    let store = PostgresAuthorizationStore::new(pool.clone());
    store.migrate().await.expect("migrate store");
    (store, pool)
}

async fn migrated_pool() -> PgPool {
    let database_url = test_database_url();
    let unique = NEXT_VALUE.fetch_add(1, Ordering::Relaxed);
    let started_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is after the Unix epoch")
        .as_nanos();
    let schema = format!("cp_authorization_sql_test_{started_at}_{unique}");
    let admin = PgPool::connect(&database_url)
        .await
        .expect("connect test database");
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA \"{schema}\"")))
        .execute(&admin)
        .await
        .expect("create isolated schema");
    let separator = if database_url.contains('?') { '&' } else { '?' };
    let pool = PgPool::connect(&format!(
        "{database_url}{separator}options%5Bsearch_path%5D={schema}"
    ))
    .await
    .expect("connect scoped database");
    PostgresAuthorizationStore::new(pool.clone())
        .migrate()
        .await
        .expect("migrate schema");
    pool
}

/// Global capability roles are shared by every database schema, while the
/// authorization tables and constrained recorder remain schema-local. This
/// models the parallel isolated schemas used by the all-targets test suite.
#[tokio::test]
async fn isolated_schemas_migrate_concurrently_and_keep_authorization_state_separate() {
    let database_url = test_database_url();
    let started_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is after the Unix epoch")
        .as_nanos();
    let first_schema = format!("cp_authorization_parallel_{started_at}_first");
    let second_schema = format!("cp_authorization_parallel_{started_at}_second");
    let admin = PgPool::connect(&database_url)
        .await
        .expect("connect test database");
    for schema in [&first_schema, &second_schema] {
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA \"{schema}\"")))
            .execute(&admin)
            .await
            .expect("create isolated schema");
    }
    let separator = if database_url.contains('?') { '&' } else { '?' };
    let first_url = format!("{database_url}{separator}options%5Bsearch_path%5D={first_schema}");
    let second_url = format!("{database_url}{separator}options%5Bsearch_path%5D={second_schema}");
    let (first, second) = tokio::join!(
        async {
            let pool = PgPool::connect(&first_url)
                .await
                .map_err(|_| AuthorizationError::Unavailable)?;
            let store = PostgresAuthorizationStore::new(pool.clone());
            store.migrate().await?;
            Ok::<_, AuthorizationError>((store, pool))
        },
        async {
            let pool = PgPool::connect(&second_url)
                .await
                .map_err(|_| AuthorizationError::Unavailable)?;
            let store = PostgresAuthorizationStore::new(pool.clone());
            store.migrate().await?;
            Ok::<_, AuthorizationError>((store, pool))
        }
    );
    assert!(
        first.is_ok(),
        "first isolated schema must migrate: {first:?}"
    );
    assert!(
        second.is_ok(),
        "second isolated schema must migrate: {second:?}"
    );
    let (first_store, first_pool) = first.expect("first migration result");
    let (second_store, second_pool) = second.expect("second migration result");
    for ((pool, schema), other_schema) in [
        ((&first_pool, &first_schema), &second_schema),
        ((&second_pool, &second_schema), &first_schema),
    ] {
        let runtime_can_execute: bool = sqlx::query_scalar(
            "SELECT pg_catalog.has_function_privilege('cp_server_runtime', p.oid, 'EXECUTE') \
             FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace \
             WHERE n.nspname = $1 AND p.proname = 'cp_record_snapshot_binding'",
        )
        .bind(schema)
        .fetch_one(pool)
        .await
        .expect("inspect schema-local recorder privilege");
        assert!(
            runtime_can_execute,
            "runtime role has the cluster-global accumulated EXECUTE grant for {schema}'s recorder"
        );
        let recorder_is_schema_static: bool = sqlx::query_scalar(
            "SELECT pg_catalog.pg_get_functiondef(p.oid) LIKE '%' || pg_catalog.format('%I.snapshot_bindings', $1) || '%' \
             AND pg_catalog.pg_get_functiondef(p.oid) NOT LIKE '%' || pg_catalog.format('%I.snapshot_bindings', $2) || '%' \
             FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace \
             WHERE n.nspname = $1 AND p.proname = 'cp_record_snapshot_binding'",
        )
        .bind(schema)
        .bind(other_schema)
        .fetch_one(pool)
        .await
        .expect("inspect schema-qualified recorder body");
        assert!(
            recorder_is_schema_static,
            "{schema}'s constrained recorder can mutate only its creation schema"
        );
    }
    let tenant = TenantId::new("tenant-isolated-schema").expect("valid tenant");
    first_store
        .create_tenant(&tenant, NOW)
        .await
        .expect("first schema accepts tenant");
    second_store
        .create_tenant(&tenant, NOW)
        .await
        .expect("second schema accepts the same tenant id");
    let first_count: i64 = sqlx::query_scalar("SELECT count(*)::bigint FROM tenants")
        .fetch_one(&first_pool)
        .await
        .expect("count first schema tenants");
    let second_count: i64 = sqlx::query_scalar("SELECT count(*)::bigint FROM tenants")
        .fetch_one(&second_pool)
        .await
        .expect("count second schema tenants");
    assert_eq!(first_count, 1);
    assert_eq!(second_count, 1);
    first_pool.close().await;
    second_pool.close().await;
    for schema in [&first_schema, &second_schema] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP SCHEMA \"{schema}\" CASCADE"
        )))
        .execute(&admin)
        .await
        .expect("drop isolated schema");
    }
}

#[tokio::test]
async fn preprovisioned_no_createrole_member_migrates_without_leaving_owner_schema_create() {
    let database_url = test_database_url();
    let unique = NEXT_VALUE.fetch_add(1, Ordering::Relaxed);
    let started_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is after the Unix epoch")
        .as_nanos();
    let role = format!("cp_migration_member_{started_at}_{unique}");
    let probe_role = format!("cp_owner_probe_{started_at}_{unique}");
    let schema = format!("cp_authorization_member_{started_at}_{unique}");
    let admin = PgPool::connect(&database_url)
        .await
        .expect("connect role-test administrator");
    // This administrator step models the documented one-time capability-role
    // bootstrap. The login below deliberately lacks CREATEROLE.
    sqlx::query(
        "DO $$ BEGIN \
         IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'cp_server_runtime') THEN \
             CREATE ROLE cp_server_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS; \
         END IF; \
         IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'cp_control_plane_owner') THEN \
             CREATE ROLE cp_control_plane_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS; \
         END IF; \
         IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'cp_job_management') THEN \
             CREATE ROLE cp_job_management NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS; \
         END IF; \
         END $$",
    )
    .execute(&admin)
    .await
    .expect("preprovision safe capability roles");
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE ROLE \"{role}\" LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD 'local_test_only_member'"
    )))
    .execute(&admin)
    .await
    .expect("create non-CREATEROLE migration member");
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE ROLE \"{probe_role}\" LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD 'local_test_only_owner_probe'"
    )))
    .execute(&admin)
    .await
    .expect("create unprivileged owner probe");
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "GRANT cp_control_plane_owner TO \"{role}\""
    )))
    .execute(&admin)
    .await
    .expect("grant owner membership");
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "GRANT cp_job_management TO \"{role}\""
    )))
    .execute(&admin)
    .await
    .expect("grant job management membership");
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "GRANT cp_control_plane_owner TO \"{probe_role}\""
    )))
    .execute(&admin)
    .await
    .expect("grant owner membership to unprivileged probe");
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE SCHEMA \"{schema}\" AUTHORIZATION \"{role}\""
    )))
    .execute(&admin)
    .await
    .expect("grant owner membership and create member schema");

    let (_, authority) = database_url
        .split_once("://")
        .expect("test database URL has a scheme");
    let (_, host_and_path) = authority
        .split_once('@')
        .expect("test database URL has login authority");
    let separator = if host_and_path.contains('?') {
        '&'
    } else {
        '?'
    };
    let member_url = format!(
        "postgresql://{role}:local_test_only_member@{host_and_path}{separator}options%5Bsearch_path%5D={schema}"
    );
    let member_pool = PgPool::connect(&member_url)
        .await
        .expect("connect non-CREATEROLE migration member");
    let store = PostgresAuthorizationStore::new(member_pool.clone());
    let probe_url = format!(
        "postgresql://{probe_role}:local_test_only_owner_probe@{host_and_path}{separator}options%5Bsearch_path%5D={schema}"
    );
    let test_result: Result<(), String> = async {
        store.migrate().await.map_err(|error| {
            format!("preprovisioned member migrates without CREATEROLE: {error}")
        })?;
        let has_create: bool = sqlx::query_scalar(
            "SELECT pg_catalog.has_schema_privilege('cp_control_plane_owner', $1, 'CREATE')",
        )
        .bind(&schema)
        .fetch_one(&member_pool)
        .await
        .map_err(|error| format!("inspect post-migration owner privilege: {error}"))?;
        if has_create {
            return Err("owner CREATE must be revoked after transfer".to_owned());
        }
        let probe_pool = PgPool::connect(&probe_url)
            .await
            .map_err(|error| format!("connect unprivileged owner probe: {error}"))?;
        sqlx::query("SET ROLE cp_control_plane_owner")
            .execute(&probe_pool)
            .await
            .map_err(|error| format!("member can assume documented owner role: {error}"))?;
        let create_result = sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE TABLE \"{schema}\".owner_must_not_create (id INTEGER)"
        )))
        .execute(&probe_pool)
        .await;
        if create_result.is_ok() {
            return Err("owner role must not retain application-schema CREATE".to_owned());
        }
        sqlx::query("RESET ROLE")
            .execute(&probe_pool)
            .await
            .map_err(|error| format!("reset owner role after negative probe: {error}"))?;
        probe_pool.close().await;
        Ok(())
    }
    .await;
    member_pool.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP SCHEMA \"{schema}\" CASCADE"
    )))
    .execute(&admin)
    .await
    .expect("remove member migration schema");
    for role in [&role, &probe_role] {
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP ROLE \"{role}\"")))
            .execute(&admin)
            .await
            .expect("remove migration probe role");
    }
    test_result.expect("preprovisioned member migration and owner privilege probe");
}

struct SnapshotRaceDatabase {
    first: PostgresAuthorizationStore,
    second: PostgresAuthorizationStore,
    first_pool: PgPool,
    control: PgPool,
    admin: PgPool,
    schema: String,
}

impl SnapshotRaceDatabase {
    async fn new() -> Self {
        let database_url = test_database_url();
        let unique = NEXT_VALUE.fetch_add(1, Ordering::Relaxed);
        let started_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock is after the Unix epoch")
            .as_nanos();
        let schema = format!("cp_authorization_race_{started_at}_{unique}");
        let admin = PgPoolOptions::new()
            .max_connections(1)
            .connect(&database_url)
            .await
            .expect("connect race test administrator");
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA \"{schema}\"")))
            .execute(&admin)
            .await
            .expect("create isolated race schema");
        let separator = if database_url.contains('?') { '&' } else { '?' };
        let scoped_url = format!("{database_url}{separator}options%5Bsearch_path%5D={schema}");
        let first_pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&format!(
                "{scoped_url}&application_name=authorization-race-first"
            ))
            .await
            .expect("connect first race store");
        let first = PostgresAuthorizationStore::new(first_pool.clone());
        first.migrate().await.expect("migrate race schema");
        let second_pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&format!(
                "{scoped_url}&application_name=authorization-race-second"
            ))
            .await
            .expect("connect second race store");
        let second = PostgresAuthorizationStore::new(second_pool);
        let control = PgPoolOptions::new()
            .max_connections(1)
            .connect(&scoped_url)
            .await
            .expect("connect race gate controller");
        Self {
            first,
            second,
            first_pool,
            control,
            admin,
            schema,
        }
    }

    async fn hold_snapshot_insert_gate(&self) {
        sqlx::query(
            "CREATE FUNCTION wait_for_snapshot_insert() RETURNS trigger LANGUAGE plpgsql AS $$ \
             BEGIN PERFORM pg_advisory_xact_lock(1313165889); RETURN NEW; END; $$",
        )
        .execute(&self.first_pool)
        .await
        .expect("create test-only snapshot gate");
        sqlx::query(
            "CREATE TRIGGER snapshot_insert_gate BEFORE INSERT ON snapshot_bindings \
             FOR EACH ROW EXECUTE FUNCTION wait_for_snapshot_insert()",
        )
        .execute(&self.first_pool)
        .await
        .expect("create test-only snapshot trigger");
        sqlx::query("SELECT pg_advisory_lock($1)")
            .bind(SNAPSHOT_RACE_LOCK)
            .execute(&self.control)
            .await
            .expect("hold snapshot race gate");
    }

    /// The recorder's lifecycle locks serialize same-runner requests before
    /// the snapshot insert. Observing one blocked insert is therefore the
    /// deterministic gate; the second request runs after the first commits.
    async fn wait_for_snapshot_insert(&self) {
        timeout(Duration::from_secs(5), async {
            loop {
                let waiting: i64 = sqlx::query_scalar(
                    "SELECT count(*)::bigint FROM pg_stat_activity \
                     WHERE application_name IN ('authorization-race-first', 'authorization-race-second') \
                     AND wait_event_type = 'Lock' AND wait_event = 'advisory'",
                )
                .fetch_one(&self.admin)
                .await
                .expect("observe race waiters");
                if waiting >= 1 {
                    return;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("one snapshot insert waits at the test gate");
    }

    async fn release_snapshot_insert_gate(&self) {
        sqlx::query("SELECT pg_advisory_unlock($1)")
            .bind(SNAPSHOT_RACE_LOCK)
            .execute(&self.control)
            .await
            .expect("release snapshot race gate");
    }

    async fn teardown(self) {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP SCHEMA \"{}\" CASCADE",
            self.schema
        )))
        .execute(&self.admin)
        .await
        .expect("drop isolated race schema");
        self.first_pool.close().await;
        self.control.close().await;
        self.admin.close().await;
    }
}

struct EnrollmentRaceDatabase {
    winner: PostgresAuthorizationStore,
    loser: PostgresAuthorizationStore,
    winner_pool: PgPool,
    loser_pool: PgPool,
    control: PgPool,
    admin: PgPool,
    schema: String,
}

impl EnrollmentRaceDatabase {
    async fn new() -> Self {
        let database_url = test_database_url();
        let unique = NEXT_VALUE.fetch_add(1, Ordering::Relaxed);
        let started_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock is after epoch")
            .as_nanos();
        let schema = format!("cp_enrollment_race_{started_at}_{unique}");
        let admin = PgPoolOptions::new()
            .max_connections(1)
            .connect(&database_url)
            .await
            .expect("connect enrollment race administrator");
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA \"{schema}\"")))
            .execute(&admin)
            .await
            .expect("create enrollment race schema");
        let separator = if database_url.contains('?') { '&' } else { '?' };
        let scoped_url = format!("{database_url}{separator}options%5Bsearch_path%5D={schema}");
        let winner_pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&format!(
                "{scoped_url}&application_name=enrollment-race-winner"
            ))
            .await
            .expect("connect enrollment winner");
        let winner = PostgresAuthorizationStore::new(winner_pool.clone());
        winner.migrate().await.expect("migrate enrollment race");
        let loser_pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&format!(
                "{scoped_url}&application_name=enrollment-race-loser"
            ))
            .await
            .expect("connect enrollment loser");
        let loser = PostgresAuthorizationStore::new(loser_pool.clone());
        let control = PgPoolOptions::new()
            .max_connections(1)
            .connect(&scoped_url)
            .await
            .expect("connect enrollment gate controller");
        Self {
            winner,
            loser,
            winner_pool,
            loser_pool,
            control,
            admin,
            schema,
        }
    }

    async fn hold_certificate_insert_gate(&self) {
        sqlx::query(
            "CREATE FUNCTION wait_for_enrollment_certificate_insert() RETURNS trigger LANGUAGE plpgsql AS $$ \
             BEGIN PERFORM pg_advisory_xact_lock(1313165891); RETURN NEW; END; $$",
        ).execute(&self.winner_pool).await.expect("create enrollment gate function");
        sqlx::query(
            "CREATE TRIGGER enrollment_certificate_insert_gate BEFORE INSERT ON runner_certificates \
             FOR EACH ROW EXECUTE FUNCTION wait_for_enrollment_certificate_insert()",
        ).execute(&self.winner_pool).await.expect("create enrollment gate trigger");
        sqlx::query("SELECT pg_advisory_lock($1)")
            .bind(ENROLLMENT_RACE_LOCK)
            .execute(&self.control)
            .await
            .expect("hold enrollment gate");
    }

    async fn backend_identity(&self) -> (i32, i32, i32, (i32, i32, i32, i32)) {
        let winner_pid = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&self.winner_pool)
            .await
            .unwrap();
        let loser_pid = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&self.loser_pool)
            .await
            .unwrap();
        let gate_pid = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&self.control)
            .await
            .unwrap();
        let lock = sqlx::query_as(
            "SELECT database::int4, classid::int4, objid::int4, objsubid::int4 FROM pg_locks \
             WHERE pid = $1 AND locktype = 'advisory' AND granted",
        )
        .bind(gate_pid)
        .fetch_one(&self.admin)
        .await
        .unwrap();
        (winner_pid, loser_pid, gate_pid, lock)
    }

    async fn wait_for_advisory_gate(
        &self,
        waiting_pid: i32,
        gate_pid: i32,
        lock: (i32, i32, i32, i32),
    ) {
        timeout(Duration::from_secs(5), async {
            loop {
                let observed: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE pid = $1 AND locktype = 'advisory' \
                     AND database = $2 AND classid = $3 AND objid = $4 AND objsubid = $5 AND NOT granted \
                     AND $6 = ANY(pg_blocking_pids(pid)))",
                ).bind(waiting_pid).bind(lock.0).bind(lock.1).bind(lock.2).bind(lock.3).bind(gate_pid)
                 .fetch_one(&self.admin).await.unwrap();
                if observed { return; }
                sleep(Duration::from_millis(10)).await;
            }
        }).await.expect("winner waits on exact enrollment gate");
    }

    async fn wait_for_blocker(&self, waiting_pid: i32, blocker_pid: i32) {
        timeout(Duration::from_secs(5), async {
            loop {
                let observed: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE pid = $1 AND $2 = ANY(pg_blocking_pids(pid)))",
                ).bind(waiting_pid).bind(blocker_pid).fetch_one(&self.admin).await.unwrap();
                if observed { return; }
                sleep(Duration::from_millis(10)).await;
            }
        }).await.expect("loser is blocked by named winner");
    }

    async fn release_certificate_insert_gate(&self) {
        sqlx::query("SELECT pg_advisory_unlock($1)")
            .bind(ENROLLMENT_RACE_LOCK)
            .execute(&self.control)
            .await
            .expect("release enrollment gate");
    }

    async fn teardown(self) {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP SCHEMA \"{}\" CASCADE",
            self.schema
        )))
        .execute(&self.admin)
        .await
        .expect("drop enrollment race schema");
        self.winner_pool.close().await;
        self.loser_pool.close().await;
        self.control.close().await;
        self.admin.close().await;
    }
}

fn software_policy(key: &SigningKey) -> SealingPolicy {
    SealingPolicy {
        accept_provider_types: vec![ProviderType::Software],
        freshness_seconds: 300,
        trust_anchor: SealingTrustAnchor::Software {
            expected_signer: key.verifying_key().to_bytes(),
        },
        expected_measurement: None,
    }
}

fn verified_software_identity(seed: u8, nonce_byte: u8) -> VerifiedAttestationIdentity {
    let key = SigningKey::from_bytes(&[seed; 32]);
    let request = EvidenceRequest {
        workspace_id: "workspace-evidence".to_owned(),
        measurement: Measurement([0x55; 32]),
        nonce: Nonce::new(vec![nonce_byte; 32]).expect("test nonce is valid"),
    };
    let evidence = SoftwareProvider::new(key.clone())
        .generate(&request, NOW)
        .expect("software evidence is generated");

    verify_runner_evidence(&software_policy(&key), &evidence, &request.nonce, NOW)
        .expect("generated software evidence verifies")
}

struct SyntheticSnpChain {
    vcek_signing_key: P384SigningKey,
    vcek_chain: Vec<u8>,
    ark_der: Vec<u8>,
}

fn synthetic_snp_chain() -> SyntheticSnpChain {
    let root_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let mut root_params = CertificateParams::new(vec!["ne-test-ark".to_owned()]).unwrap();
    root_params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let root = root_params.self_signed(&root_key).unwrap();
    let intermediate_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let mut intermediate_params = CertificateParams::new(vec!["ne-test-ask".to_owned()]).unwrap();
    intermediate_params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let intermediate = intermediate_params
        .signed_by(&intermediate_key, &root, &root_key)
        .unwrap();
    let vcek_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let vcek_params = CertificateParams::new(vec!["ne-test-vcek".to_owned()]).unwrap();
    let vcek = vcek_params
        .signed_by(&vcek_key, &intermediate, &intermediate_key)
        .unwrap();
    SyntheticSnpChain {
        vcek_signing_key: P384SigningKey::from_pkcs8_der(&vcek_key.serialize_der()).unwrap(),
        vcek_chain: [vcek.der().as_ref(), intermediate.der().as_ref()].concat(),
        ark_der: root.der().to_vec(),
    }
}

fn snp_policy(chain: &SyntheticSnpChain) -> SealingPolicy {
    SealingPolicy {
        accept_provider_types: vec![ProviderType::SevSnp],
        freshness_seconds: 300,
        trust_anchor: SealingTrustAnchor::SevSnp {
            amd_product_root_der: chain.ark_der.clone(),
            expected_host_cvm_meas: None,
            min_tcb: 0,
            guest_policy: 0,
        },
        expected_measurement: None,
    }
}

fn sign_snp_report(report: &mut [u8], key: &P384SigningKey) {
    let signature: P384Signature = key.sign_with_rng(
        &mut OsRng,
        ne_attestation::snp_report::signed_bytes(report).unwrap(),
    );
    let bytes = signature.to_bytes();
    let (r, s) = bytes.split_at(48);
    let mut signature = [0u8; 512];
    let mut field = [0u8; 72];
    field[24..].copy_from_slice(r);
    field.reverse();
    signature[..72].copy_from_slice(&field);
    field = [0u8; 72];
    field[24..].copy_from_slice(s);
    field.reverse();
    signature[72..144].copy_from_slice(&field);
    report[ne_attestation::snp_report::SIGNED_LEN..].copy_from_slice(&signature);
}

fn direct_snp_identity(
    chain: &SyntheticSnpChain,
    nonce_byte: u8,
    chip: u8,
    report_id: u8,
) -> VerifiedAttestationIdentity {
    let nonce = Nonce::new(vec![nonce_byte; 32]).unwrap();
    let request = EvidenceRequest {
        workspace_id: "workspace-evidence".to_owned(),
        measurement: Measurement([0x55; 32]),
        nonce: nonce.clone(),
    };
    let report_data = ne_attestation::canonical_report_data(ProviderType::SevSnp, &request, NOW);
    let mut report = vec![0u8; ne_attestation::snp_report::REPORT_SIZE];
    report[0x50..0x90].copy_from_slice(&Sha512::digest(&report_data));
    report[0x140..0x160].copy_from_slice(&[report_id; 32]);
    report[0x1A0..0x1E0].copy_from_slice(&[chip; 64]);
    sign_snp_report(&mut report, &chain.vcek_signing_key);
    let evidence = Evidence {
        provider_type: ProviderType::SevSnp,
        workspace_id: request.workspace_id,
        measurement: request.measurement,
        nonce: nonce.as_bytes().to_vec(),
        issued_at: NOW,
        report_data,
        proof: Proof::SevSnp {
            report,
            vcek_cert_chain: chain.vcek_chain.clone(),
        },
    };
    verify_runner_evidence(&snp_policy(chain), &evidence, &nonce, NOW).unwrap()
}

fn azure_snp_identity(
    chain: &SyntheticSnpChain,
    nonce_byte: u8,
    ak: rsa::RsaPrivateKey,
) -> VerifiedAttestationIdentity {
    let nonce = Nonce::new(vec![nonce_byte; 32]).unwrap();
    let public = ak.to_public_key();
    let modulus: [u8; 256] = public.n().to_bytes_be().try_into().unwrap();
    let var_data = format!(
        r#"{{"keys":[{{"kid":"HCLAkPub","kty":"RSA","e":"AQAB","n":"{}"}}]}}"#,
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(modulus)
    )
    .into_bytes();
    let request = EvidenceRequest {
        workspace_id: "workspace-evidence".to_owned(),
        measurement: Measurement([0x55; 32]),
        nonce: nonce.clone(),
    };
    let report_data = ne_attestation::canonical_report_data(ProviderType::SevSnp, &request, NOW);
    let mut report = vec![0u8; ne_attestation::snp_report::REPORT_SIZE];
    report[0x50..0x70].copy_from_slice(&Sha256::digest(&var_data));
    report[0x140..0x160].copy_from_slice(&[0x73; 32]);
    report[0x1A0..0x1E0].copy_from_slice(&[0x72; 64]);
    sign_snp_report(&mut report, &chain.vcek_signing_key);
    let mut quote_msg = Vec::new();
    quote_msg.extend_from_slice(&0xFF54_4347u32.to_be_bytes());
    quote_msg.extend_from_slice(&0x8018u16.to_be_bytes());
    quote_msg.extend_from_slice(&34u16.to_be_bytes());
    quote_msg.extend_from_slice(&[0u8; 34]);
    quote_msg.extend_from_slice(&32u16.to_be_bytes());
    quote_msg.extend_from_slice(&Sha256::digest(&report_data));
    let quote_sig = rsa::pkcs1v15::SigningKey::<Sha256>::new(ak)
        .sign_with_rng(&mut rand::thread_rng(), &quote_msg)
        .to_bytes()
        .to_vec();
    let mut tpm_public = Vec::new();
    tpm_public.extend_from_slice(&0x0001u16.to_be_bytes());
    tpm_public.extend_from_slice(&0x000Bu16.to_be_bytes());
    tpm_public.extend_from_slice(&0x0005_0472u32.to_be_bytes());
    tpm_public.extend_from_slice(&0u16.to_be_bytes());
    tpm_public.extend_from_slice(&0x0010u16.to_be_bytes());
    tpm_public.extend_from_slice(&0x0014u16.to_be_bytes());
    tpm_public.extend_from_slice(&0x000Bu16.to_be_bytes());
    tpm_public.extend_from_slice(&2048u16.to_be_bytes());
    tpm_public.extend_from_slice(&0u32.to_be_bytes());
    tpm_public.extend_from_slice(&256u16.to_be_bytes());
    tpm_public.extend_from_slice(&modulus);
    let public_size = u16::try_from(tpm_public.len()).unwrap();
    let mut ak_pub_tpm2b = public_size.to_be_bytes().to_vec();
    ak_pub_tpm2b.extend_from_slice(&tpm_public);
    let evidence = Evidence {
        provider_type: ProviderType::SevSnp,
        workspace_id: request.workspace_id,
        measurement: request.measurement,
        nonce: nonce.as_bytes().to_vec(),
        issued_at: NOW,
        report_data,
        proof: Proof::SevSnpAzure {
            report,
            vcek_cert_chain: chain.vcek_chain.clone(),
            var_data,
            ak_pub_tpm2b,
            quote_msg,
            quote_sig,
        },
    };
    verify_runner_evidence(&snp_policy(chain), &evidence, &nonce, NOW).unwrap()
}

fn binding_selector(identity: &VerifiedAttestationIdentity) -> AttestationBindingSelector {
    AttestationBindingSelector::new(identity.provider_type(), *identity.sha256())
        .expect("verified identity has a supported provider")
}

async fn assert_store_identity_substitution_denied(
    label: &str,
    enrolled: VerifiedAttestationIdentity,
    substituted: VerifiedAttestationIdentity,
) {
    let store = migrated_store().await;
    let tenant = TenantId::new(format!("tenant-identity-{label}")).unwrap();
    let runner = RunnerId::new(format!("runner-identity-{label}")).unwrap();
    let fingerprint = CertificateFingerprint::new([0x70; 32]);
    let policy = [0x71; 32];
    let snapshot = SnapshotId::new(format!("snapshot-identity-{label}")).unwrap();
    let source = WorkspaceId::new(format!("source-identity-{label}")).unwrap();
    let destination = WorkspaceId::new(format!("destination-identity-{label}")).unwrap();
    let grant = GrantId::new(format!("grant-identity-{label}")).unwrap();
    store.create_tenant(&tenant, NOW).await.unwrap();
    store.create_runner(&tenant, &runner, NOW).await.unwrap();
    store
        .add_certificate(&tenant, &runner, fingerprint, NOW)
        .await
        .unwrap();
    store
        .add_attestation_binding(&tenant, &runner, &policy, &enrolled, NOW)
        .await
        .unwrap();
    let capability = store
        .resolve_active_runner(
            &ClientPrincipal::from_fingerprint(*fingerprint.as_bytes()),
            NOW,
        )
        .await
        .unwrap();
    let binding = NewSnapshotBinding::new(snapshot.clone(), source, [0x72; 32], policy);
    store
        .record_snapshot_binding(&capability, &binding, NOW)
        .await
        .unwrap();
    store
        .issue_grant(
            &grant,
            &tenant,
            &runner,
            &snapshot,
            &destination,
            NOW,
            NOW + 100,
            NOW,
        )
        .await
        .unwrap();
    let release =
        ReleaseAuthorization::new(&snapshot, &destination, &[0x72; 32], &policy, &substituted);

    assert_eq!(
        store
            .authorize_release(&capability, &release, NOW + 1)
            .await,
        Err(AuthorizationError::RunnerNotAuthorized),
        "{label}"
    );
}

/// The release store compares the verified identity kind and hash exactly;
/// software, direct SNP, and Azure vTPM evidence B cannot use identity A's
/// active policy binding.
#[tokio::test]
async fn verified_identity_substitution_is_denied_for_all_evidence_forms() {
    assert_store_identity_substitution_denied(
        "software",
        verified_software_identity(0x73, 0x74),
        verified_software_identity(0x75, 0x76),
    )
    .await;

    let direct_chain = synthetic_snp_chain();
    assert_store_identity_substitution_denied(
        "direct-snp",
        direct_snp_identity(&direct_chain, 0x77, 0x78, 0x79),
        direct_snp_identity(&direct_chain, 0x7a, 0x7b, 0x7c),
    )
    .await;

    let azure_chain = synthetic_snp_chain();
    let mut rng = rand::thread_rng();
    assert_store_identity_substitution_denied(
        "azure-vtpm",
        azure_snp_identity(
            &azure_chain,
            0x7d,
            rsa::RsaPrivateKey::new(&mut rng, 2048).unwrap(),
        ),
        azure_snp_identity(
            &azure_chain,
            0x7e,
            rsa::RsaPrivateKey::new(&mut rng, 2048).unwrap(),
        ),
    )
    .await;
}

struct ReleaseFixture {
    store: PostgresAuthorizationStore,
    tenant: TenantId,
    runner: RunnerId,
    fingerprint: CertificateFingerprint,
    principal: ClientPrincipal,
    policy: [u8; 32],
    identity: VerifiedAttestationIdentity,
    snapshot: SnapshotId,
    destination_workspace: WorkspaceId,
    manifest: [u8; 32],
    grant: GrantId,
}

impl ReleaseFixture {
    async fn new(label: &str) -> Self {
        let store = migrated_store().await;
        let tenant = TenantId::new(format!("tenant-{label}")).expect("valid tenant");
        let runner = RunnerId::new(format!("runner-{label}")).expect("valid runner");
        let fingerprint = CertificateFingerprint::new([0x41; 32]);
        let policy = [0x42; 32];
        let identity = verified_software_identity(0x43, 0x44);
        let snapshot = SnapshotId::new(format!("snapshot-{label}")).expect("valid snapshot");
        let source_workspace =
            WorkspaceId::new(format!("source-{label}")).expect("valid source workspace");
        let destination_workspace =
            WorkspaceId::new(format!("destination-{label}")).expect("valid destination workspace");
        let manifest = [0x45; 32];
        let grant = GrantId::new(format!("grant-{label}")).expect("valid grant");

        store
            .create_tenant(&tenant, NOW)
            .await
            .expect("create tenant");
        store
            .create_runner(&tenant, &runner, NOW)
            .await
            .expect("create runner");
        store
            .add_certificate(&tenant, &runner, fingerprint, NOW)
            .await
            .expect("add certificate");
        store
            .add_attestation_binding(&tenant, &runner, &policy, &identity, NOW)
            .await
            .expect("add verified identity binding");
        let principal = ClientPrincipal::from_fingerprint(*fingerprint.as_bytes());
        let authorized = store
            .resolve_active_runner(&principal, NOW)
            .await
            .expect("resolve active runner");
        let binding =
            NewSnapshotBinding::new(snapshot.clone(), source_workspace.clone(), manifest, policy);
        store
            .record_snapshot_binding(&authorized, &binding, NOW)
            .await
            .expect("record snapshot binding");
        store
            .issue_grant(
                &grant,
                &tenant,
                &runner,
                &snapshot,
                &destination_workspace,
                NOW + 100,
                NOW + 200,
                NOW,
            )
            .await
            .expect("issue live same-runner grant");

        Self {
            store,
            tenant,
            runner,
            fingerprint,
            principal,
            policy,
            identity,
            snapshot,
            destination_workspace,
            manifest,
            grant,
        }
    }

    async fn authorized_runner(&self) -> cp_api::authorization::AuthorizedRunner {
        self.store
            .resolve_active_runner(&self.principal, NOW + 150)
            .await
            .expect("fixture runner remains active")
    }

    fn release_request<'a>(
        snapshot: &'a SnapshotId,
        destination_workspace: &'a WorkspaceId,
        manifest: &'a [u8; 32],
        policy: &'a [u8; 32],
        identity: &'a VerifiedAttestationIdentity,
    ) -> ReleaseAuthorization<'a> {
        ReleaseAuthorization::new(snapshot, destination_workspace, manifest, policy, identity)
    }
}

/// Detects a certificate lookup that ignores tenant/runner lifecycle state.
#[tokio::test]
async fn only_an_active_tenant_runner_and_certificate_resolve() {
    let store = migrated_store().await;
    let tenant = TenantId::new("tenant-01").unwrap();
    let runner = RunnerId::new("runner-01").unwrap();
    let fingerprint = CertificateFingerprint::new([7u8; 32]);
    store.create_tenant(&tenant, 10).await.unwrap();
    store.create_runner(&tenant, &runner, 10).await.unwrap();
    store
        .add_certificate(&tenant, &runner, fingerprint, 10)
        .await
        .unwrap();

    let principal = ClientPrincipal::from_fingerprint([7u8; 32]);
    let authorized = store.resolve_active_runner(&principal, 10).await.unwrap();
    assert_eq!(authorized.tenant_id(), &tenant);
    assert_eq!(authorized.runner_id(), &runner);
    store.suspend_runner(&runner, 11).await.unwrap();
    assert_eq!(
        store.resolve_active_runner(&principal, 11).await,
        Err(AuthorizationError::RunnerNotAuthorized)
    );
    store.activate_runner(&runner, 12).await.unwrap();
    store.revoke_certificate(fingerprint, 13).await.unwrap();
    assert_eq!(
        store.resolve_active_runner(&principal, 13).await,
        Err(AuthorizationError::RunnerNotAuthorized)
    );
}

/// Draining stops new authorization while retaining the existing lifecycle
/// state machine: an operator may resume, suspend, or revoke a drain, but a
/// revoked runner remains terminal.
#[tokio::test]
async fn runner_drain_transition_matrix_is_bounded_and_terminal() {
    let (store, pool) = migrated_store_and_pool().await;
    let tenant = TenantId::new("tenant-drain").unwrap();
    let other_tenant = TenantId::new("tenant-other").unwrap();
    let runner = RunnerId::new("runner-drain").unwrap();
    store.create_tenant(&tenant, NOW).await.unwrap();
    store.create_tenant(&other_tenant, NOW).await.unwrap();
    store.create_runner(&tenant, &runner, NOW).await.unwrap();

    assert_eq!(
        store.drain_runner(&other_tenant, &runner, NOW + 1).await,
        Err(AuthorizationError::RunnerNotAuthorized),
        "a tenant cannot drain a runner it does not own"
    );
    let initial_state: String =
        sqlx::query_scalar("SELECT state FROM runners WHERE runner_id = $1")
            .bind(runner.as_str())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(initial_state, "active");

    store.drain_runner(&tenant, &runner, NOW + 1).await.unwrap();
    store.drain_runner(&tenant, &runner, NOW + 2).await.unwrap();
    store.activate_runner(&runner, NOW + 3).await.unwrap();
    store.drain_runner(&tenant, &runner, NOW + 4).await.unwrap();
    store.suspend_runner(&runner, NOW + 5).await.unwrap();
    assert_eq!(
        store.drain_runner(&tenant, &runner, NOW + 5).await,
        Err(AuthorizationError::RunnerNotAuthorized)
    );
    store.activate_runner(&runner, NOW + 6).await.unwrap();
    store.drain_runner(&tenant, &runner, NOW + 7).await.unwrap();
    store.revoke_runner(&runner, NOW + 8).await.unwrap();

    for result in [
        store.drain_runner(&tenant, &runner, NOW + 9).await,
        store.activate_runner(&runner, NOW + 9).await,
        store.suspend_runner(&runner, NOW + 9).await,
    ] {
        assert_eq!(result, Err(AuthorizationError::RunnerNotAuthorized));
    }
    store.revoke_runner(&runner, NOW + 9).await.unwrap();
}

/// Detects non-idempotent exact administrative enrollment and bad grant TTLs.
#[tokio::test]
async fn exact_administrative_enrollment_is_idempotent_and_grant_ttl_is_bounded() {
    let store = migrated_store().await;
    let tenant = TenantId::new("tenant-02").unwrap();
    let runner = RunnerId::new("runner-02").unwrap();
    let fingerprint = CertificateFingerprint::new([8u8; 32]);
    store.create_tenant(&tenant, 10).await.unwrap();
    store.create_tenant(&tenant, 10).await.unwrap();
    store.create_runner(&tenant, &runner, 10).await.unwrap();
    store.create_runner(&tenant, &runner, 10).await.unwrap();
    store
        .add_certificate(&tenant, &runner, fingerprint, 10)
        .await
        .unwrap();
    store
        .add_certificate(&tenant, &runner, fingerprint, 10)
        .await
        .unwrap();

    let principal = ClientPrincipal::from_fingerprint([8u8; 32]);
    let authorized = store.resolve_active_runner(&principal, 10).await.unwrap();
    let binding = NewSnapshotBinding::new(
        SnapshotId::new("snapshot-02").unwrap(),
        WorkspaceId::new("workspace-02").unwrap(),
        [2u8; 32],
        [3u8; 32],
    );
    assert_eq!(
        store
            .record_snapshot_binding(&authorized, &binding, 10)
            .await,
        Err(AuthorizationError::PolicyNotAuthorized)
    );
    assert_eq!(
        store
            .issue_grant(
                &GrantId::new("grant-02").unwrap(),
                &tenant,
                &runner,
                binding.snapshot_id(),
                binding.source_workspace_id(),
                10,
                10,
                10,
            )
            .await,
        Err(AuthorizationError::InvalidInput),
    );
}

/// Verified enrollment commits the runner, leaf fingerprint, and identity
/// policy binding as one durable unit. Exact retries are safe; a disabled
/// tenant leaves no partial runner record.
#[tokio::test]
async fn verified_enrollment_is_atomic_and_exactly_idempotent() {
    let (store, pool) = migrated_store_and_pool().await;
    let tenant = TenantId::new("tenant-atomic-enrollment").unwrap();
    let disabled = TenantId::new("tenant-disabled-enrollment").unwrap();
    let runner = RunnerId::new("runner-atomic-enrollment").unwrap();
    let rejected = RunnerId::new("runner-rejected-enrollment").unwrap();
    let fingerprint = CertificateFingerprint::new([0x86; 32]);
    let policy = [0x87; 32];
    let identity = verified_software_identity(0x88, 0x89);

    store.create_tenant(&tenant, NOW).await.unwrap();
    store.create_tenant(&disabled, NOW).await.unwrap();
    store.disable_tenant(&disabled, NOW + 1).await.unwrap();

    store
        .enroll_verified_runner(&tenant, &runner, fingerprint, &policy, &identity, NOW + 2)
        .await
        .unwrap();
    store
        .enroll_verified_runner(&tenant, &runner, fingerprint, &policy, &identity, NOW + 3)
        .await
        .unwrap();
    assert!(
        store
            .resolve_active_runner(
                &ClientPrincipal::from_fingerprint(*fingerprint.as_bytes()),
                NOW + 3,
            )
            .await
            .is_ok()
    );

    assert_eq!(
        store
            .enroll_verified_runner(
                &disabled,
                &rejected,
                CertificateFingerprint::new([0x90; 32]),
                &policy,
                &identity,
                NOW + 3
            )
            .await,
        Err(AuthorizationError::TenantNotAuthorized)
    );
    let records: i64 =
        sqlx::query_scalar("SELECT count(*)::bigint FROM runners WHERE runner_id = $1")
            .bind(rejected.as_str())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(records, 0);
}

/// An existing runner is an immutable enrollment tuple, not a container that
/// a second enrollment may extend with a different certificate, policy, or
/// verified identity. Rotation has its own explicit administrative method.
#[tokio::test]
async fn verified_attestation_bind_claims_new_nonce_atomically_but_exact_retry_is_idempotent() {
    let (store, pool) = migrated_store_and_pool().await;
    let tenant = TenantId::new("tenant-bind-atomic").unwrap();
    let runner = RunnerId::new("runner-bind-atomic").unwrap();
    let fingerprint = CertificateFingerprint::new([0xa1; 32]);
    let initial_policy = [0xa2; 32];
    let initial_identity = verified_software_identity(0xa4, 0xa5);
    let replacement_identity = verified_software_identity(0xa6, 0xa7);
    let nonce = Nonce::new(vec![0xa8; 32]).unwrap();
    store.create_tenant(&tenant, NOW).await.unwrap();
    store.create_runner(&tenant, &runner, NOW).await.unwrap();
    store
        .add_certificate(&tenant, &runner, fingerprint, NOW)
        .await
        .unwrap();
    store
        .add_attestation_binding(&tenant, &runner, &initial_policy, &initial_identity, NOW)
        .await
        .unwrap();

    store
        .bind_verified_attestation(
            &tenant,
            &runner,
            fingerprint,
            &initial_policy,
            &replacement_identity,
            nonce.as_bytes(),
            NOW + 300,
            NOW,
        )
        .await
        .unwrap();
    // A newly verified exact tuple is an administrative retry, not a replay.
    store
        .bind_verified_attestation(
            &tenant,
            &runner,
            fingerprint,
            &initial_policy,
            &replacement_identity,
            nonce.as_bytes(),
            NOW + 300,
            NOW + 1,
        )
        .await
        .unwrap();
    let spent: i64 = sqlx::query_scalar("SELECT count(*)::bigint FROM spent_attestation_nonces")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(spent, 1);
}

#[tokio::test]
async fn verified_software_signer_bindings_are_scoped_to_each_tenant_and_runner() {
    let store = migrated_store().await;
    let policy = [0xb1; 32];
    let initial = verified_software_identity(0xb2, 0xb3);
    let shared = verified_software_identity(0xb4, 0xb5);
    for (tenant_name, runner_name, certificate, nonce) in [
        ("tenant-shared-a", "runner-shared-a", 0xb6, 0xb7),
        ("tenant-shared-b", "runner-shared-b", 0xb8, 0xb9),
    ] {
        let tenant = TenantId::new(tenant_name).unwrap();
        let runner = RunnerId::new(runner_name).unwrap();
        store.create_tenant(&tenant, NOW).await.unwrap();
        store.create_runner(&tenant, &runner, NOW).await.unwrap();
        let fingerprint = CertificateFingerprint::new([certificate; 32]);
        let nonce_value = Nonce::new(vec![nonce; 32]).unwrap();
        store
            .add_certificate(&tenant, &runner, fingerprint, NOW)
            .await
            .unwrap();
        store
            .add_attestation_binding(&tenant, &runner, &policy, &initial, NOW)
            .await
            .unwrap();
        store
            .bind_verified_attestation(
                &tenant,
                &runner,
                fingerprint,
                &policy,
                &shared,
                nonce_value.as_bytes(),
                NOW + 300,
                NOW,
            )
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn verified_attestation_bind_replays_only_new_tuples_and_rolls_back_after_claim_failure() {
    let (store, pool) = migrated_store_and_pool().await;
    let tenant = TenantId::new("tenant-bind-negative").unwrap();
    let runner = RunnerId::new("runner-bind-negative").unwrap();
    let policy = [0xc1; 32];
    let fingerprint = CertificateFingerprint::new([0xc2; 32]);
    let initial = verified_software_identity(0xc3, 0xc4);
    let first = verified_software_identity(0xc5, 0xc6);
    let replayed = verified_software_identity(0xc7, 0xc8);
    let failing = verified_software_identity(0xc9, 0xca);
    let nonce = Nonce::new(vec![0xcb; 32]).unwrap();
    let failing_nonce = Nonce::new(vec![0xcc; 32]).unwrap();
    store.create_tenant(&tenant, NOW).await.unwrap();
    store.create_runner(&tenant, &runner, NOW).await.unwrap();
    store
        .add_certificate(&tenant, &runner, fingerprint, NOW)
        .await
        .unwrap();
    store
        .add_attestation_binding(&tenant, &runner, &policy, &initial, NOW)
        .await
        .unwrap();
    store
        .bind_verified_attestation(
            &tenant,
            &runner,
            fingerprint,
            &policy,
            &first,
            nonce.as_bytes(),
            NOW + 300,
            NOW,
        )
        .await
        .unwrap();
    assert!(matches!(
        store
            .bind_verified_attestation(
                &tenant,
                &runner,
                fingerprint,
                &policy,
                &replayed,
                nonce.as_bytes(),
                NOW + 300,
                NOW + 1
            )
            .await,
        Err(cp_postgres::BindAttestationError::Replay)
    ));
    assert!(matches!(
        store
            .bind_verified_attestation(
                &tenant,
                &runner,
                CertificateFingerprint::new([0xcd; 32]),
                &policy,
                &replayed,
                Nonce::new(vec![0xce; 32]).unwrap().as_bytes(),
                NOW + 300,
                NOW + 1
            )
            .await,
        Err(cp_postgres::BindAttestationError::Authorization(
            AuthorizationError::RunnerNotAuthorized
        ))
    ));
    sqlx::query("CREATE FUNCTION fail_bind_after_nonce() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'test bind failure'; END $$")
        .execute(&pool).await.unwrap();
    sqlx::query("CREATE TRIGGER fail_bind_after_nonce BEFORE INSERT ON runner_attestation_bindings FOR EACH ROW EXECUTE FUNCTION fail_bind_after_nonce()")
        .execute(&pool).await.unwrap();
    assert!(matches!(
        store
            .bind_verified_attestation(
                &tenant,
                &runner,
                fingerprint,
                &policy,
                &failing,
                failing_nonce.as_bytes(),
                NOW + 300,
                NOW + 2
            )
            .await,
        Err(cp_postgres::BindAttestationError::Authorization(
            AuthorizationError::Unavailable
        ))
    ));
    let nonce_rows: i64 =
        sqlx::query_scalar("SELECT count(*)::bigint FROM spent_attestation_nonces")
            .fetch_one(&pool)
            .await
            .unwrap();
    let binding_rows: i64 = sqlx::query_scalar(
        "SELECT count(*)::bigint FROM runner_attestation_bindings WHERE identity_sha256 = $1",
    )
    .bind(failing.sha256().to_vec())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((nonce_rows, binding_rows), (1, 0));
}

#[tokio::test]
async fn verified_attestation_bind_rejects_inactive_lifecycle_state_without_claiming_nonce() {
    enum InactiveState {
        Tenant,
        Runner,
        Certificate,
        Policy,
    }

    for (name, inactive, expected) in [
        (
            "tenant",
            InactiveState::Tenant,
            AuthorizationError::TenantNotAuthorized,
        ),
        (
            "runner",
            InactiveState::Runner,
            AuthorizationError::RunnerNotAuthorized,
        ),
        (
            "certificate",
            InactiveState::Certificate,
            AuthorizationError::RunnerNotAuthorized,
        ),
        (
            "policy",
            InactiveState::Policy,
            AuthorizationError::PolicyNotAuthorized,
        ),
    ] {
        let (store, pool) = migrated_store_and_pool().await;
        let tenant = TenantId::new(format!("tenant-bind-inactive-{name}")).unwrap();
        let runner = RunnerId::new(format!("runner-bind-inactive-{name}")).unwrap();
        let fingerprint = CertificateFingerprint::new([0xd1; 32]);
        let policy = [0xd2; 32];
        let initial = verified_software_identity(0xd3, 0xd4);
        let replacement = verified_software_identity(0xd5, 0xd6);
        let nonce = Nonce::new(vec![0xd7; 32]).unwrap();
        store.create_tenant(&tenant, NOW).await.unwrap();
        store.create_runner(&tenant, &runner, NOW).await.unwrap();
        store
            .add_certificate(&tenant, &runner, fingerprint, NOW)
            .await
            .unwrap();
        store
            .add_attestation_binding(&tenant, &runner, &policy, &initial, NOW)
            .await
            .unwrap();
        match inactive {
            InactiveState::Tenant => store.disable_tenant(&tenant, NOW + 1).await.unwrap(),
            InactiveState::Runner => store.suspend_runner(&runner, NOW + 1).await.unwrap(),
            InactiveState::Certificate => store
                .revoke_certificate(fingerprint, NOW + 1)
                .await
                .unwrap(),
            InactiveState::Policy => store
                .revoke_attestation_binding(
                    &tenant,
                    &runner,
                    &policy,
                    &AttestationBindingSelector::new(initial.provider_type(), *initial.sha256())
                        .unwrap(),
                    NOW + 1,
                )
                .await
                .unwrap(),
        }
        assert!(
            matches!(
                store
                    .bind_verified_attestation(
                        &tenant,
                        &runner,
                        fingerprint,
                        &policy,
                        &replacement,
                        nonce.as_bytes(),
                        NOW + 300,
                        NOW + 2,
                    )
                    .await,
                Err(cp_postgres::BindAttestationError::Authorization(error)) if error == expected
            ),
            "{name} inactive state"
        );
        let nonce_rows: i64 =
            sqlx::query_scalar("SELECT count(*)::bigint FROM spent_attestation_nonces")
                .fetch_one(&pool)
                .await
                .unwrap();
        let binding_rows: i64 = sqlx::query_scalar(
            "SELECT count(*)::bigint FROM runner_attestation_bindings WHERE identity_sha256 = $1",
        )
        .bind(replacement.sha256().to_vec())
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            (nonce_rows, binding_rows),
            (0, 0),
            "{name} left no durable state"
        );
    }
}

#[tokio::test]
async fn verified_enrollment_rejects_every_changed_immutable_tuple_value() {
    let (store, pool) = migrated_store_and_pool().await;
    let tenant = TenantId::new("tenant-enrollment-immutable").unwrap();
    let runner = RunnerId::new("runner-enrollment-immutable").unwrap();
    let fingerprint = CertificateFingerprint::new([0x91; 32]);
    let policy = [0x92; 32];
    let identity = verified_software_identity(0x93, 0x94);
    store.create_tenant(&tenant, NOW).await.unwrap();
    store
        .enroll_verified_runner(&tenant, &runner, fingerprint, &policy, &identity, NOW)
        .await
        .unwrap();

    assert!(
        store
            .enroll_verified_runner(
                &tenant,
                &runner,
                CertificateFingerprint::new([0x95; 32]),
                &policy,
                &identity,
                NOW + 1,
            )
            .await
            .is_err()
    );
    let snp_chain = synthetic_snp_chain();
    assert!(
        store
            .enroll_verified_runner(
                &tenant,
                &runner,
                fingerprint,
                &policy,
                &direct_snp_identity(&snp_chain, 0x99, 0x9a, 0x9b),
                NOW + 1,
            )
            .await
            .is_err(),
        "a different verified provider and identity kind must conflict"
    );
    assert!(
        store
            .enroll_verified_runner(
                &tenant,
                &runner,
                fingerprint,
                &[0x96; 32],
                &identity,
                NOW + 1
            )
            .await
            .is_err()
    );
    assert!(
        store
            .enroll_verified_runner(
                &tenant,
                &runner,
                fingerprint,
                &policy,
                &verified_software_identity(0x97, 0x98),
                NOW + 1,
            )
            .await
            .is_err()
    );
    let certificates: i64 =
        sqlx::query_scalar("SELECT count(*)::bigint FROM runner_certificates WHERE runner_id = $1")
            .bind(runner.as_str())
            .fetch_one(&pool)
            .await
            .unwrap();
    let bindings: i64 = sqlx::query_scalar(
        "SELECT count(*)::bigint FROM runner_attestation_bindings WHERE runner_id = $1",
    )
    .bind(runner.as_str())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((certificates, bindings), (1, 1));
}

/// A first enrollment holds the canonical runner lock while its certificate
/// insert waits at an exact advisory gate. A conflicting first enrollment is
/// then blocked by that named winner and rolls back after the winner commits.
#[tokio::test]
async fn deterministic_first_enrollment_conflict_has_one_coherent_winner() {
    let database = EnrollmentRaceDatabase::new().await;
    let tenant = TenantId::new("tenant-enrollment-concurrent").unwrap();
    let runner = RunnerId::new("runner-enrollment-concurrent").unwrap();
    let fingerprint = CertificateFingerprint::new([0xa1; 32]);
    let policy = [0xa2; 32];
    let identity = verified_software_identity(0xa3, 0xa4);
    database.winner.create_tenant(&tenant, NOW).await.unwrap();
    database.hold_certificate_insert_gate().await;
    let (winner_pid, loser_pid, gate_pid, advisory_lock) = database.backend_identity().await;

    let winner_store = database.winner.clone();
    let winner_tenant = tenant.clone();
    let winner_runner = runner.clone();
    let winner = tokio::spawn(async move {
        winner_store
            .enroll_verified_runner(
                &winner_tenant,
                &winner_runner,
                fingerprint,
                &policy,
                &identity,
                NOW,
            )
            .await
    });
    database
        .wait_for_advisory_gate(winner_pid, gate_pid, advisory_lock)
        .await;

    let loser_store = database.loser.clone();
    let loser_tenant = tenant.clone();
    let loser_runner = runner.clone();
    let loser = tokio::spawn(async move {
        loser_store
            .enroll_verified_runner(
                &loser_tenant,
                &loser_runner,
                CertificateFingerprint::new([0xa5; 32]),
                &policy,
                &verified_software_identity(0xa6, 0xa7),
                NOW + 1,
            )
            .await
    });
    database.wait_for_blocker(loser_pid, winner_pid).await;
    database.release_certificate_insert_gate().await;
    assert_eq!(winner.await.unwrap(), Ok(()));
    assert!(loser.await.unwrap().is_err());

    let certificates: i64 =
        sqlx::query_scalar("SELECT count(*)::bigint FROM runner_certificates WHERE runner_id = $1")
            .bind("runner-enrollment-concurrent")
            .fetch_one(&database.winner_pool)
            .await
            .unwrap();
    let bindings: i64 = sqlx::query_scalar(
        "SELECT count(*)::bigint FROM runner_attestation_bindings WHERE runner_id = $1",
    )
    .bind("runner-enrollment-concurrent")
    .fetch_one(&database.winner_pool)
    .await
    .unwrap();
    assert_eq!((certificates, bindings), (1, 1));
    let stored_fingerprint: Vec<u8> = sqlx::query_scalar(
        "SELECT certificate_sha256 FROM runner_certificates WHERE runner_id = $1",
    )
    .bind("runner-enrollment-concurrent")
    .fetch_one(&database.winner_pool)
    .await
    .unwrap();
    assert_eq!(stored_fingerprint, fingerprint.as_bytes());
    database.teardown().await;
}

/// Stored timestamps are server-owned and do not affect exact administrative retries.
#[tokio::test]
async fn administrative_retries_ignore_created_at_but_preserve_immutable_fields() {
    let store = migrated_store().await;
    let tenant = TenantId::new("tenant-retry-time").unwrap();
    let other_tenant = TenantId::new("tenant-retry-other").unwrap();
    let runner = RunnerId::new("runner-retry-time").unwrap();
    let other_runner = RunnerId::new("runner-retry-other").unwrap();
    let fingerprint = CertificateFingerprint::new([0x71; 32]);
    let policy = [0x72; 32];
    let identity = verified_software_identity(0x73, 0x74);
    let snapshot = SnapshotId::new("snapshot-retry-time").unwrap();
    let source = WorkspaceId::new("source-retry-time").unwrap();
    let destination = WorkspaceId::new("destination-retry-time").unwrap();
    let grant = GrantId::new("grant-retry-time").unwrap();

    store.create_tenant(&tenant, NOW).await.unwrap();
    store.create_tenant(&other_tenant, NOW).await.unwrap();
    store.create_runner(&tenant, &runner, NOW).await.unwrap();
    store
        .create_runner(&tenant, &other_runner, NOW)
        .await
        .unwrap();
    store
        .add_certificate(&tenant, &runner, fingerprint, NOW)
        .await
        .unwrap();
    store
        .add_attestation_binding(&tenant, &runner, &policy, &identity, NOW)
        .await
        .unwrap();
    let authorized = store
        .resolve_active_runner(
            &ClientPrincipal::from_fingerprint(*fingerprint.as_bytes()),
            NOW,
        )
        .await
        .unwrap();
    store
        .record_snapshot_binding(
            &authorized,
            &NewSnapshotBinding::new(snapshot.clone(), source, [0x75; 32], policy),
            NOW,
        )
        .await
        .unwrap();
    store
        .issue_grant(
            &grant,
            &tenant,
            &runner,
            &snapshot,
            &destination,
            NOW + 1,
            NOW + 2,
            NOW,
        )
        .await
        .unwrap();

    assert_eq!(store.create_tenant(&tenant, NOW + 10).await, Ok(()));
    assert_eq!(
        store.create_runner(&tenant, &runner, NOW + 10).await,
        Ok(())
    );
    assert_eq!(
        store
            .add_certificate(&tenant, &runner, fingerprint, NOW + 10)
            .await,
        Ok(())
    );
    assert_eq!(
        store
            .add_attestation_binding(&tenant, &runner, &policy, &identity, NOW + 10)
            .await,
        Ok(())
    );
    assert_eq!(
        store
            .issue_grant(
                &grant,
                &tenant,
                &runner,
                &snapshot,
                &destination,
                NOW + 1,
                NOW + 2,
                NOW + 10,
            )
            .await,
        Ok(())
    );

    assert_eq!(
        store.create_runner(&other_tenant, &runner, NOW + 11).await,
        Err(AuthorizationError::RunnerNotAuthorized)
    );
    assert_eq!(
        store
            .add_certificate(&tenant, &other_runner, fingerprint, NOW + 11)
            .await,
        Err(AuthorizationError::RunnerNotAuthorized)
    );
    assert_eq!(
        store
            .add_attestation_binding(&other_tenant, &runner, &policy, &identity, NOW + 11)
            .await,
        Err(AuthorizationError::RunnerNotAuthorized)
    );
    assert_eq!(
        store
            .issue_grant(
                &grant,
                &tenant,
                &runner,
                &snapshot,
                &WorkspaceId::new("destination-retry-other").unwrap(),
                NOW + 1,
                NOW + 2,
                NOW + 11,
            )
            .await,
        Err(AuthorizationError::RunnerNotAuthorized)
    );
}

/// New administrative records cannot be attached after their runner becomes terminal.
#[tokio::test]
async fn administrative_creates_require_an_active_tenant_and_runner() {
    let fixture = ReleaseFixture::new("admin-parent-state").await;
    fixture
        .store
        .revoke_runner(&fixture.runner, NOW + 1)
        .await
        .unwrap();
    assert_eq!(
        fixture
            .store
            .add_certificate(
                &fixture.tenant,
                &fixture.runner,
                CertificateFingerprint::new([0x76; 32]),
                NOW + 2,
            )
            .await,
        Err(AuthorizationError::RunnerNotAuthorized)
    );
    assert_eq!(
        fixture
            .store
            .add_attestation_binding(
                &fixture.tenant,
                &fixture.runner,
                &[0x77; 32],
                &verified_software_identity(0x78, 0x79),
                NOW + 2,
            )
            .await,
        Err(AuthorizationError::RunnerNotAuthorized)
    );
    assert_eq!(
        fixture
            .store
            .issue_grant(
                &GrantId::new("grant-admin-terminal").unwrap(),
                &fixture.tenant,
                &fixture.runner,
                &fixture.snapshot,
                &fixture.destination_workspace,
                NOW + 100,
                NOW + 200,
                NOW + 2,
            )
            .await,
        Err(AuthorizationError::RunnerNotAuthorized)
    );
}

/// Detects a grant retry that loses idempotence or accepts changed immutable fields.
#[tokio::test]
async fn exact_grant_retry_succeeds_but_changed_grant_is_denied() {
    let fixture = ReleaseFixture::new("grant-retry").await;
    assert_eq!(
        fixture
            .store
            .issue_grant(
                &fixture.grant,
                &fixture.tenant,
                &fixture.runner,
                &fixture.snapshot,
                &fixture.destination_workspace,
                NOW + 100,
                NOW + 200,
                NOW,
            )
            .await,
        Ok(())
    );
    let changed_workspace = WorkspaceId::new("grant-retry-other").unwrap();
    assert_eq!(
        fixture
            .store
            .issue_grant(
                &fixture.grant,
                &fixture.tenant,
                &fixture.runner,
                &fixture.snapshot,
                &changed_workspace,
                NOW + 100,
                NOW + 200,
                NOW,
            )
            .await,
        Err(AuthorizationError::RunnerNotAuthorized)
    );
}

/// Certificate revocation is an idempotent terminal administrative transition.
#[tokio::test]
async fn certificate_revocation_is_idempotent_and_unknown_certificate_is_denied() {
    let fixture = ReleaseFixture::new("certificate-retry").await;
    assert_eq!(
        fixture
            .store
            .revoke_certificate(fixture.fingerprint, NOW)
            .await,
        Ok(())
    );
    assert_eq!(
        fixture
            .store
            .revoke_certificate(fixture.fingerprint, NOW + 1)
            .await,
        Ok(())
    );
    assert_eq!(
        fixture
            .store
            .revoke_certificate(CertificateFingerprint::new([0x91; 32]), NOW)
            .await,
        Err(AuthorizationError::RunnerNotAuthorized)
    );
}

async fn enrolled_store(
    store: &PostgresAuthorizationStore,
    tenant: &TenantId,
    runner: &RunnerId,
    fingerprint: CertificateFingerprint,
    policy: [u8; 32],
    identity: VerifiedAttestationIdentity,
) -> ClientPrincipal {
    store.create_tenant(tenant, 10).await.unwrap();
    store.create_runner(tenant, runner, 10).await.unwrap();
    store
        .add_certificate(tenant, runner, fingerprint, 10)
        .await
        .unwrap();
    store
        .add_attestation_binding(tenant, runner, &policy, &identity, 10)
        .await
        .unwrap();
    ClientPrincipal::from_fingerprint(*fingerprint.as_bytes())
}

/// A public development capability is never a valid PostgreSQL production capability.
#[tokio::test]
async fn policy_binding_rejects_a_development_capability() {
    let store = migrated_store().await;
    let tenant = TenantId::new("development").unwrap();
    let runner = RunnerId::new("development").unwrap();
    let fingerprint = CertificateFingerprint::new([0x31; 32]);
    let policy = [0x32; 32];
    let identity = verified_software_identity(0x33, 0x34);
    store.create_tenant(&tenant, NOW).await.unwrap();
    store.create_runner(&tenant, &runner, NOW).await.unwrap();
    store
        .add_certificate(&tenant, &runner, fingerprint, NOW)
        .await
        .unwrap();
    store
        .add_attestation_binding(&tenant, &runner, &policy, &identity, NOW)
        .await
        .unwrap();
    let development_capability = cp_api::authorization::AuthorizedRunner::new(
        tenant,
        runner,
        cp_api::authorization::RunnerCertificateIdentity::Development,
    );
    assert_eq!(
        store
            .require_policy_binding(&development_capability, &policy, NOW)
            .await,
        Err(AuthorizationError::RunnerNotAuthorized)
    );
}

/// A policy check must reject a capability whose certificate was revoked after resolution.
#[tokio::test]
async fn policy_binding_rechecks_the_resolved_certificate_state() {
    let store = migrated_store().await;
    let tenant = TenantId::new("tenant-policy-capability").unwrap();
    let runner = RunnerId::new("runner-policy-capability").unwrap();
    let fingerprint = CertificateFingerprint::new([0x34; 32]);
    let policy = [0x35; 32];
    let principal = enrolled_store(
        &store,
        &tenant,
        &runner,
        fingerprint,
        policy,
        verified_software_identity(0x36, 0x37),
    )
    .await;
    let capability = store.resolve_active_runner(&principal, NOW).await.unwrap();
    store
        .revoke_certificate(fingerprint, NOW + 1)
        .await
        .unwrap();
    assert_eq!(
        store
            .require_policy_binding(&capability, &policy, NOW + 2)
            .await,
        Err(AuthorizationError::RunnerNotAuthorized)
    );
}

/// A revoked identity for one policy must not shadow another active identity
/// for that same runner and policy. Authorization is existential over active
/// bindings, never a nondeterministic single-row lookup.
#[tokio::test]
async fn an_active_policy_binding_survives_a_peer_identity_revocation() {
    let store = migrated_store().await;
    let tenant = TenantId::new("tenant-policy-peer").unwrap();
    let runner = RunnerId::new("runner-policy-peer").unwrap();
    let fingerprint = CertificateFingerprint::new([0x3a; 32]);
    let policy = [0x3b; 32];
    let revoked = verified_software_identity(0x3c, 0x3d);
    let active = verified_software_identity(0x3e, 0x3f);
    let principal = enrolled_store(&store, &tenant, &runner, fingerprint, policy, revoked).await;
    store
        .add_attestation_binding(&tenant, &runner, &policy, &active, NOW)
        .await
        .unwrap();
    store
        .revoke_attestation_binding(
            &tenant,
            &runner,
            &policy,
            &binding_selector(&revoked),
            NOW + 1,
        )
        .await
        .unwrap();
    let capability = store
        .resolve_active_runner(&principal, NOW + 2)
        .await
        .unwrap();

    assert_eq!(
        store
            .require_policy_binding(&capability, &policy, NOW + 2)
            .await,
        Ok(())
    );
    let binding = NewSnapshotBinding::new(
        SnapshotId::new("snapshot-policy-peer").unwrap(),
        WorkspaceId::new("workspace-policy-peer").unwrap(),
        [0x40; 32],
        policy,
    );
    assert_eq!(
        store
            .record_snapshot_binding(&capability, &binding, NOW + 2)
            .await,
        Ok(())
    );
}

/// Lifecycle writers serialize with `record_snapshot_binding` on the exact
/// authorization rows. The recorder may win and commit before a later
/// revocation, but once revocation wins no later recorder can insert.
#[tokio::test]
async fn snapshot_recording_serializes_with_every_lifecycle_revocation() {
    #[derive(Clone, Copy)]
    enum Revocation {
        Tenant,
        Runner,
        Certificate,
        Binding,
    }

    for (label, revocation) in [
        ("tenant", Revocation::Tenant),
        ("runner", Revocation::Runner),
        ("certificate", Revocation::Certificate),
        ("binding", Revocation::Binding),
    ] {
        let (store, pool) = migrated_store_and_pool().await;
        let tenant = TenantId::new(format!("tenant-race-{label}")).unwrap();
        let runner = RunnerId::new(format!("runner-race-{label}")).unwrap();
        let fingerprint = CertificateFingerprint::new([0x50; 32]);
        let policy = [0x51; 32];
        let identity = verified_software_identity(0x52, 0x53);
        let principal =
            enrolled_store(&store, &tenant, &runner, fingerprint, policy, identity).await;
        let capability = store.resolve_active_runner(&principal, NOW).await.unwrap();
        let binding = NewSnapshotBinding::new(
            SnapshotId::new(format!("snapshot-race-{label}")).unwrap(),
            WorkspaceId::new(format!("workspace-race-{label}")).unwrap(),
            [0x54; 32],
            policy,
        );

        sqlx::query(
            "CREATE FUNCTION wait_for_lifecycle_race() RETURNS trigger LANGUAGE plpgsql AS $$ \
             BEGIN PERFORM pg_advisory_xact_lock(1313165890); RETURN NEW; END; $$",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "CREATE TRIGGER lifecycle_race_gate BEFORE INSERT ON snapshot_bindings \
             FOR EACH ROW EXECUTE FUNCTION wait_for_lifecycle_race()",
        )
        .execute(&pool)
        .await
        .unwrap();
        let schema: String = sqlx::query_scalar("SELECT current_schema()")
            .fetch_one(&pool)
            .await
            .unwrap();
        let database_url = test_database_url();
        let separator = if database_url.contains('?') { '&' } else { '?' };
        let recorder_pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&format!(
                "{database_url}{separator}options%5Bsearch_path%5D={schema}&application_name=lifecycle-recorder-{label}"
            ))
            .await
            .unwrap();
        let writer_pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&format!(
                "{database_url}{separator}options%5Bsearch_path%5D={schema}&application_name=lifecycle-writer-{label}"
            ))
            .await
            .unwrap();
        let mut gate = pool.acquire().await.unwrap();
        sqlx::query("SELECT pg_advisory_lock(1313165890)")
            .execute(&mut *gate)
            .await
            .unwrap();
        let gate_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *gate)
            .await
            .unwrap();
        let advisory_lock: (i32, i32, i32, i32) = sqlx::query_as(
            "SELECT database::int4, classid::int4, objid::int4, objsubid::int4 FROM pg_locks \
             WHERE pid = $1 AND locktype = 'advisory' AND granted",
        )
        .bind(gate_pid)
        .fetch_one(&pool)
        .await
        .unwrap();
        let recorder_pid: i32 =
            sqlx::query_scalar("SELECT pid FROM pg_stat_activity WHERE application_name = $1")
                .bind(format!("lifecycle-recorder-{label}"))
                .fetch_one(&pool)
                .await
                .unwrap();
        let writer_pid: i32 =
            sqlx::query_scalar("SELECT pid FROM pg_stat_activity WHERE application_name = $1")
                .bind(format!("lifecycle-writer-{label}"))
                .fetch_one(&pool)
                .await
                .unwrap();

        let recorder_store = PostgresAuthorizationStore::new(recorder_pool.clone());
        let recorder = tokio::spawn(async move {
            recorder_store
                .record_snapshot_binding(&capability, &binding, NOW)
                .await
        });
        timeout(Duration::from_secs(5), async {
            loop {
                let recorder_waits_on_gate: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_locks \
                     WHERE pid = $1 AND locktype = 'advisory' AND database = $2 \
                     AND classid = $3 AND objid = $4 AND objsubid = $5 AND NOT granted \
                     AND $6 = ANY(pg_blocking_pids(pid)))",
                )
                .bind(recorder_pid)
                .bind(advisory_lock.0)
                .bind(advisory_lock.1)
                .bind(advisory_lock.2)
                .bind(advisory_lock.3)
                .bind(gate_pid)
                .fetch_one(&pool)
                .await
                .unwrap();
                if recorder_waits_on_gate {
                    return;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();

        let writer_store = PostgresAuthorizationStore::new(writer_pool.clone());
        let writer_tenant = tenant.clone();
        let writer_runner = runner.clone();
        let writer = tokio::spawn(async move {
            match revocation {
                Revocation::Tenant => writer_store.disable_tenant(&writer_tenant, NOW + 1).await,
                Revocation::Runner => writer_store.revoke_runner(&writer_runner, NOW + 1).await,
                Revocation::Certificate => {
                    writer_store.revoke_certificate(fingerprint, NOW + 1).await
                }
                Revocation::Binding => {
                    writer_store
                        .revoke_attestation_binding(
                            &writer_tenant,
                            &writer_runner,
                            &policy,
                            &binding_selector(&identity),
                            NOW + 1,
                        )
                        .await
                }
            }
        });
        let writer_blocked = timeout(Duration::from_secs(5), async {
            loop {
                let writer_waits_on_recorder: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                     WHERE pid = $1 AND $2 = ANY(pg_blocking_pids(pid)))",
                )
                .bind(writer_pid)
                .bind(recorder_pid)
                .fetch_one(&pool)
                .await
                .unwrap();
                if writer_waits_on_recorder {
                    return;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(
            writer_blocked.is_ok(),
            "{label} writer was not blocked by the recorder"
        );
        sqlx::query("SELECT pg_advisory_unlock(1313165890)")
            .execute(&mut *gate)
            .await
            .unwrap();
        drop(gate);
        assert_eq!(recorder.await.unwrap(), Ok(()), "{label}");
        assert_eq!(writer.await.unwrap(), Ok(()), "{label}");
        recorder_pool.close().await;
        writer_pool.close().await;
    }
}

/// Once any lifecycle revocation has committed, a capability resolved before
/// it cannot persist a new snapshot binding. This is the inverse winner case
/// to the race test above, where the recorder holds the canonical row locks.
#[tokio::test]
async fn committed_lifecycle_revocation_prevents_snapshot_recording() {
    enum Revocation {
        Tenant,
        Runner,
        Certificate,
        Binding,
    }

    for (label, revocation, expected) in [
        (
            "tenant",
            Revocation::Tenant,
            AuthorizationError::TenantNotAuthorized,
        ),
        (
            "runner",
            Revocation::Runner,
            AuthorizationError::RunnerNotAuthorized,
        ),
        (
            "certificate",
            Revocation::Certificate,
            AuthorizationError::RunnerNotAuthorized,
        ),
        (
            "binding",
            Revocation::Binding,
            AuthorizationError::PolicyNotAuthorized,
        ),
    ] {
        let (store, pool) = migrated_store_and_pool().await;
        let tenant = TenantId::new(format!("tenant-revoked-{label}")).unwrap();
        let runner = RunnerId::new(format!("runner-revoked-{label}")).unwrap();
        let fingerprint = CertificateFingerprint::new([0x55; 32]);
        let policy = [0x56; 32];
        let identity = verified_software_identity(0x57, 0x58);
        let principal =
            enrolled_store(&store, &tenant, &runner, fingerprint, policy, identity).await;
        let capability = store.resolve_active_runner(&principal, NOW).await.unwrap();

        match revocation {
            Revocation::Tenant => store.disable_tenant(&tenant, NOW + 1).await.unwrap(),
            Revocation::Runner => store.revoke_runner(&runner, NOW + 1).await.unwrap(),
            Revocation::Certificate => store
                .revoke_certificate(fingerprint, NOW + 1)
                .await
                .unwrap(),
            Revocation::Binding => store
                .revoke_attestation_binding(
                    &tenant,
                    &runner,
                    &policy,
                    &binding_selector(&identity),
                    NOW + 1,
                )
                .await
                .unwrap(),
        }
        let snapshot = SnapshotId::new(format!("snapshot-revoked-{label}")).unwrap();
        let binding = NewSnapshotBinding::new(
            snapshot.clone(),
            WorkspaceId::new(format!("workspace-revoked-{label}")).unwrap(),
            [0x59; 32],
            policy,
        );

        assert_eq!(
            store
                .record_snapshot_binding(&capability, &binding, NOW + 2)
                .await,
            Err(expected),
            "{label}"
        );
        let persisted: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM snapshot_bindings WHERE snapshot_id = $1)",
        )
        .bind(snapshot.as_str())
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(!persisted, "{label}");
    }
}

/// Detects snapshot reuse that changes an immutable authorization field.
#[tokio::test]
async fn snapshot_bindings_are_exactly_idempotent_and_global_conflicts() {
    let store = migrated_store().await;
    let tenant = TenantId::new("tenant-03").unwrap();
    let runner = RunnerId::new("runner-03").unwrap();
    let policy = [3u8; 32];
    let principal = enrolled_store(
        &store,
        &tenant,
        &runner,
        CertificateFingerprint::new([3u8; 32]),
        policy,
        verified_software_identity(0x04, 0x14),
    )
    .await;
    let authorized = store.resolve_active_runner(&principal, 10).await.unwrap();
    let snapshot = SnapshotId::new("snapshot-03").unwrap();
    let exact = NewSnapshotBinding::new(
        snapshot.clone(),
        WorkspaceId::new("workspace-03").unwrap(),
        [5u8; 32],
        policy,
    );
    assert_eq!(
        store.check_snapshot_binding(&authorized, &exact, 10).await,
        Ok(())
    );
    store
        .record_snapshot_binding(&authorized, &exact, 11)
        .await
        .unwrap();
    assert_eq!(
        store.check_snapshot_binding(&authorized, &exact, 12).await,
        Ok(())
    );
    store
        .record_snapshot_binding(&authorized, &exact, 12)
        .await
        .unwrap();
    store
        .add_attestation_binding(
            &tenant,
            &runner,
            &[7u8; 32],
            &verified_software_identity(0x04, 0x14),
            12,
        )
        .await
        .unwrap();

    for changed in [
        NewSnapshotBinding::new(
            snapshot.clone(),
            WorkspaceId::new("workspace-other").unwrap(),
            [5u8; 32],
            policy,
        ),
        NewSnapshotBinding::new(
            snapshot.clone(),
            WorkspaceId::new("workspace-03").unwrap(),
            [6u8; 32],
            policy,
        ),
        NewSnapshotBinding::new(
            snapshot.clone(),
            WorkspaceId::new("workspace-03").unwrap(),
            [5u8; 32],
            [7u8; 32],
        ),
    ] {
        assert_eq!(
            store
                .check_snapshot_binding(&authorized, &changed, 13)
                .await,
            Err(AuthorizationError::SnapshotBindingConflict)
        );
        assert_eq!(
            store
                .record_snapshot_binding(&authorized, &changed, 13)
                .await,
            Err(AuthorizationError::SnapshotBindingConflict)
        );
    }

    let other_tenant = TenantId::new("tenant-04").unwrap();
    let other_runner = RunnerId::new("runner-04").unwrap();
    let other_principal = enrolled_store(
        &store,
        &other_tenant,
        &other_runner,
        CertificateFingerprint::new([4u8; 32]),
        policy,
        verified_software_identity(0x24, 0x34),
    )
    .await;
    let other_authorized = store
        .resolve_active_runner(&other_principal, 10)
        .await
        .unwrap();
    assert_eq!(
        store
            .check_snapshot_binding(&other_authorized, &exact, 13)
            .await,
        Err(AuthorizationError::SnapshotNotAuthorized)
    );
    assert_eq!(
        store
            .record_snapshot_binding(&other_authorized, &exact, 13)
            .await,
        Err(AuthorizationError::SnapshotNotAuthorized)
    );
}

/// Detects a duplicated verified enrollment binding that does not compare immutable fields.
#[tokio::test]
async fn exact_attestation_binding_is_idempotent_but_revoke_blocks_snapshot_insert() {
    let store = migrated_store().await;
    let tenant = TenantId::new("tenant-05").unwrap();
    let runner = RunnerId::new("runner-05").unwrap();
    let fingerprint = CertificateFingerprint::new([5u8; 32]);
    let policy = [5u8; 32];
    let identity = verified_software_identity(0x06, 0x16);
    let principal = enrolled_store(&store, &tenant, &runner, fingerprint, policy, identity).await;
    store
        .add_attestation_binding(&tenant, &runner, &policy, &identity, 10)
        .await
        .unwrap();
    let authorized = store.resolve_active_runner(&principal, 10).await.unwrap();
    store
        .revoke_attestation_binding(&tenant, &runner, &policy, &binding_selector(&identity), 11)
        .await
        .unwrap();
    let binding = NewSnapshotBinding::new(
        SnapshotId::new("snapshot-05").unwrap(),
        WorkspaceId::new("workspace-05").unwrap(),
        [7u8; 32],
        policy,
    );
    assert_eq!(
        store
            .record_snapshot_binding(&authorized, &binding, 12)
            .await,
        Err(AuthorizationError::PolicyNotAuthorized)
    );
}

/// Unbind selects only the public provider and exact hash, never a raw private proof.
#[tokio::test]
async fn attestation_unbind_selector_is_exact_idempotent_and_fails_closed() {
    let store = migrated_store().await;
    let tenant = TenantId::new("tenant-unbind").unwrap();
    let runner = RunnerId::new("runner-unbind").unwrap();
    let fingerprint = CertificateFingerprint::new([0x37; 32]);
    let policy = [0x38; 32];
    let identity = verified_software_identity(0x39, 0x3a);
    enrolled_store(&store, &tenant, &runner, fingerprint, policy, identity).await;
    let exact = binding_selector(&identity);
    let wrong_provider =
        AttestationBindingSelector::new(ProviderType::SevSnp, *identity.sha256()).unwrap();
    let wrong_identity =
        AttestationBindingSelector::new(ProviderType::Software, [0x3b; 32]).unwrap();
    assert_eq!(
        store
            .revoke_attestation_binding(&tenant, &runner, &policy, &wrong_provider, NOW)
            .await,
        Err(AuthorizationError::RunnerNotAuthorized)
    );
    assert_eq!(
        store
            .revoke_attestation_binding(&tenant, &runner, &[0x3c; 32], &exact, NOW)
            .await,
        Err(AuthorizationError::RunnerNotAuthorized)
    );
    assert_eq!(
        store
            .revoke_attestation_binding(&tenant, &runner, &policy, &wrong_identity, NOW)
            .await,
        Err(AuthorizationError::RunnerNotAuthorized)
    );
    assert_eq!(
        store
            .revoke_attestation_binding(&tenant, &runner, &policy, &exact, NOW)
            .await,
        Ok(())
    );
    assert_eq!(
        store
            .revoke_attestation_binding(&tenant, &runner, &policy, &exact, NOW + 1)
            .await,
        Ok(())
    );
}

/// Detects a check-then-insert race that permits two immutable values for one snapshot.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conflicting_snapshot_race_has_one_winner() {
    let database = SnapshotRaceDatabase::new().await;
    let tenant = TenantId::new("tenant-06").unwrap();
    let runner = RunnerId::new("runner-06").unwrap();
    let policy = [6u8; 32];
    let principal = enrolled_store(
        &database.first,
        &tenant,
        &runner,
        CertificateFingerprint::new([6u8; 32]),
        policy,
        verified_software_identity(0x26, 0x36),
    )
    .await;
    let authorized = database
        .first
        .resolve_active_runner(&principal, 10)
        .await
        .unwrap();
    let one = NewSnapshotBinding::new(
        SnapshotId::new("snapshot-06").unwrap(),
        WorkspaceId::new("workspace-06a").unwrap(),
        [6u8; 32],
        policy,
    );
    let two = NewSnapshotBinding::new(
        SnapshotId::new("snapshot-06").unwrap(),
        WorkspaceId::new("workspace-06b").unwrap(),
        [6u8; 32],
        policy,
    );
    database.hold_snapshot_insert_gate().await;
    let barrier = Arc::new(Barrier::new(2));
    let first_store = database.first.clone();
    let first_runner = authorized.clone();
    let first_barrier = Arc::clone(&barrier);
    let first = tokio::spawn(async move {
        first_barrier.wait().await;
        first_store
            .record_snapshot_binding(&first_runner, &one, 11)
            .await
    });
    let second_store = database.second.clone();
    let second_barrier = Arc::clone(&barrier);
    let second = tokio::spawn(async move {
        second_barrier.wait().await;
        second_store
            .record_snapshot_binding(&authorized, &two, 11)
            .await
    });
    database.wait_for_snapshot_insert().await;
    database.release_snapshot_insert_gate().await;
    let results = [first.await.unwrap(), second.await.unwrap()];
    database.teardown().await;
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|result| **result == Err(AuthorizationError::SnapshotBindingConflict))
            .count(),
        1
    );
}

/// Concurrent retries with the same immutable binding both succeed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_exact_snapshot_inserts_are_idempotent() {
    let database = SnapshotRaceDatabase::new().await;
    let tenant = TenantId::new("tenant-exact-race").unwrap();
    let runner = RunnerId::new("runner-exact-race").unwrap();
    let policy = [0x67; 32];
    let principal = enrolled_store(
        &database.first,
        &tenant,
        &runner,
        CertificateFingerprint::new([0x68; 32]),
        policy,
        verified_software_identity(0x69, 0x6a),
    )
    .await;
    let authorized = database
        .first
        .resolve_active_runner(&principal, NOW)
        .await
        .unwrap();
    let binding = NewSnapshotBinding::new(
        SnapshotId::new("snapshot-exact-race").unwrap(),
        WorkspaceId::new("workspace-exact-race").unwrap(),
        [0x6b; 32],
        policy,
    );
    database.hold_snapshot_insert_gate().await;
    let barrier = Arc::new(Barrier::new(2));
    let first_store = database.first.clone();
    let first_runner = authorized.clone();
    let first_binding = binding.clone();
    let first_barrier = Arc::clone(&barrier);
    let first = tokio::spawn(async move {
        first_barrier.wait().await;
        first_store
            .record_snapshot_binding(&first_runner, &first_binding, NOW)
            .await
    });
    let second_store = database.second.clone();
    let second_barrier = Arc::clone(&barrier);
    let second = tokio::spawn(async move {
        second_barrier.wait().await;
        second_store
            .record_snapshot_binding(&authorized, &binding, NOW)
            .await
    });
    database.wait_for_snapshot_insert().await;
    database.release_snapshot_insert_gate().await;
    let results = [first.await.unwrap(), second.await.unwrap()];
    database.teardown().await;
    assert_eq!(results, [Ok(()), Ok(())]);
}

/// Detects migrations that rely on Rust validation while accepting malformed raw SQL data.
#[tokio::test]
async fn sql_constraints_reject_invalid_ids_and_non_sha256_digests() {
    let pool = migrated_pool().await;
    sqlx::query("INSERT INTO tenants (tenant_id,state,created_at,disabled_at) VALUES ('tenant-valid','active',1,NULL)")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO runners (runner_id,tenant_id,state,created_at,updated_at,revoked_at) VALUES ('runner-valid','tenant-valid','active',1,1,NULL)")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO snapshot_bindings (snapshot_id,tenant_id,runner_id,source_workspace_id,manifest_sha256,policy_sha256,created_at) VALUES ('snapshot-valid','tenant-valid','runner-valid','workspace-valid',$1,$2,1)")
        .bind(vec![0u8; 32])
        .bind(vec![1u8; 32])
        .execute(&pool)
        .await
        .unwrap();

    assert!(sqlx::query("INSERT INTO tenants (tenant_id,state,created_at,disabled_at) VALUES ('-bad','active',1,NULL)")
        .execute(&pool)
        .await
        .is_err());
    assert!(sqlx::query("INSERT INTO runner_certificates (certificate_sha256,runner_id,tenant_id,state,created_at,revoked_at) VALUES ($1,'runner-valid','tenant-valid','active',1,NULL)")
        .bind(vec![0u8; 31])
        .execute(&pool)
        .await
        .is_err());
    assert!(sqlx::query("INSERT INTO runner_attestation_bindings (runner_id,tenant_id,provider_type,identity_kind,identity_sha256,policy_sha256,state,created_at,revoked_at) VALUES ('runner-valid','tenant-valid','software','software_signer',$1,$2,'active',1,NULL)")
        .bind(vec![0u8; 31])
        .bind(vec![0u8; 32])
        .execute(&pool)
        .await
        .is_err());
    assert!(sqlx::query("INSERT INTO restore_grants (grant_id,tenant_id,runner_id,snapshot_id,destination_workspace_id,state,not_before,expires_at,created_at,revoked_at) VALUES ('grant-valid','tenant-valid','runner-valid','snapshot-valid','workspace-valid','active',1,3602,1,NULL)")
        .execute(&pool)
        .await
        .is_err());
}

/// Provider wire values and identity kinds are constrained as one verified identity contract.
#[tokio::test]
async fn sql_constraints_enforce_provider_and_identity_kind_consistency() {
    let pool = migrated_pool().await;
    sqlx::query("INSERT INTO tenants (tenant_id,state,created_at,disabled_at) VALUES ('tenant-provider','active',1,NULL)")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO runners (runner_id,tenant_id,state,created_at,updated_at,revoked_at) VALUES ('runner-provider','tenant-provider','active',1,1,NULL)")
        .execute(&pool)
        .await
        .unwrap();
    for (provider_type, identity_kind, identity) in [
        ("software", "sev_snp_guest", 0x71u8),
        ("sev_snp", "software_signer", 0x72u8),
    ] {
        assert!(sqlx::query("INSERT INTO runner_attestation_bindings (runner_id,tenant_id,provider_type,identity_kind,identity_sha256,policy_sha256,state,created_at,revoked_at) VALUES ('runner-provider','tenant-provider',$1,$2,$3,$4,'active',1,NULL)")
            .bind(provider_type)
            .bind(identity_kind)
            .bind(vec![identity; 32])
            .bind(vec![0x73u8; 32])
            .execute(&pool)
            .await
            .is_err());
    }
}

/// Store insertion persists the provider type and identity kind from verified evidence.
#[tokio::test]
async fn verified_identity_populates_design_provider_and_identity_values() {
    let (store, pool) = migrated_store_and_pool().await;
    let tenant = TenantId::new("tenant-provider-values").unwrap();
    let runner = RunnerId::new("runner-provider-values").unwrap();
    let policy = [0x74; 32];
    let identity = verified_software_identity(0x75, 0x76);
    store.create_tenant(&tenant, NOW).await.unwrap();
    store.create_runner(&tenant, &runner, NOW).await.unwrap();
    store
        .add_attestation_binding(&tenant, &runner, &policy, &identity, NOW)
        .await
        .unwrap();
    let values: (String, String) =
        sqlx::query_as("SELECT provider_type, identity_kind FROM runner_attestation_bindings")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        values,
        ("software".to_owned(), "software_signer".to_owned())
    );
}

enum StaleCapabilityRevocation {
    Certificate,
    AttestationBinding,
}

async fn stale_capability_cannot_persist_snapshot(revocation: StaleCapabilityRevocation) {
    let (store, pool) = migrated_store_and_pool().await;
    let tenant = TenantId::new("tenant-stale-wrap").unwrap();
    let runner = RunnerId::new("runner-stale-wrap").unwrap();
    let fingerprint = CertificateFingerprint::new([0x77; 32]);
    let policy = [0x78; 32];
    let identity = verified_software_identity(0x79, 0x7a);
    let principal = enrolled_store(&store, &tenant, &runner, fingerprint, policy, identity).await;
    let capability = store.resolve_active_runner(&principal, NOW).await.unwrap();
    let expected = match revocation {
        StaleCapabilityRevocation::Certificate => {
            store
                .revoke_certificate(fingerprint, NOW + 1)
                .await
                .unwrap();
            AuthorizationError::RunnerNotAuthorized
        }
        StaleCapabilityRevocation::AttestationBinding => {
            store
                .revoke_attestation_binding(
                    &tenant,
                    &runner,
                    &policy,
                    &binding_selector(&identity),
                    NOW + 1,
                )
                .await
                .unwrap();
            AuthorizationError::PolicyNotAuthorized
        }
    };
    let snapshot = SnapshotId::new("snapshot-stale-wrap").unwrap();
    let binding = NewSnapshotBinding::new(
        snapshot.clone(),
        WorkspaceId::new("workspace-stale-wrap").unwrap(),
        [0x7b; 32],
        policy,
    );
    // The inexpensive pre-wrap check is also a request-time authorization
    // boundary. It must not let a capability resolved before a lifecycle
    // transition reach KMS.
    assert_eq!(
        store
            .check_snapshot_binding(&capability, &binding, NOW + 2)
            .await,
        Err(expected)
    );
    assert_eq!(
        store
            .record_snapshot_binding(&capability, &binding, NOW + 2)
            .await,
        Err(expected)
    );
    let persisted: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM snapshot_bindings WHERE snapshot_id = $1)",
    )
    .bind(snapshot.as_str())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!persisted);
}

/// A stale runner capability has one stable denial class at every wrap-time
/// authorization boundary. The state belongs to the authenticated runner, so
/// reporting a disabled tenant does not create an existence oracle.
#[tokio::test]
async fn check_snapshot_binding_rechecks_runner_and_tenant_lifecycle() {
    for (name, disable_tenant, expected) in [
        (
            "suspended-runner",
            false,
            AuthorizationError::RunnerNotAuthorized,
        ),
        (
            "disabled-tenant",
            true,
            AuthorizationError::TenantNotAuthorized,
        ),
    ] {
        let fixture = ReleaseFixture::new(name).await;
        let runner = fixture.authorized_runner().await;
        if disable_tenant {
            fixture
                .store
                .disable_tenant(&fixture.tenant, NOW + 1)
                .await
                .unwrap();
        } else {
            fixture
                .store
                .suspend_runner(&fixture.runner, NOW + 1)
                .await
                .unwrap();
        }
        let binding = NewSnapshotBinding::new(
            fixture.snapshot.clone(),
            WorkspaceId::new(format!("workspace-{name}")).unwrap(),
            fixture.manifest,
            fixture.policy,
        );
        assert_eq!(
            fixture
                .store
                .check_snapshot_binding(&runner, &binding, NOW + 2)
                .await,
            Err(expected),
            "{name}"
        );
    }
}

/// The post-KMS recheck denies a stale certificate capability and leaves no binding behind.
#[tokio::test]
async fn stale_certificate_capability_cannot_record_a_snapshot() {
    stale_capability_cannot_persist_snapshot(StaleCapabilityRevocation::Certificate).await;
}

/// The post-KMS recheck denies a stale attestation-binding capability and leaves no binding behind.
#[tokio::test]
async fn stale_attestation_capability_cannot_record_a_snapshot() {
    stale_capability_cannot_persist_snapshot(StaleCapabilityRevocation::AttestationBinding).await;
}

/// Proves that release uses an opaque identity returned by the real verifier,
/// then matches every durable release field and its exact authenticated runner.
#[tokio::test]
async fn release_requires_exact_verified_identity_and_durable_binding_matrix() {
    let fixture = ReleaseFixture::new("release-matrix").await;
    let runner = fixture.authorized_runner().await;
    let request = ReleaseFixture::release_request(
        &fixture.snapshot,
        &fixture.destination_workspace,
        &fixture.manifest,
        &fixture.policy,
        &fixture.identity,
    );
    assert_eq!(
        fixture
            .store
            .authorize_release(&runner, &request, NOW + 150)
            .await,
        Ok(())
    );

    let changed_identity = verified_software_identity(0x46, 0x47);
    let changed_snapshot = SnapshotId::new("snapshot-other").unwrap();
    let changed_workspace = WorkspaceId::new("destination-other").unwrap();
    let changed_manifest = [0x48; 32];
    let changed_policy = [0x49; 32];
    for (name, request, expected) in [
        (
            "identity not enrolled",
            ReleaseFixture::release_request(
                &fixture.snapshot,
                &fixture.destination_workspace,
                &fixture.manifest,
                &fixture.policy,
                &changed_identity,
            ),
            AuthorizationError::RunnerNotAuthorized,
        ),
        (
            "policy differs from immutable snapshot",
            ReleaseFixture::release_request(
                &fixture.snapshot,
                &fixture.destination_workspace,
                &fixture.manifest,
                &changed_policy,
                &fixture.identity,
            ),
            AuthorizationError::SnapshotNotAuthorized,
        ),
        (
            "manifest differs from immutable snapshot",
            ReleaseFixture::release_request(
                &fixture.snapshot,
                &fixture.destination_workspace,
                &changed_manifest,
                &fixture.policy,
                &fixture.identity,
            ),
            AuthorizationError::SnapshotNotAuthorized,
        ),
        (
            "snapshot is absent",
            ReleaseFixture::release_request(
                &changed_snapshot,
                &fixture.destination_workspace,
                &fixture.manifest,
                &fixture.policy,
                &fixture.identity,
            ),
            AuthorizationError::SnapshotNotAuthorized,
        ),
        (
            "destination has no grant",
            ReleaseFixture::release_request(
                &fixture.snapshot,
                &changed_workspace,
                &fixture.manifest,
                &fixture.policy,
                &fixture.identity,
            ),
            AuthorizationError::RestoreNotAuthorized,
        ),
    ] {
        assert_eq!(
            fixture
                .store
                .authorize_release(&runner, &request, NOW + 150)
                .await,
            Err(expected),
            "{name}"
        );
    }

    let peer_runner = RunnerId::new("runner-peer").unwrap();
    let peer_fingerprint = CertificateFingerprint::new([0x4a; 32]);
    fixture
        .store
        .create_runner(&fixture.tenant, &peer_runner, NOW)
        .await
        .unwrap();
    fixture
        .store
        .add_certificate(&fixture.tenant, &peer_runner, peer_fingerprint, NOW)
        .await
        .unwrap();
    fixture
        .store
        .add_attestation_binding(
            &fixture.tenant,
            &peer_runner,
            &fixture.policy,
            &fixture.identity,
            NOW,
        )
        .await
        .unwrap();
    let peer_principal = ClientPrincipal::from_fingerprint(*peer_fingerprint.as_bytes());
    let peer_authorized = fixture
        .store
        .resolve_active_runner(&peer_principal, NOW + 150)
        .await
        .unwrap();
    assert_eq!(
        fixture
            .store
            .authorize_release(&peer_authorized, &request, NOW + 150)
            .await,
        Err(AuthorizationError::RestoreNotAuthorized)
    );

    let other_tenant = TenantId::new("tenant-other").unwrap();
    let other_runner = RunnerId::new("runner-other").unwrap();
    let other_fingerprint = CertificateFingerprint::new([0x4b; 32]);
    fixture
        .store
        .create_tenant(&other_tenant, NOW)
        .await
        .unwrap();
    fixture
        .store
        .create_runner(&other_tenant, &other_runner, NOW)
        .await
        .unwrap();
    fixture
        .store
        .add_certificate(&other_tenant, &other_runner, other_fingerprint, NOW)
        .await
        .unwrap();
    fixture
        .store
        .add_attestation_binding(
            &other_tenant,
            &other_runner,
            &fixture.policy,
            &fixture.identity,
            NOW,
        )
        .await
        .unwrap();
    let other_principal = ClientPrincipal::from_fingerprint(*other_fingerprint.as_bytes());
    let other_authorized = fixture
        .store
        .resolve_active_runner(&other_principal, NOW + 150)
        .await
        .unwrap();
    assert_eq!(
        fixture
            .store
            .authorize_release(&other_authorized, &request, NOW + 150)
            .await,
        Err(AuthorizationError::SnapshotNotAuthorized)
    );
}

/// Covers every grant lifetime boundary and the exact half-open release window.
#[tokio::test]
async fn grant_ttl_and_release_time_boundaries_are_enforced() {
    let fixture = ReleaseFixture::new("grant-bounds").await;
    let one_second = GrantId::new("grant-one-second").unwrap();
    let one_hour = GrantId::new("grant-one-hour").unwrap();
    let one_second_workspace = WorkspaceId::new("one-second-workspace").unwrap();
    let one_hour_workspace = WorkspaceId::new("one-hour-workspace").unwrap();
    for (grant, expires_at, workspace) in [
        (&one_second, NOW + 1, &one_second_workspace),
        (&one_hour, NOW + 3_600, &one_hour_workspace),
    ] {
        assert_eq!(
            fixture
                .store
                .issue_grant(
                    grant,
                    &fixture.tenant,
                    &fixture.runner,
                    &fixture.snapshot,
                    workspace,
                    NOW,
                    expires_at,
                    NOW,
                )
                .await,
            Ok(())
        );
    }
    for (grant, not_before, expires_at) in [
        (GrantId::new("grant-zero").unwrap(), NOW, NOW),
        (GrantId::new("grant-over").unwrap(), NOW, NOW + 3_601),
        (GrantId::new("grant-equal").unwrap(), NOW + 20, NOW + 20),
        (GrantId::new("grant-inverted").unwrap(), NOW + 20, NOW + 19),
    ] {
        assert_eq!(
            fixture
                .store
                .issue_grant(
                    &grant,
                    &fixture.tenant,
                    &fixture.runner,
                    &fixture.snapshot,
                    &fixture.destination_workspace,
                    not_before,
                    expires_at,
                    NOW,
                )
                .await,
            Err(AuthorizationError::InvalidInput)
        );
    }

    let runner = fixture.authorized_runner().await;
    let request = ReleaseFixture::release_request(
        &fixture.snapshot,
        &fixture.destination_workspace,
        &fixture.manifest,
        &fixture.policy,
        &fixture.identity,
    );
    for now in [NOW + 100, NOW + 199] {
        assert_eq!(
            fixture
                .store
                .authorize_release(&runner, &request, now)
                .await,
            Ok(())
        );
    }
    for now in [NOW + 99, NOW + 200] {
        assert_eq!(
            fixture
                .store
                .authorize_release(&runner, &request, now)
                .await,
            Err(AuthorizationError::RestoreNotAuthorized)
        );
    }

    assert_eq!(
        fixture.store.revoke_grant(&fixture.grant, NOW + 150).await,
        Ok(())
    );
    assert_eq!(
        fixture
            .store
            .authorize_release(&runner, &request, NOW + 150)
            .await,
        Err(AuthorizationError::RestoreNotAuthorized)
    );
    assert_eq!(
        fixture
            .store
            .issue_grant(
                &fixture.grant,
                &fixture.tenant,
                &fixture.runner,
                &fixture.snapshot,
                &fixture.destination_workspace,
                NOW + 100,
                NOW + 200,
                NOW,
            )
            .await,
        Err(AuthorizationError::RunnerNotAuthorized)
    );
}

/// Proves each lifecycle state is enforced at request time and cannot revive a terminal record.
#[tokio::test]
async fn lifecycle_state_matrix_blocks_release_and_enforces_terminal_states() {
    let disabled = ReleaseFixture::new("disabled-tenant").await;
    let disabled_runner = disabled.authorized_runner().await;
    let disabled_request = ReleaseFixture::release_request(
        &disabled.snapshot,
        &disabled.destination_workspace,
        &disabled.manifest,
        &disabled.policy,
        &disabled.identity,
    );
    disabled
        .store
        .disable_tenant(&disabled.tenant, NOW)
        .await
        .unwrap();
    assert_eq!(
        disabled
            .store
            .authorize_release(&disabled_runner, &disabled_request, NOW + 150)
            .await,
        Err(AuthorizationError::TenantNotAuthorized)
    );
    assert_eq!(
        disabled.store.create_tenant(&disabled.tenant, NOW).await,
        Err(AuthorizationError::RunnerNotAuthorized)
    );

    let runner_state = ReleaseFixture::new("runner-state").await;
    runner_state
        .store
        .suspend_runner(&runner_state.runner, NOW)
        .await
        .unwrap();
    assert_eq!(
        runner_state
            .store
            .resolve_active_runner(&runner_state.principal, NOW)
            .await,
        Err(AuthorizationError::RunnerNotAuthorized)
    );
    runner_state
        .store
        .activate_runner(&runner_state.runner, NOW)
        .await
        .unwrap();
    assert!(
        runner_state
            .store
            .resolve_active_runner(&runner_state.principal, NOW)
            .await
            .is_ok()
    );
    runner_state
        .store
        .revoke_runner(&runner_state.runner, NOW)
        .await
        .unwrap();
    let revoked_request = ReleaseFixture::release_request(
        &runner_state.snapshot,
        &runner_state.destination_workspace,
        &runner_state.manifest,
        &runner_state.policy,
        &runner_state.identity,
    );
    let previously_resolved = cp_api::authorization::AuthorizedRunner::new(
        runner_state.tenant.clone(),
        runner_state.runner.clone(),
        cp_api::authorization::RunnerCertificateIdentity::MutualTls(runner_state.fingerprint),
    );
    assert_eq!(
        runner_state
            .store
            .authorize_release(&previously_resolved, &revoked_request, NOW + 150)
            .await,
        Err(AuthorizationError::RunnerNotAuthorized)
    );
    for result in [
        runner_state
            .store
            .activate_runner(&runner_state.runner, NOW)
            .await,
        runner_state
            .store
            .suspend_runner(&runner_state.runner, NOW)
            .await,
    ] {
        assert_eq!(result, Err(AuthorizationError::RunnerNotAuthorized));
    }

    let certificate = ReleaseFixture::new("certificate-state").await;
    certificate
        .store
        .revoke_certificate(certificate.fingerprint, NOW)
        .await
        .unwrap();
    assert_eq!(
        certificate
            .store
            .resolve_active_runner(&certificate.principal, NOW)
            .await,
        Err(AuthorizationError::RunnerNotAuthorized)
    );
    assert_eq!(
        certificate
            .store
            .add_certificate(
                &certificate.tenant,
                &certificate.runner,
                certificate.fingerprint,
                NOW
            )
            .await,
        Err(AuthorizationError::RunnerNotAuthorized)
    );

    let attestation = ReleaseFixture::new("binding-state").await;
    let attestation_runner = attestation.authorized_runner().await;
    let attestation_request = ReleaseFixture::release_request(
        &attestation.snapshot,
        &attestation.destination_workspace,
        &attestation.manifest,
        &attestation.policy,
        &attestation.identity,
    );
    attestation
        .store
        .revoke_attestation_binding(
            &attestation.tenant,
            &attestation.runner,
            &attestation.policy,
            &binding_selector(&attestation.identity),
            NOW,
        )
        .await
        .unwrap();
    assert_eq!(
        attestation
            .store
            .authorize_release(&attestation_runner, &attestation_request, NOW + 150)
            .await,
        Err(AuthorizationError::PolicyNotAuthorized)
    );
    assert_eq!(
        attestation
            .store
            .add_attestation_binding(
                &attestation.tenant,
                &attestation.runner,
                &attestation.policy,
                &attestation.identity,
                NOW,
            )
            .await,
        Err(AuthorizationError::RunnerNotAuthorized)
    );
}

/// Raw SQL cannot mismatch a child row's tenant with its referenced runner or snapshot.
#[tokio::test]
async fn sql_constraints_reject_all_cross_tenant_relationships() {
    let pool = migrated_pool().await;
    sqlx::query("INSERT INTO tenants (tenant_id,state,created_at,disabled_at) VALUES ('tenant-a','active',1,NULL),('tenant-b','active',1,NULL)")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO runners (runner_id,tenant_id,state,created_at,updated_at,revoked_at) VALUES ('runner-a','tenant-a','active',1,1,NULL),('runner-b','tenant-b','active',1,1,NULL)")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO snapshot_bindings (snapshot_id,tenant_id,runner_id,source_workspace_id,manifest_sha256,policy_sha256,created_at) VALUES ('snapshot-a','tenant-a','runner-a','workspace-a',$1,$2,1)")
        .bind(vec![0x51u8; 32])
        .bind(vec![0x52u8; 32])
        .execute(&pool)
        .await
        .unwrap();

    assert!(sqlx::query("INSERT INTO runner_certificates (certificate_sha256,runner_id,tenant_id,state,created_at,revoked_at) VALUES ($1,'runner-a','tenant-b','active',1,NULL)")
        .bind(vec![0x53; 32])
        .execute(&pool)
        .await
        .is_err());
    assert!(sqlx::query("INSERT INTO runner_attestation_bindings (runner_id,tenant_id,provider_type,identity_kind,identity_sha256,policy_sha256,state,created_at,revoked_at) VALUES ('runner-a','tenant-b','software','software_signer',$1,$2,'active',1,NULL)")
        .bind(vec![0x54; 32])
        .bind(vec![0x55; 32])
        .execute(&pool)
        .await
        .is_err());
    assert!(sqlx::query("INSERT INTO snapshot_bindings (snapshot_id,tenant_id,runner_id,source_workspace_id,manifest_sha256,policy_sha256,created_at) VALUES ('snapshot-b','tenant-b','runner-a','workspace-b',$1,$2,1)")
        .bind(vec![0x56; 32])
        .bind(vec![0x57; 32])
        .execute(&pool)
        .await
        .is_err());
    assert!(sqlx::query("INSERT INTO restore_grants (grant_id,tenant_id,runner_id,snapshot_id,destination_workspace_id,state,not_before,expires_at,created_at,revoked_at) VALUES ('grant-runner-mismatch','tenant-b','runner-a','snapshot-a','workspace-b','active',1,2,1,NULL)")
        .execute(&pool)
        .await
        .is_err());
    assert!(sqlx::query("INSERT INTO restore_grants (grant_id,tenant_id,runner_id,snapshot_id,destination_workspace_id,state,not_before,expires_at,created_at,revoked_at) VALUES ('grant-snapshot-mismatch','tenant-b','runner-b','snapshot-a','workspace-b','active',1,2,1,NULL)")
        .execute(&pool)
        .await
        .is_err());
}

/// A closed backing pool maps request-time dependency failure to the fixed, non-sensitive error.
#[tokio::test]
async fn request_time_database_outage_is_unavailable_without_driver_details() {
    let (store, pool) = migrated_store_and_pool().await;
    pool.close().await;

    let runner = cp_api::authorization::AuthorizedRunner::new(
        TenantId::new("tenant-outage").unwrap(),
        RunnerId::new("runner-outage").unwrap(),
        cp_api::authorization::RunnerCertificateIdentity::MutualTls(CertificateFingerprint::new(
            [0x61; 32],
        )),
    );
    let snapshot = SnapshotId::new("snapshot-outage").unwrap();
    let workspace = WorkspaceId::new("workspace-outage").unwrap();
    let manifest = [0x62; 32];
    let policy = [0x63; 32];
    let identity = verified_software_identity(0x64, 0x65);
    let binding = NewSnapshotBinding::new(snapshot.clone(), workspace.clone(), manifest, policy);
    let release = ReleaseAuthorization::new(&snapshot, &workspace, &manifest, &policy, &identity);
    let errors = [
        store
            .resolve_active_runner(&ClientPrincipal::from_fingerprint([0x61; 32]), NOW)
            .await
            .map(|_| ()),
        store.require_policy_binding(&runner, &policy, NOW).await,
        store.check_snapshot_binding(&runner, &binding, NOW).await,
        store.record_snapshot_binding(&runner, &binding, NOW).await,
        store.authorize_release(&runner, &release, NOW).await,
    ];
    for result in errors {
        let error = result.expect_err("closed PostgreSQL pool is unavailable");
        assert_eq!(error, AuthorizationError::Unavailable);
        let rendered = error.to_string();
        assert_eq!(rendered, "authorization unavailable");
        for forbidden in ["postgres", "sql", "url", "password", "driver", "55432"] {
            assert!(
                !rendered.to_ascii_lowercase().contains(forbidden),
                "{rendered}"
            );
        }
    }
}

/// Administrative PostgreSQL failures use the same stable unavailable error as request-time work.
#[tokio::test]
async fn administrative_database_outage_is_unavailable_without_driver_details() {
    let (store, pool) = migrated_store_and_pool().await;
    pool.close().await;
    let tenant = TenantId::new("tenant-admin-outage").unwrap();
    let runner = RunnerId::new("runner-admin-outage").unwrap();
    let snapshot = SnapshotId::new("snapshot-admin-outage").unwrap();
    let workspace = WorkspaceId::new("workspace-admin-outage").unwrap();
    let errors = [
        store.create_tenant(&tenant, NOW).await,
        store
            .revoke_certificate(CertificateFingerprint::new([0x81; 32]), NOW)
            .await,
        store
            .issue_grant(
                &GrantId::new("grant-admin-outage").unwrap(),
                &tenant,
                &runner,
                &snapshot,
                &workspace,
                NOW,
                NOW + 1,
                NOW,
            )
            .await,
    ];
    for result in errors {
        let error = result.expect_err("closed PostgreSQL pool is unavailable");
        assert_eq!(error, AuthorizationError::Unavailable);
        assert_eq!(error.to_string(), "authorization unavailable");
    }
}
