//! Live PostgreSQL authorization-store tests.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::env;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use cp_api::auth::ClientPrincipal;
use cp_api::authorization::{
    AttestationBindingSelector, AuthorizationError, CertificateFingerprint, GrantId,
    NewSnapshotBinding, ReleaseAuthorization, RunnerAuthorizer, RunnerId, SnapshotId, TenantId,
    WorkspaceId,
};
use cp_attestation::{
    EvidenceRequest, Measurement, Nonce, ProviderType, SealingPolicy, SealingTrustAnchor,
    VerifiedAttestationIdentity, verify_runner_evidence,
};
use cp_postgres::PostgresAuthorizationStore;
use ed25519_dalek::SigningKey;
use ne_attestation::{AttestationProvider, SoftwareProvider};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tokio::sync::Barrier;
use tokio::time::{Duration, sleep, timeout};

static NEXT_VALUE: AtomicU64 = AtomicU64::new(0);
const NOW: i64 = 1_700_000_000;
const SNAPSHOT_RACE_LOCK: i64 = 0x4e45_5241;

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

    async fn wait_for_both_snapshot_inserts(&self) {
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
                if waiting == 2 {
                    return;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("both snapshot inserts wait at the test gate");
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

fn binding_selector(identity: &VerifiedAttestationIdentity) -> AttestationBindingSelector {
    AttestationBindingSelector::new(identity.provider_type(), *identity.sha256())
        .expect("verified identity has a supported provider")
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
        Err(AuthorizationError::Denied)
    );
    store.activate_runner(&runner, 12).await.unwrap();
    store.revoke_certificate(fingerprint, 13).await.unwrap();
    assert_eq!(
        store.resolve_active_runner(&principal, 13).await,
        Err(AuthorizationError::Denied)
    );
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
        Err(AuthorizationError::Denied)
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
        Err(AuthorizationError::Denied)
    );
    assert_eq!(
        store
            .add_certificate(&tenant, &other_runner, fingerprint, NOW + 11)
            .await,
        Err(AuthorizationError::Denied)
    );
    assert_eq!(
        store
            .add_attestation_binding(&other_tenant, &runner, &policy, &identity, NOW + 11)
            .await,
        Err(AuthorizationError::Denied)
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
        Err(AuthorizationError::Denied)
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
        Err(AuthorizationError::Denied)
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
        Err(AuthorizationError::Denied)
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
        Err(AuthorizationError::Denied)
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
        Err(AuthorizationError::Denied)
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
        Err(AuthorizationError::Denied)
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
        Err(AuthorizationError::Denied)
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
        Err(AuthorizationError::Denied)
    );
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
    store
        .record_snapshot_binding(&authorized, &exact, 11)
        .await
        .unwrap();
    store
        .record_snapshot_binding(&authorized, &exact, 12)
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
            .record_snapshot_binding(&other_authorized, &exact, 13)
            .await,
        Err(AuthorizationError::Denied)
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
        Err(AuthorizationError::Denied)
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
        Err(AuthorizationError::Denied)
    );
    assert_eq!(
        store
            .revoke_attestation_binding(&tenant, &runner, &[0x3c; 32], &exact, NOW)
            .await,
        Err(AuthorizationError::Denied)
    );
    assert_eq!(
        store
            .revoke_attestation_binding(&tenant, &runner, &policy, &wrong_identity, NOW)
            .await,
        Err(AuthorizationError::Denied)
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
    database.wait_for_both_snapshot_inserts().await;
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
    database.wait_for_both_snapshot_inserts().await;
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
    sqlx::query("INSERT INTO runners (runner_id,tenant_id,state,created_at,revoked_at) VALUES ('runner-valid','tenant-valid','active',1,NULL)")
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
    sqlx::query("INSERT INTO runners (runner_id,tenant_id,state,created_at,revoked_at) VALUES ('runner-provider','tenant-provider','active',1,NULL)")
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
    match revocation {
        StaleCapabilityRevocation::Certificate => {
            store
                .revoke_certificate(fingerprint, NOW + 1)
                .await
                .unwrap();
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
        }
    }
    let snapshot = SnapshotId::new("snapshot-stale-wrap").unwrap();
    let binding = NewSnapshotBinding::new(
        snapshot.clone(),
        WorkspaceId::new("workspace-stale-wrap").unwrap(),
        [0x7b; 32],
        policy,
    );
    assert_eq!(
        store
            .record_snapshot_binding(&capability, &binding, NOW + 2)
            .await,
        Err(AuthorizationError::Denied)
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
    for request in [
        ReleaseFixture::release_request(
            &fixture.snapshot,
            &fixture.destination_workspace,
            &fixture.manifest,
            &fixture.policy,
            &changed_identity,
        ),
        ReleaseFixture::release_request(
            &fixture.snapshot,
            &fixture.destination_workspace,
            &fixture.manifest,
            &changed_policy,
            &fixture.identity,
        ),
        ReleaseFixture::release_request(
            &fixture.snapshot,
            &fixture.destination_workspace,
            &changed_manifest,
            &fixture.policy,
            &fixture.identity,
        ),
        ReleaseFixture::release_request(
            &changed_snapshot,
            &fixture.destination_workspace,
            &fixture.manifest,
            &fixture.policy,
            &fixture.identity,
        ),
        ReleaseFixture::release_request(
            &fixture.snapshot,
            &changed_workspace,
            &fixture.manifest,
            &fixture.policy,
            &fixture.identity,
        ),
    ] {
        assert_eq!(
            fixture
                .store
                .authorize_release(&runner, &request, NOW + 150)
                .await,
            Err(AuthorizationError::Denied)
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
        Err(AuthorizationError::Denied)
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
        Err(AuthorizationError::Denied)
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
            Err(AuthorizationError::Denied)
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
        Err(AuthorizationError::Denied)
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
        Err(AuthorizationError::Denied)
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
        Err(AuthorizationError::Denied)
    );
    assert_eq!(
        disabled.store.create_tenant(&disabled.tenant, NOW).await,
        Err(AuthorizationError::Denied)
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
        Err(AuthorizationError::Denied)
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
        Err(AuthorizationError::Denied)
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
        assert_eq!(result, Err(AuthorizationError::Denied));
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
        Err(AuthorizationError::Denied)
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
        Err(AuthorizationError::Denied)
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
        Err(AuthorizationError::Denied)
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
        Err(AuthorizationError::Denied)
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
    sqlx::query("INSERT INTO runners (runner_id,tenant_id,state,created_at,revoked_at) VALUES ('runner-a','tenant-a','active',1,NULL),('runner-b','tenant-b','active',1,NULL)")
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
