//! PostgreSQL implementation of durable runner authorization.

use cp_api::auth::ClientPrincipal;
use cp_api::authorization::{
    AttestationBindingSelector, AuthorizationError, AuthorizedRunner, CertificateFingerprint,
    GrantId, NewSnapshotBinding, ReleaseAuthorization, RunnerAuthorizer, RunnerCertificateIdentity,
    RunnerId, TenantId, WorkspaceId,
};
use cp_attestation::{IdentityKind, ProviderType, VerifiedAttestationIdentity};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Transaction};

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// Durable authorization store. Administrative mutations are explicit methods;
/// the [`RunnerAuthorizer`] port remains request-time only.
#[derive(Clone, Debug)]
pub struct PostgresAuthorizationStore {
    pool: PgPool,
}

/// Outcome classes for a verified administrative attestation bind.
#[derive(Debug)]
pub enum BindAttestationError {
    /// The verified evidence nonce was already spent by a different bind.
    Replay,
    /// A durable authorization or dependency check failed.
    Authorization(AuthorizationError),
}

impl From<AuthorizationError> for BindAttestationError {
    fn from(value: AuthorizationError) -> Self {
        Self::Authorization(value)
    }
}

impl PostgresAuthorizationStore {
    /// Construct from an existing connection pool.
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
    /// Connect without applying migrations.
    pub async fn connect(url: &str) -> Result<Self, AuthorizationError> {
        PgPool::connect(url)
            .await
            .map(Self::new)
            .map_err(|_| AuthorizationError::Unavailable)
    }
    /// Apply embedded migrations for administration and isolated integration tests.
    pub async fn migrate(&self) -> Result<(), AuthorizationError> {
        MIGRATOR
            .run(&self.pool)
            .await
            .map_err(|_| AuthorizationError::Unavailable)
    }
    /// Create an active tenant, idempotently only for the same immutable record.
    pub async fn create_tenant(
        &self,
        tenant: &TenantId,
        now: i64,
    ) -> Result<(), AuthorizationError> {
        let inserted = sqlx::query("INSERT INTO tenants (tenant_id, state, created_at, disabled_at) VALUES ($1, 'active', $2, NULL) ON CONFLICT DO NOTHING").bind(tenant.as_str()).bind(now).execute(&self.pool).await.map_err(|_| AuthorizationError::Unavailable)?;
        if inserted.rows_affected() == 1 {
            return Ok(());
        }
        let matches: Option<bool> =
            sqlx::query_scalar("SELECT state = 'active' FROM tenants WHERE tenant_id = $1")
                .bind(tenant.as_str())
                .fetch_optional(&self.pool)
                .await
                .map_err(|_| AuthorizationError::Unavailable)?;
        if matches == Some(true) {
            Ok(())
        } else {
            Err(AuthorizationError::RunnerNotAuthorized)
        }
    }
    /// Disable an active tenant. Repeating a disable is idempotent.
    pub async fn disable_tenant(
        &self,
        tenant: &TenantId,
        now: i64,
    ) -> Result<(), AuthorizationError> {
        transition(&self.pool, "UPDATE tenants SET state = 'disabled', disabled_at = $2 WHERE tenant_id = $1 AND state = 'active'", tenant.as_str(), now, "SELECT state = 'disabled' FROM tenants WHERE tenant_id = $1").await
    }
    /// Enroll an active runner for an existing tenant.
    pub async fn create_runner(
        &self,
        tenant: &TenantId,
        runner: &RunnerId,
        now: i64,
    ) -> Result<(), AuthorizationError> {
        let result = sqlx::query("INSERT INTO runners (runner_id, tenant_id, state, created_at, updated_at, revoked_at) SELECT $1, $2, 'active', $3, $3, NULL WHERE EXISTS (SELECT 1 FROM tenants WHERE tenant_id = $2 AND state = 'active') ON CONFLICT DO NOTHING").bind(runner.as_str()).bind(tenant.as_str()).bind(now).execute(&self.pool).await.map_err(|_| AuthorizationError::Unavailable)?;
        if result.rows_affected() == 1 {
            return Ok(());
        }
        let exact: Option<bool> = sqlx::query_scalar(
            "SELECT r.tenant_id = $2 AND r.state = 'active' AND EXISTS ( \
             SELECT 1 FROM tenants t WHERE t.tenant_id = r.tenant_id AND t.state = 'active' \
             ) FROM runners r WHERE r.runner_id = $1",
        )
        .bind(runner.as_str())
        .bind(tenant.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| AuthorizationError::Unavailable)?;
        if exact == Some(true) {
            Ok(())
        } else {
            Err(AuthorizationError::RunnerNotAuthorized)
        }
    }
    /// Atomically enroll one verified identity for an active runner.
    ///
    /// The caller supplies only values that have already crossed their
    /// security boundaries: validated IDs, a leaf DER fingerprint, the
    /// canonical policy digest, and an opaque identity returned by verified
    /// evidence. Raw enrollment inputs never cross this store boundary.
    ///
    /// Rows are locked in the canonical lifecycle order: tenant, runner,
    /// certificate, then the exact policy binding. The same order is used by
    /// request-time record and lifecycle revocation transactions.
    pub async fn enroll_verified_runner(
        &self,
        tenant: &TenantId,
        runner: &RunnerId,
        fingerprint: CertificateFingerprint,
        policy: &[u8; 32],
        identity: &VerifiedAttestationIdentity,
        now: i64,
    ) -> Result<(), AuthorizationError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|_| AuthorizationError::Unavailable)?;

        let tenant_state: Option<String> =
            sqlx::query_scalar("SELECT state FROM tenants WHERE tenant_id = $1 FOR UPDATE")
                .bind(tenant.as_str())
                .fetch_optional(&mut *tx)
                .await
                .map_err(|_| AuthorizationError::Unavailable)?;
        match tenant_state.as_deref() {
            Some("active") => {}
            Some(_) => return Err(AuthorizationError::TenantNotAuthorized),
            None => return Err(AuthorizationError::RunnerNotAuthorized),
        }

        // The tenant lock serializes initial creation for this tenant. The
        // unique runner key resolves a simultaneous create attempt without
        // allowing a conflicting tenant assignment.
        let runner_inserted = sqlx::query(
            "INSERT INTO runners (runner_id, tenant_id, state, created_at, updated_at, revoked_at) \
             VALUES ($1, $2, 'active', $3, $3, NULL) ON CONFLICT DO NOTHING",
        )
        .bind(runner.as_str())
        .bind(tenant.as_str())
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|_| AuthorizationError::Unavailable)?;
        let runner_state: Option<(String, String)> =
            sqlx::query_as("SELECT tenant_id, state FROM runners WHERE runner_id = $1 FOR UPDATE")
                .bind(runner.as_str())
                .fetch_optional(&mut *tx)
                .await
                .map_err(|_| AuthorizationError::Unavailable)?;
        if runner_state
            .as_ref()
            .is_none_or(|(owner, state)| !(owner == tenant.as_str() && state == "active"))
        {
            return Err(AuthorizationError::RunnerNotAuthorized);
        }

        if runner_inserted.rows_affected() == 0 {
            self.require_exact_enrollment_tuple_in_transaction(
                &mut tx,
                tenant,
                runner,
                fingerprint,
                policy,
                identity,
            )
            .await?;
            return tx
                .commit()
                .await
                .map_err(|_| AuthorizationError::Unavailable);
        }

        sqlx::query(
            "INSERT INTO runner_certificates \
             (certificate_sha256, runner_id, tenant_id, state, created_at, revoked_at) \
             VALUES ($1, $2, $3, 'active', $4, NULL) ON CONFLICT DO NOTHING",
        )
        .bind(fingerprint.as_bytes().to_vec())
        .bind(runner.as_str())
        .bind(tenant.as_str())
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|_| AuthorizationError::Unavailable)?;
        let certificate_state: Option<(String, String, String)> = sqlx::query_as(
            "SELECT runner_id, tenant_id, state FROM runner_certificates \
             WHERE certificate_sha256 = $1 FOR UPDATE",
        )
        .bind(fingerprint.as_bytes().to_vec())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| AuthorizationError::Unavailable)?;
        if certificate_state
            .as_ref()
            .is_none_or(|(owner_runner, owner_tenant, state)| {
                !(owner_runner == runner.as_str()
                    && owner_tenant == tenant.as_str()
                    && state == "active")
            })
        {
            return Err(AuthorizationError::RunnerNotAuthorized);
        }

        let provider = provider_type(identity.provider_type())?;
        let kind = identity_kind(identity.kind());
        sqlx::query(
            "INSERT INTO runner_attestation_bindings \
             (runner_id, tenant_id, provider_type, identity_kind, identity_sha256, policy_sha256, \
              state, created_at, revoked_at) \
             VALUES ($1, $2, $3, $4, $5, $6, 'active', $7, NULL) ON CONFLICT DO NOTHING",
        )
        .bind(runner.as_str())
        .bind(tenant.as_str())
        .bind(provider)
        .bind(kind)
        .bind(identity.sha256().to_vec())
        .bind(policy.to_vec())
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|_| AuthorizationError::Unavailable)?;
        let binding_state: Option<(String, String, String)> = sqlx::query_as(
            "SELECT tenant_id, identity_kind, state FROM runner_attestation_bindings \
             WHERE runner_id = $1 AND policy_sha256 = $2 AND provider_type = $3 \
             AND identity_sha256 = $4 FOR UPDATE",
        )
        .bind(runner.as_str())
        .bind(policy.to_vec())
        .bind(provider)
        .bind(identity.sha256().to_vec())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| AuthorizationError::Unavailable)?;
        if binding_state
            .as_ref()
            .is_none_or(|(owner_tenant, identity_kind, state)| {
                !(owner_tenant == tenant.as_str() && identity_kind == kind && state == "active")
            })
        {
            return Err(AuthorizationError::PolicyNotAuthorized);
        }

        tx.commit()
            .await
            .map_err(|_| AuthorizationError::Unavailable)
    }

    async fn require_exact_enrollment_tuple_in_transaction(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        tenant: &TenantId,
        runner: &RunnerId,
        fingerprint: CertificateFingerprint,
        policy: &[u8; 32],
        identity: &VerifiedAttestationIdentity,
    ) -> Result<(), AuthorizationError> {
        let certificate_state: Option<(String, String, String)> = sqlx::query_as(
            "SELECT runner_id, tenant_id, state FROM runner_certificates \
             WHERE certificate_sha256 = $1 FOR UPDATE",
        )
        .bind(fingerprint.as_bytes().to_vec())
        .fetch_optional(&mut **tx)
        .await
        .map_err(|_| AuthorizationError::Unavailable)?;
        if certificate_state
            .as_ref()
            .is_none_or(|(owner_runner, owner_tenant, state)| {
                !(owner_runner == runner.as_str()
                    && owner_tenant == tenant.as_str()
                    && state == "active")
            })
        {
            return Err(AuthorizationError::RunnerNotAuthorized);
        }
        let provider = provider_type(identity.provider_type())?;
        let kind = identity_kind(identity.kind());
        let binding_state: Option<(String, String, String)> = sqlx::query_as(
            "SELECT tenant_id, identity_kind, state FROM runner_attestation_bindings \
             WHERE runner_id = $1 AND policy_sha256 = $2 AND provider_type = $3 \
             AND identity_sha256 = $4 FOR UPDATE",
        )
        .bind(runner.as_str())
        .bind(policy.to_vec())
        .bind(provider)
        .bind(identity.sha256().to_vec())
        .fetch_optional(&mut **tx)
        .await
        .map_err(|_| AuthorizationError::Unavailable)?;
        if binding_state
            .as_ref()
            .is_none_or(|(owner_tenant, identity_kind, state)| {
                !(owner_tenant == tenant.as_str() && identity_kind == kind && state == "active")
            })
        {
            return Err(AuthorizationError::PolicyNotAuthorized);
        }
        Ok(())
    }
    /// Transition an active runner to suspended.
    pub async fn suspend_runner(
        &self,
        runner: &RunnerId,
        now: i64,
    ) -> Result<(), AuthorizationError> {
        transition(
            &self.pool,
            "UPDATE runners SET state = 'suspended', updated_at = $2 WHERE runner_id = $1 AND state IN ('active', 'draining')",
            runner.as_str(),
            now,
            "SELECT state = 'suspended' FROM runners WHERE runner_id = $1",
        )
        .await
    }
    /// Transition an active runner to draining without creating job intake.
    pub async fn drain_runner(
        &self,
        tenant: &TenantId,
        runner: &RunnerId,
        now: i64,
    ) -> Result<(), AuthorizationError> {
        let changed = sqlx::query(
            "UPDATE runners SET state = 'draining', updated_at = $3 \
             WHERE runner_id = $1 AND tenant_id = $2 AND state = 'active'",
        )
        .bind(runner.as_str())
        .bind(tenant.as_str())
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(|_| AuthorizationError::Unavailable)?;
        if changed.rows_affected() == 1 {
            return Ok(());
        }
        let done: Option<bool> = sqlx::query_scalar(
            "SELECT state = 'draining' FROM runners WHERE runner_id = $1 AND tenant_id = $2",
        )
        .bind(runner.as_str())
        .bind(tenant.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| AuthorizationError::Unavailable)?;
        if done == Some(true) {
            Ok(())
        } else {
            Err(AuthorizationError::RunnerNotAuthorized)
        }
    }
    /// Transition a suspended runner to active.
    pub async fn activate_runner(
        &self,
        runner: &RunnerId,
        now: i64,
    ) -> Result<(), AuthorizationError> {
        transition(
            &self.pool,
            "UPDATE runners SET state = 'active', updated_at = $2 WHERE runner_id = $1 AND state IN ('suspended', 'draining')",
            runner.as_str(),
            now,
            "SELECT state = 'active' FROM runners WHERE runner_id = $1",
        )
        .await
    }
    /// Revoke a runner terminally.
    pub async fn revoke_runner(
        &self,
        runner: &RunnerId,
        now: i64,
    ) -> Result<(), AuthorizationError> {
        let tenant: Option<String> =
            sqlx::query_scalar("SELECT tenant_id FROM runners WHERE runner_id = $1")
                .bind(runner.as_str())
                .fetch_optional(&self.pool)
                .await
                .map_err(|_| AuthorizationError::Unavailable)?;
        let Some(tenant) = tenant else {
            return Err(AuthorizationError::RunnerNotAuthorized);
        };
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|_| AuthorizationError::Unavailable)?;
        lock_lifecycle_tenant_and_runner(&mut tx, &tenant, runner.as_str()).await?;
        let changed = sqlx::query(
            "UPDATE runners SET state = 'revoked', revoked_at = $2, updated_at = $2 WHERE runner_id = $1 \
             AND state IN ('active', 'draining', 'suspended')",
        )
        .bind(runner.as_str())
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|_| AuthorizationError::Unavailable)?;
        if changed.rows_affected() == 0 {
            let revoked: Option<bool> =
                sqlx::query_scalar("SELECT state = 'revoked' FROM runners WHERE runner_id = $1")
                    .bind(runner.as_str())
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(|_| AuthorizationError::Unavailable)?;
            if revoked != Some(true) {
                return Err(AuthorizationError::RunnerNotAuthorized);
            }
        }
        tx.commit()
            .await
            .map_err(|_| AuthorizationError::Unavailable)
    }
    /// Attach an active certificate fingerprint to its exact enrolled runner.
    pub async fn add_certificate(
        &self,
        tenant: &TenantId,
        runner: &RunnerId,
        fingerprint: CertificateFingerprint,
        now: i64,
    ) -> Result<(), AuthorizationError> {
        let result = sqlx::query("INSERT INTO runner_certificates (certificate_sha256, runner_id, tenant_id, state, created_at, revoked_at) SELECT $1, $2, $3, 'active', $4, NULL WHERE EXISTS (SELECT 1 FROM runners r JOIN tenants t ON t.tenant_id = r.tenant_id WHERE r.runner_id = $2 AND r.tenant_id = $3 AND r.state = 'active' AND t.state = 'active') ON CONFLICT DO NOTHING").bind(fingerprint.as_bytes().to_vec()).bind(runner.as_str()).bind(tenant.as_str()).bind(now).execute(&self.pool).await.map_err(|_| AuthorizationError::Unavailable)?;
        if result.rows_affected() == 1 {
            return Ok(());
        }
        let exact: Option<bool> = sqlx::query_scalar("SELECT c.runner_id = $2 AND c.tenant_id = $3 AND c.state = 'active' AND EXISTS (SELECT 1 FROM runners r JOIN tenants t ON t.tenant_id = r.tenant_id WHERE r.runner_id = c.runner_id AND r.tenant_id = c.tenant_id AND r.state = 'active' AND t.state = 'active') FROM runner_certificates c WHERE c.certificate_sha256 = $1").bind(fingerprint.as_bytes().to_vec()).bind(runner.as_str()).bind(tenant.as_str()).fetch_optional(&self.pool).await.map_err(|_| AuthorizationError::Unavailable)?;
        if exact == Some(true) {
            Ok(())
        } else {
            Err(AuthorizationError::RunnerNotAuthorized)
        }
    }
    /// Revoke an enrolled certificate terminally.
    pub async fn revoke_certificate(
        &self,
        fingerprint: CertificateFingerprint,
        now: i64,
    ) -> Result<(), AuthorizationError> {
        let owner: Option<(String, String)> = sqlx::query_as(
            "SELECT tenant_id, runner_id FROM runner_certificates WHERE certificate_sha256 = $1",
        )
        .bind(fingerprint.as_bytes().to_vec())
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| AuthorizationError::Unavailable)?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|_| AuthorizationError::Unavailable)?;
        if let Some((tenant, runner)) = owner {
            lock_lifecycle_tenant_and_runner(&mut tx, &tenant, &runner).await?;
            // The final row in the common order is this certificate. The
            // separate statements make the order independent of planner join
            // choices and hold it through the state transition.
            let _: Option<String> = sqlx::query_scalar(
                "SELECT state FROM runner_certificates WHERE certificate_sha256 = $1 \
                 AND tenant_id = $2 AND runner_id = $3 FOR UPDATE",
            )
            .bind(fingerprint.as_bytes().to_vec())
            .bind(&tenant)
            .bind(&runner)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| AuthorizationError::Unavailable)?;
        }
        let changed = sqlx::query(
            "UPDATE runner_certificates SET state = 'revoked', revoked_at = $2 \
             WHERE certificate_sha256 = $1 AND state = 'active'",
        )
        .bind(fingerprint.as_bytes().to_vec())
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|_| AuthorizationError::Unavailable)?;
        if changed.rows_affected() == 1 {
            return tx
                .commit()
                .await
                .map_err(|_| AuthorizationError::Unavailable);
        }
        let revoked: Option<bool> = sqlx::query_scalar(
            "SELECT state = 'revoked' FROM runner_certificates WHERE certificate_sha256 = $1",
        )
        .bind(fingerprint.as_bytes().to_vec())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| AuthorizationError::Unavailable)?;
        if revoked == Some(true) {
            tx.commit()
                .await
                .map_err(|_| AuthorizationError::Unavailable)
        } else {
            Err(AuthorizationError::RunnerNotAuthorized)
        }
    }
    /// Create an active verified identity binding.
    pub async fn add_attestation_binding(
        &self,
        tenant: &TenantId,
        runner: &RunnerId,
        policy: &[u8; 32],
        identity: &VerifiedAttestationIdentity,
        now: i64,
    ) -> Result<(), AuthorizationError> {
        let result = sqlx::query(
            "INSERT INTO runner_attestation_bindings \
             (runner_id, tenant_id, provider_type, identity_kind, identity_sha256, policy_sha256, \
              state, created_at, revoked_at) \
             SELECT $1, $2, $3, $4, $5, $6, 'active', $7, NULL \
             WHERE EXISTS (SELECT 1 FROM runners r JOIN tenants t ON t.tenant_id = r.tenant_id \
                           WHERE r.runner_id = $1 AND r.tenant_id = $2 \
                           AND r.state = 'active' AND t.state = 'active') \
             ON CONFLICT DO NOTHING",
        )
        .bind(runner.as_str())
        .bind(tenant.as_str())
        .bind(provider_type(identity.provider_type())?)
        .bind(identity_kind(identity.kind()))
        .bind(identity.sha256().to_vec())
        .bind(policy.to_vec())
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(|_| AuthorizationError::Unavailable)?;
        if result.rows_affected() == 1 {
            return Ok(());
        }
        let exact: Option<bool> = sqlx::query_scalar(
            "SELECT b.tenant_id = $2 AND b.state = 'active' AND EXISTS ( \
             SELECT 1 FROM runners r JOIN tenants t ON t.tenant_id = r.tenant_id \
             WHERE r.runner_id = b.runner_id AND r.tenant_id = b.tenant_id \
             AND r.state = 'active' AND t.state = 'active' \
             ) FROM runner_attestation_bindings b \
             WHERE b.runner_id = $1 AND b.provider_type = $3 AND b.identity_kind = $4 \
             AND b.identity_sha256 = $5 AND b.policy_sha256 = $6",
        )
        .bind(runner.as_str())
        .bind(tenant.as_str())
        .bind(provider_type(identity.provider_type())?)
        .bind(identity_kind(identity.kind()))
        .bind(identity.sha256().to_vec())
        .bind(policy.to_vec())
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| AuthorizationError::Unavailable)?;
        if exact == Some(true) {
            Ok(())
        } else {
            Err(AuthorizationError::RunnerNotAuthorized)
        }
    }
    /// Atomically add a verified replacement identity to an existing active
    /// runner, certificate, and policy. The caller never supplies a raw hash.
    #[allow(clippy::too_many_arguments)] // Fields map one-to-one to the verified bind transaction.
    pub async fn bind_verified_attestation(
        &self,
        tenant: &TenantId,
        runner: &RunnerId,
        fingerprint: CertificateFingerprint,
        policy: &[u8; 32],
        identity: &VerifiedAttestationIdentity,
        nonce: &[u8],
        nonce_expires_at: i64,
        now: i64,
    ) -> Result<(), BindAttestationError> {
        let provider = provider_type(identity.provider_type())?;
        let kind = identity_kind(identity.kind());
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|_| AuthorizationError::Unavailable)?;
        lock_lifecycle_tenant_and_runner(&mut tx, tenant.as_str(), runner.as_str()).await?;
        let tenant_state: Option<String> =
            sqlx::query_scalar("SELECT state FROM tenants WHERE tenant_id = $1")
                .bind(tenant.as_str())
                .fetch_optional(&mut *tx)
                .await
                .map_err(|_| AuthorizationError::Unavailable)?;
        let runner_state: Option<String> =
            sqlx::query_scalar("SELECT state FROM runners WHERE runner_id = $1 AND tenant_id = $2")
                .bind(runner.as_str())
                .bind(tenant.as_str())
                .fetch_optional(&mut *tx)
                .await
                .map_err(|_| AuthorizationError::Unavailable)?;
        match tenant_state.as_deref() {
            Some("active") => {}
            Some(_) => return Err(AuthorizationError::TenantNotAuthorized.into()),
            None => return Err(AuthorizationError::RunnerNotAuthorized.into()),
        }
        if runner_state.as_deref() != Some("active") {
            return Err(AuthorizationError::RunnerNotAuthorized.into());
        }
        let certificate: Option<bool> = sqlx::query_scalar(
            "SELECT state = 'active' FROM runner_certificates WHERE certificate_sha256 = $1 \
             AND tenant_id = $2 AND runner_id = $3 FOR UPDATE",
        )
        .bind(fingerprint.as_bytes().to_vec())
        .bind(tenant.as_str())
        .bind(runner.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| AuthorizationError::Unavailable)?;
        if certificate != Some(true) {
            return Err(AuthorizationError::RunnerNotAuthorized.into());
        }
        let active_policy: Vec<String> = sqlx::query_scalar(
            "SELECT state FROM runner_attestation_bindings WHERE tenant_id = $1 AND runner_id = $2 \
             AND policy_sha256 = $3 AND state = 'active' FOR UPDATE",
        )
        .bind(tenant.as_str())
        .bind(runner.as_str())
        .bind(policy.to_vec())
        .fetch_all(&mut *tx)
        .await
        .map_err(|_| AuthorizationError::Unavailable)?;
        if active_policy.is_empty() {
            return Err(AuthorizationError::PolicyNotAuthorized.into());
        }
        let exact: Option<String> = sqlx::query_scalar(
            "SELECT state FROM runner_attestation_bindings WHERE runner_id = $1 AND tenant_id = $2 \
             AND provider_type = $3 AND identity_kind = $4 AND identity_sha256 = $5 AND policy_sha256 = $6 FOR UPDATE",
        )
        .bind(runner.as_str())
        .bind(tenant.as_str())
        .bind(provider)
        .bind(kind)
        .bind(identity.sha256().to_vec())
        .bind(policy.to_vec())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| AuthorizationError::Unavailable)?;
        if exact.as_deref() == Some("active") {
            return tx
                .commit()
                .await
                .map_err(|_| AuthorizationError::Unavailable.into());
        }
        let nonce_digest: [u8; 32] = Sha256::digest(nonce).into();
        let claimed: Option<Vec<u8>> = sqlx::query_scalar(
            "INSERT INTO spent_attestation_nonces (nonce_sha256, expires_at, claimed_at) \
             VALUES ($1, $2, $3) ON CONFLICT (nonce_sha256) DO UPDATE \
             SET expires_at = EXCLUDED.expires_at, claimed_at = EXCLUDED.claimed_at \
             WHERE spent_attestation_nonces.expires_at < EXCLUDED.claimed_at \
             RETURNING nonce_sha256",
        )
        .bind(nonce_digest.to_vec())
        .bind(nonce_expires_at)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| AuthorizationError::Unavailable)?;
        if claimed.is_none() {
            return Err(BindAttestationError::Replay);
        }
        let inserted = sqlx::query(
            "INSERT INTO runner_attestation_bindings (runner_id, tenant_id, provider_type, identity_kind, identity_sha256, policy_sha256, state, created_at, revoked_at) \
             VALUES ($1, $2, $3, $4, $5, $6, 'active', $7, NULL) ON CONFLICT DO NOTHING",
        )
        .bind(runner.as_str()).bind(tenant.as_str()).bind(provider).bind(kind)
        .bind(identity.sha256().to_vec()).bind(policy.to_vec()).bind(now)
        .execute(&mut *tx).await.map_err(|_| AuthorizationError::Unavailable)?;
        if inserted.rows_affected() == 0 {
            return Err(AuthorizationError::RunnerNotAuthorized.into());
        }
        tx.commit()
            .await
            .map_err(|_| BindAttestationError::Authorization(AuthorizationError::Unavailable))
    }
    /// Revoke a verified identity binding terminally.
    pub async fn revoke_attestation_binding(
        &self,
        tenant: &TenantId,
        runner: &RunnerId,
        policy: &[u8; 32],
        selector: &AttestationBindingSelector,
        now: i64,
    ) -> Result<(), AuthorizationError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|_| AuthorizationError::Unavailable)?;
        // Policy bindings are the last authorization rows in the common
        // order. This writer has no certificate selector, so it takes the
        // tenant -> runner prefix before locking its exact binding.
        lock_lifecycle_tenant_and_runner(&mut tx, tenant.as_str(), runner.as_str()).await?;
        let states: Vec<String> = sqlx::query_scalar(
            "SELECT state FROM runner_attestation_bindings \
             WHERE runner_id = $1 AND tenant_id = $2 AND provider_type = $3 \
             AND identity_sha256 = $4 AND policy_sha256 = $5 FOR UPDATE",
        )
        .bind(runner.as_str())
        .bind(tenant.as_str())
        .bind(provider_type(selector.provider_type())?)
        .bind(selector.identity_sha256().to_vec())
        .bind(policy.to_vec())
        .fetch_all(&mut *tx)
        .await
        .map_err(|_| AuthorizationError::Unavailable)?;
        let Some(state) = states.first() else {
            return Err(AuthorizationError::RunnerNotAuthorized);
        };
        if states.len() != 1 {
            return Err(AuthorizationError::RunnerNotAuthorized);
        }
        if state == "revoked" {
            return tx
                .commit()
                .await
                .map_err(|_| AuthorizationError::Unavailable);
        }
        if state != "active" {
            return Err(AuthorizationError::RunnerNotAuthorized);
        }
        let changed = sqlx::query(
            "UPDATE runner_attestation_bindings SET state = 'revoked', revoked_at = $6 \
             WHERE runner_id = $1 AND tenant_id = $2 AND provider_type = $3 \
             AND identity_sha256 = $4 AND policy_sha256 = $5 AND state = 'active'",
        )
        .bind(runner.as_str())
        .bind(tenant.as_str())
        .bind(provider_type(selector.provider_type())?)
        .bind(selector.identity_sha256().to_vec())
        .bind(policy.to_vec())
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|_| AuthorizationError::Unavailable)?;
        if changed.rows_affected() != 1 {
            return Err(AuthorizationError::RunnerNotAuthorized);
        }
        tx.commit()
            .await
            .map_err(|_| AuthorizationError::Unavailable)
    }
    /// Issue an active same-runner restore grant with bounded TTL.
    #[allow(clippy::too_many_arguments)] // Administrative command fields map directly to the durable grant row.
    pub async fn issue_grant(
        &self,
        grant: &GrantId,
        tenant: &TenantId,
        runner: &RunnerId,
        snapshot: &cp_api::authorization::SnapshotId,
        workspace: &WorkspaceId,
        not_before: i64,
        expires_at: i64,
        now: i64,
    ) -> Result<(), AuthorizationError> {
        if !(1..=3600).contains(&expires_at.saturating_sub(not_before)) {
            return Err(AuthorizationError::InvalidInput);
        }
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|_| AuthorizationError::Unavailable)?;
        let result = sqlx::query(
            "INSERT INTO restore_grants \
             (grant_id, tenant_id, runner_id, snapshot_id, destination_workspace_id, state, \
              not_before, expires_at, created_at, revoked_at) \
             SELECT $1, $2, $3, $4, $5, 'active', $6, $7, $8, NULL \
             WHERE EXISTS ( \
                 SELECT 1 FROM snapshot_bindings s \
                 JOIN runners r ON r.runner_id = s.runner_id AND r.tenant_id = s.tenant_id \
                 JOIN tenants t ON t.tenant_id = r.tenant_id \
                 WHERE s.snapshot_id = $4 AND s.tenant_id = $2 AND s.runner_id = $3 \
                 AND r.state = 'active' AND t.state = 'active' \
             ) \
             ON CONFLICT DO NOTHING",
        )
        .bind(grant.as_str())
        .bind(tenant.as_str())
        .bind(runner.as_str())
        .bind(snapshot.as_str())
        .bind(workspace.as_str())
        .bind(not_before)
        .bind(expires_at)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|_| AuthorizationError::Unavailable)?;
        if result.rows_affected() == 1 {
            return tx
                .commit()
                .await
                .map_err(|_| AuthorizationError::Unavailable);
        }
        let exact: Option<bool> = sqlx::query_scalar(
            "SELECT g.tenant_id = $2 AND g.runner_id = $3 AND g.snapshot_id = $4 \
             AND g.destination_workspace_id = $5 AND g.state = 'active' \
             AND g.not_before = $6 AND g.expires_at = $7 AND EXISTS ( \
             SELECT 1 FROM runners r JOIN tenants t ON t.tenant_id = r.tenant_id \
             WHERE r.runner_id = g.runner_id AND r.tenant_id = g.tenant_id \
             AND r.state = 'active' AND t.state = 'active' \
             ) FROM restore_grants g WHERE g.grant_id = $1",
        )
        .bind(grant.as_str())
        .bind(tenant.as_str())
        .bind(runner.as_str())
        .bind(snapshot.as_str())
        .bind(workspace.as_str())
        .bind(not_before)
        .bind(expires_at)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| AuthorizationError::Unavailable)?;
        if exact == Some(true) {
            tx.commit()
                .await
                .map_err(|_| AuthorizationError::Unavailable)
        } else {
            Err(AuthorizationError::RunnerNotAuthorized)
        }
    }
    /// Revoke a restore grant terminally.
    pub async fn revoke_grant(&self, grant: &GrantId, now: i64) -> Result<(), AuthorizationError> {
        transition(&self.pool, "UPDATE restore_grants SET state='revoked', revoked_at=$2 WHERE grant_id=$1 AND state='active'", grant.as_str(), now, "SELECT state='revoked' FROM restore_grants WHERE grant_id=$1").await
    }

    /// Revalidate the certificate, runner, and tenant carried by a previously
    /// resolved capability. This is deliberately repeated after KMS work.
    async fn require_active_runner(
        &self,
        runner: &AuthorizedRunner,
    ) -> Result<(), AuthorizationError> {
        let certificate = certificate_bytes(runner)?;
        // This is a read precheck. It deliberately takes no row locks: an
        // autocommit `FOR UPDATE` would be released before the KMS operation
        // and cannot protect the later record. `record_snapshot_binding`
        // rechecks under its explicit ordered transaction locks.
        let state: Option<(String, String, String)> = sqlx::query_as(
            "SELECT t.state, r.state, c.state FROM tenants t \
             JOIN runners r ON r.tenant_id = t.tenant_id \
             JOIN runner_certificates c ON c.runner_id = r.runner_id AND c.tenant_id = r.tenant_id \
             WHERE r.runner_id = $1 AND r.tenant_id = $2 AND c.certificate_sha256 = $3",
        )
        .bind(runner.runner_id().as_str())
        .bind(runner.tenant_id().as_str())
        .bind(certificate)
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| AuthorizationError::Unavailable)?;
        classify_runner_state(state)
    }

    /// Require a live binding for the requested policy. Identity matching is
    /// intentionally later in release authorization so an enrolled policy
    /// with the wrong verified identity stays a runner denial.
    async fn require_active_policy(
        &self,
        runner: &AuthorizedRunner,
        policy: &[u8; 32],
    ) -> Result<(), AuthorizationError> {
        let active: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM runner_attestation_bindings WHERE runner_id = $1 \
             AND tenant_id = $2 AND policy_sha256 = $3 AND state = 'active')",
        )
        .bind(runner.runner_id().as_str())
        .bind(runner.tenant_id().as_str())
        .bind(policy.to_vec())
        .fetch_one(&self.pool)
        .await
        .map_err(|_| AuthorizationError::Unavailable)?;
        if active {
            Ok(())
        } else {
            Err(AuthorizationError::PolicyNotAuthorized)
        }
    }
}

fn classify_runner_state(
    state: Option<(String, String, String)>,
) -> Result<(), AuthorizationError> {
    match state {
        Some((tenant, _, _)) if tenant != "active" => Err(AuthorizationError::TenantNotAuthorized),
        Some((_, runner, certificate)) if runner == "active" && certificate == "active" => Ok(()),
        _ => Err(AuthorizationError::RunnerNotAuthorized),
    }
}

#[async_trait::async_trait]
impl RunnerAuthorizer for PostgresAuthorizationStore {
    async fn resolve_active_runner(
        &self,
        principal: &ClientPrincipal,
        _now: i64,
    ) -> Result<AuthorizedRunner, AuthorizationError> {
        let Some(fingerprint) = principal.certificate_sha256() else {
            return Err(AuthorizationError::RunnerNotAuthorized);
        };
        // The authenticated certificate selects this row. It is therefore
        // safe to distinguish its disabled tenant without exposing another
        // principal or tenant through an existence oracle.
        let row: Option<(String, String, String, String, String)> = sqlx::query_as(
            "SELECT r.tenant_id, r.runner_id, t.state, r.state, c.state \
             FROM runner_certificates c \
             JOIN runners r ON r.runner_id = c.runner_id AND r.tenant_id = c.tenant_id \
             JOIN tenants t ON t.tenant_id = r.tenant_id \
             WHERE c.certificate_sha256 = $1",
        )
        .bind(fingerprint.to_vec())
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| AuthorizationError::Unavailable)?;
        let Some((tenant, runner, tenant_state, runner_state, certificate_state)) = row else {
            return Err(AuthorizationError::RunnerNotAuthorized);
        };
        if tenant_state != "active" {
            return Err(AuthorizationError::TenantNotAuthorized);
        }
        if runner_state != "active" || certificate_state != "active" {
            return Err(AuthorizationError::RunnerNotAuthorized);
        }
        Ok(AuthorizedRunner::new(
            TenantId::new(tenant)?,
            RunnerId::new(runner)?,
            RunnerCertificateIdentity::MutualTls(CertificateFingerprint::new(fingerprint)),
        ))
    }
    async fn require_policy_binding(
        &self,
        runner: &AuthorizedRunner,
        policy: &[u8; 32],
        _now: i64,
    ) -> Result<(), AuthorizationError> {
        self.require_active_runner(runner).await?;
        self.require_active_policy(runner, policy).await
    }
    async fn check_snapshot_binding(
        &self,
        runner: &AuthorizedRunner,
        binding: &NewSnapshotBinding,
        _now: i64,
    ) -> Result<(), AuthorizationError> {
        self.require_active_runner(runner).await?;
        self.require_active_policy(runner, binding.policy_sha256())
            .await?;
        let existing: Option<(String, bool)> = sqlx::query_as(
            "SELECT tenant_id, tenant_id=$2 AND runner_id=$3 AND source_workspace_id=$4 \
             AND manifest_sha256=$5 AND policy_sha256=$6 \
             FROM snapshot_bindings WHERE snapshot_id=$1",
        )
        .bind(binding.snapshot_id().as_str())
        .bind(runner.tenant_id().as_str())
        .bind(runner.runner_id().as_str())
        .bind(binding.source_workspace_id().as_str())
        .bind(binding.manifest_sha256().to_vec())
        .bind(binding.policy_sha256().to_vec())
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| AuthorizationError::Unavailable)?;
        match existing {
            None | Some((_, true)) => Ok(()),
            Some((tenant, _)) if tenant != runner.tenant_id().as_str() => {
                Err(AuthorizationError::SnapshotNotAuthorized)
            }
            Some(_) => Err(AuthorizationError::SnapshotBindingConflict),
        }
    }
    async fn record_snapshot_binding(
        &self,
        runner: &AuthorizedRunner,
        binding: &NewSnapshotBinding,
        now: i64,
    ) -> Result<(), AuthorizationError> {
        let certificate = certificate_bytes(runner)?;
        // The constrained recorder is installed in the configured application
        // schema. Production uses public; isolated PostgreSQL tests use their
        // own validated search_path schema.
        let outcome: String =
            sqlx::query_scalar("SELECT cp_record_snapshot_binding($1, $2, $3, $4, $5, $6, $7, $8)")
                .bind(binding.snapshot_id().as_str())
                .bind(runner.tenant_id().as_str())
                .bind(runner.runner_id().as_str())
                .bind(certificate)
                .bind(binding.source_workspace_id().as_str())
                .bind(binding.manifest_sha256().to_vec())
                .bind(binding.policy_sha256().to_vec())
                .bind(now)
                .fetch_one(&self.pool)
                .await
                .map_err(|_| AuthorizationError::Unavailable)?;
        match outcome.as_str() {
            "ok" => Ok(()),
            "runner_not_authorized" => Err(AuthorizationError::RunnerNotAuthorized),
            "tenant_not_authorized" => Err(AuthorizationError::TenantNotAuthorized),
            "policy_not_authorized" => Err(AuthorizationError::PolicyNotAuthorized),
            "snapshot_not_authorized" => Err(AuthorizationError::SnapshotNotAuthorized),
            "snapshot_binding_conflict" => Err(AuthorizationError::SnapshotBindingConflict),
            "invalid_input" => Err(AuthorizationError::InvalidInput),
            _ => Err(AuthorizationError::Unavailable),
        }
    }
    async fn authorize_release(
        &self,
        runner: &AuthorizedRunner,
        request: &ReleaseAuthorization<'_>,
        now: i64,
    ) -> Result<(), AuthorizationError> {
        self.require_active_runner(runner).await?;
        let snapshot: Option<(String, String, bool)> = sqlx::query_as(
            "SELECT tenant_id, runner_id, manifest_sha256 = $3 AND policy_sha256 = $4 \
             FROM snapshot_bindings WHERE snapshot_id = $1 AND tenant_id = $2",
        )
        .bind(request.snapshot_id().as_str())
        .bind(runner.tenant_id().as_str())
        .bind(request.manifest_sha256().to_vec())
        .bind(request.policy_sha256().to_vec())
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| AuthorizationError::Unavailable)?;
        let Some((tenant_id, source_runner, immutable_match)) = snapshot else {
            return Err(AuthorizationError::SnapshotNotAuthorized);
        };
        if tenant_id != runner.tenant_id().as_str() {
            return Err(AuthorizationError::SnapshotNotAuthorized);
        }
        if !immutable_match {
            return Err(AuthorizationError::SnapshotNotAuthorized);
        }
        if source_runner != runner.runner_id().as_str() {
            return Err(AuthorizationError::RestoreNotAuthorized);
        }
        self.require_active_policy(runner, request.policy_sha256())
            .await?;
        let identity_matches: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM runner_attestation_bindings \
             WHERE runner_id = $1 AND tenant_id = $2 AND policy_sha256 = $3 \
             AND provider_type = $4 AND identity_kind = $5 AND identity_sha256 = $6 \
             AND state = 'active')",
        )
        .bind(runner.runner_id().as_str())
        .bind(runner.tenant_id().as_str())
        .bind(request.policy_sha256().to_vec())
        .bind(provider_type(request.identity().provider_type())?)
        .bind(identity_kind(request.identity().kind()))
        .bind(request.identity().sha256().to_vec())
        .fetch_one(&self.pool)
        .await
        .map_err(|_| AuthorizationError::Unavailable)?;
        if !identity_matches {
            return Err(AuthorizationError::RunnerNotAuthorized);
        }
        let grant_matches: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM restore_grants WHERE tenant_id = $1 \
             AND runner_id = $2 AND snapshot_id = $3 AND destination_workspace_id = $4 \
             AND state = 'active' AND not_before <= $5 AND $5 < expires_at)",
        )
        .bind(runner.tenant_id().as_str())
        .bind(runner.runner_id().as_str())
        .bind(request.snapshot_id().as_str())
        .bind(request.destination_workspace_id().as_str())
        .bind(now)
        .fetch_one(&self.pool)
        .await
        .map_err(|_| AuthorizationError::Unavailable)?;
        if grant_matches {
            Ok(())
        } else {
            Err(AuthorizationError::RestoreNotAuthorized)
        }
    }
}

fn certificate_bytes(runner: &AuthorizedRunner) -> Result<Vec<u8>, AuthorizationError> {
    match runner.certificate_identity() {
        RunnerCertificateIdentity::MutualTls(value) => Ok(value.as_bytes().to_vec()),
        RunnerCertificateIdentity::Development => Err(AuthorizationError::RunnerNotAuthorized),
    }
}

/// Lock the lifecycle prefix shared by record-time authorization and the
/// revocation writers. Callers then lock either the certificate or the policy
/// binding as their final exact row. Keeping these as separate statements
/// makes the lock order explicit to PostgreSQL and avoids planner-dependent
/// join ordering.
async fn lock_lifecycle_tenant_and_runner(
    tx: &mut Transaction<'_, Postgres>,
    tenant: &str,
    runner: &str,
) -> Result<(), AuthorizationError> {
    let tenant_exists: Option<bool> =
        sqlx::query_scalar("SELECT TRUE FROM tenants WHERE tenant_id = $1 FOR UPDATE")
            .bind(tenant)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|_| AuthorizationError::Unavailable)?;
    if tenant_exists.is_none() {
        return Err(AuthorizationError::RunnerNotAuthorized);
    }
    let runner_exists: Option<bool> = sqlx::query_scalar(
        "SELECT TRUE FROM runners WHERE runner_id = $1 AND tenant_id = $2 FOR UPDATE",
    )
    .bind(runner)
    .bind(tenant)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| AuthorizationError::Unavailable)?;
    if runner_exists.is_some() {
        Ok(())
    } else {
        Err(AuthorizationError::RunnerNotAuthorized)
    }
}

fn identity_kind(kind: IdentityKind) -> &'static str {
    match kind {
        IdentityKind::SoftwareSigner => "software_signer",
        IdentityKind::SevSnpReport => "sev_snp_guest",
        IdentityKind::AzureSevSnpVtpm => "azure_vtpm_ak",
    }
}
fn provider_type(provider: ProviderType) -> Result<&'static str, AuthorizationError> {
    match provider {
        ProviderType::Software => Ok("software"),
        ProviderType::SevSnp => Ok("sev_snp"),
        _ => Err(AuthorizationError::RunnerNotAuthorized),
    }
}
async fn transition(
    pool: &PgPool,
    update: &'static str,
    id: &str,
    now: i64,
    idempotent: &'static str,
) -> Result<(), AuthorizationError> {
    let changed = sqlx::query(update)
        .bind(id)
        .bind(now)
        .execute(pool)
        .await
        .map_err(|_| AuthorizationError::Unavailable)?;
    if changed.rows_affected() == 1 {
        return Ok(());
    }
    let done: Option<bool> = sqlx::query_scalar(idempotent)
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(|_| AuthorizationError::Unavailable)?;
    if done == Some(true) {
        Ok(())
    } else {
        Err(AuthorizationError::RunnerNotAuthorized)
    }
}
