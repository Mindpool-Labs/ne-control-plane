//! PostgreSQL implementation of durable runner authorization.

use cp_api::auth::ClientPrincipal;
use cp_api::authorization::{
    AttestationBindingSelector, AuthorizationError, AuthorizedRunner, CertificateFingerprint,
    GrantId, NewSnapshotBinding, ReleaseAuthorization, RunnerAuthorizer, RunnerCertificateIdentity,
    RunnerId, TenantId, WorkspaceId,
};
use cp_attestation::{IdentityKind, ProviderType, VerifiedAttestationIdentity};
use sqlx::PgPool;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// Durable authorization store. Administrative mutations are explicit methods;
/// the [`RunnerAuthorizer`] port remains request-time only.
#[derive(Clone, Debug)]
pub struct PostgresAuthorizationStore {
    pool: PgPool,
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
            Err(AuthorizationError::Denied)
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
        let result = sqlx::query("INSERT INTO runners (runner_id, tenant_id, state, created_at, revoked_at) SELECT $1, $2, 'active', $3, NULL WHERE EXISTS (SELECT 1 FROM tenants WHERE tenant_id = $2 AND state = 'active') ON CONFLICT DO NOTHING").bind(runner.as_str()).bind(tenant.as_str()).bind(now).execute(&self.pool).await.map_err(|_| AuthorizationError::Unavailable)?;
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
            Err(AuthorizationError::Denied)
        }
    }
    /// Transition an active runner to suspended.
    pub async fn suspend_runner(
        &self,
        runner: &RunnerId,
        now: i64,
    ) -> Result<(), AuthorizationError> {
        transition(
            &self.pool,
            "UPDATE runners SET state = 'suspended' WHERE runner_id = $1 AND state = 'active'",
            runner.as_str(),
            now,
            "SELECT state = 'suspended' FROM runners WHERE runner_id = $1",
        )
        .await
    }
    /// Transition a suspended runner to active.
    pub async fn activate_runner(
        &self,
        runner: &RunnerId,
        now: i64,
    ) -> Result<(), AuthorizationError> {
        transition(
            &self.pool,
            "UPDATE runners SET state = 'active' WHERE runner_id = $1 AND state = 'suspended'",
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
        transition(&self.pool, "UPDATE runners SET state = 'revoked', revoked_at = $2 WHERE runner_id = $1 AND state IN ('active', 'suspended')", runner.as_str(), now, "SELECT state = 'revoked' FROM runners WHERE runner_id = $1").await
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
            Err(AuthorizationError::Denied)
        }
    }
    /// Revoke an enrolled certificate terminally.
    pub async fn revoke_certificate(
        &self,
        fingerprint: CertificateFingerprint,
        now: i64,
    ) -> Result<(), AuthorizationError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|_| AuthorizationError::Unavailable)?;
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
            Err(AuthorizationError::Denied)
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
            Err(AuthorizationError::Denied)
        }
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
            return Err(AuthorizationError::Denied);
        };
        if states.len() != 1 {
            return Err(AuthorizationError::Denied);
        }
        if state == "revoked" {
            return tx
                .commit()
                .await
                .map_err(|_| AuthorizationError::Unavailable);
        }
        if state != "active" {
            return Err(AuthorizationError::Denied);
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
            return Err(AuthorizationError::Denied);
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
            Err(AuthorizationError::Denied)
        }
    }
    /// Revoke a restore grant terminally.
    pub async fn revoke_grant(&self, grant: &GrantId, now: i64) -> Result<(), AuthorizationError> {
        transition(&self.pool, "UPDATE restore_grants SET state='revoked', revoked_at=$2 WHERE grant_id=$1 AND state='active'", grant.as_str(), now, "SELECT state='revoked' FROM restore_grants WHERE grant_id=$1").await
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
            return Err(AuthorizationError::Denied);
        };
        let row: Option<(String, String)> = sqlx::query_as("SELECT r.tenant_id, r.runner_id FROM runner_certificates c JOIN runners r ON r.runner_id=c.runner_id AND r.tenant_id=c.tenant_id JOIN tenants t ON t.tenant_id=r.tenant_id WHERE c.certificate_sha256=$1 AND c.state='active' AND r.state='active' AND t.state='active'").bind(fingerprint.to_vec()).fetch_optional(&self.pool).await.map_err(|_| AuthorizationError::Unavailable)?;
        let Some((tenant, runner)) = row else {
            return Err(AuthorizationError::Denied);
        };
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
        let certificate = certificate_bytes(runner)?;
        let valid: Option<bool> = sqlx::query_scalar(
            "SELECT EXISTS ( \
             SELECT 1 FROM runner_attestation_bindings b \
             JOIN runners r ON r.runner_id = b.runner_id AND r.tenant_id = b.tenant_id \
             JOIN tenants t ON t.tenant_id = r.tenant_id \
             JOIN runner_certificates c ON c.runner_id = r.runner_id AND c.tenant_id = r.tenant_id \
             WHERE b.runner_id = $1 AND b.tenant_id = $2 AND b.policy_sha256 = $3 \
             AND b.state = 'active' AND r.state = 'active' AND t.state = 'active' \
             AND c.certificate_sha256 = $4 AND c.state = 'active' \
             )",
        )
        .bind(runner.runner_id().as_str())
        .bind(runner.tenant_id().as_str())
        .bind(policy.to_vec())
        .bind(certificate)
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| AuthorizationError::Unavailable)?;
        if valid == Some(true) {
            Ok(())
        } else {
            Err(AuthorizationError::Denied)
        }
    }
    async fn record_snapshot_binding(
        &self,
        runner: &AuthorizedRunner,
        binding: &NewSnapshotBinding,
        now: i64,
    ) -> Result<(), AuthorizationError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|_| AuthorizationError::Unavailable)?;
        let existing: Option<(String, bool)> = sqlx::query_as("SELECT tenant_id, tenant_id=$2 AND runner_id=$3 AND source_workspace_id=$4 AND manifest_sha256=$5 AND policy_sha256=$6 FROM snapshot_bindings WHERE snapshot_id=$1 FOR KEY SHARE")
            .bind(binding.snapshot_id().as_str())
            .bind(runner.tenant_id().as_str())
            .bind(runner.runner_id().as_str())
            .bind(binding.source_workspace_id().as_str())
            .bind(binding.manifest_sha256().to_vec())
            .bind(binding.policy_sha256().to_vec())
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| AuthorizationError::Unavailable)?;
        if let Some((tenant_id, exact)) = existing {
            if tenant_id != runner.tenant_id().as_str() {
                return Err(AuthorizationError::Denied);
            }
            if !exact {
                return Err(AuthorizationError::SnapshotBindingConflict);
            }
        }
        let authorized: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM runner_certificates c JOIN runners r ON r.runner_id=c.runner_id AND r.tenant_id=c.tenant_id JOIN tenants t ON t.tenant_id=r.tenant_id JOIN runner_attestation_bindings b ON b.runner_id=r.runner_id AND b.tenant_id=r.tenant_id WHERE r.runner_id=$1 AND r.tenant_id=$2 AND c.certificate_sha256=$3 AND c.state='active' AND r.state='active' AND t.state='active' AND b.policy_sha256=$4 AND b.state='active')").bind(runner.runner_id().as_str()).bind(runner.tenant_id().as_str()).bind(certificate_bytes(runner)?).bind(binding.policy_sha256().to_vec()).fetch_one(&mut *tx).await.map_err(|_| AuthorizationError::Unavailable)?;
        if !authorized {
            return Err(AuthorizationError::Denied);
        }
        let insert = sqlx::query("INSERT INTO snapshot_bindings (snapshot_id, tenant_id, runner_id, source_workspace_id, manifest_sha256, policy_sha256, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING").bind(binding.snapshot_id().as_str()).bind(runner.tenant_id().as_str()).bind(runner.runner_id().as_str()).bind(binding.source_workspace_id().as_str()).bind(binding.manifest_sha256().to_vec()).bind(binding.policy_sha256().to_vec()).bind(now).execute(&mut *tx).await.map_err(|_| AuthorizationError::Unavailable)?;
        if insert.rows_affected() == 0 {
            let persisted: Option<(String, bool)> = sqlx::query_as("SELECT tenant_id, tenant_id=$2 AND runner_id=$3 AND source_workspace_id=$4 AND manifest_sha256=$5 AND policy_sha256=$6 FROM snapshot_bindings WHERE snapshot_id=$1").bind(binding.snapshot_id().as_str()).bind(runner.tenant_id().as_str()).bind(runner.runner_id().as_str()).bind(binding.source_workspace_id().as_str()).bind(binding.manifest_sha256().to_vec()).bind(binding.policy_sha256().to_vec()).fetch_optional(&mut *tx).await.map_err(|_| AuthorizationError::Unavailable)?;
            match persisted {
                Some((tenant_id, true)) if tenant_id == runner.tenant_id().as_str() => {}
                Some((tenant_id, _)) if tenant_id != runner.tenant_id().as_str() => {
                    return Err(AuthorizationError::Denied);
                }
                _ => return Err(AuthorizationError::SnapshotBindingConflict),
            }
        }
        tx.commit()
            .await
            .map_err(|_| AuthorizationError::Unavailable)
    }
    async fn authorize_release(
        &self,
        runner: &AuthorizedRunner,
        request: &ReleaseAuthorization<'_>,
        now: i64,
    ) -> Result<(), AuthorizationError> {
        let allowed: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM snapshot_bindings s JOIN runners r ON r.runner_id=s.runner_id AND r.tenant_id=s.tenant_id JOIN tenants t ON t.tenant_id=s.tenant_id JOIN runner_certificates c ON c.runner_id=r.runner_id AND c.tenant_id=r.tenant_id JOIN runner_attestation_bindings b ON b.runner_id=r.runner_id AND b.tenant_id=r.tenant_id JOIN restore_grants g ON g.snapshot_id=s.snapshot_id AND g.tenant_id=s.tenant_id WHERE s.snapshot_id=$1 AND s.tenant_id=$2 AND s.runner_id=$3 AND s.manifest_sha256=$4 AND s.policy_sha256=$5 AND r.state='active' AND t.state='active' AND c.certificate_sha256=$6 AND c.state='active' AND b.policy_sha256=$5 AND b.provider_type=$7 AND b.identity_kind=$8 AND b.identity_sha256=$9 AND b.state='active' AND g.runner_id=$3 AND g.destination_workspace_id=$10 AND g.state='active' AND g.not_before <= $11 AND $11 < g.expires_at)").bind(request.snapshot_id().as_str()).bind(runner.tenant_id().as_str()).bind(runner.runner_id().as_str()).bind(request.manifest_sha256().to_vec()).bind(request.policy_sha256().to_vec()).bind(certificate_bytes(runner)?).bind(provider_type(request.identity().provider_type())?).bind(identity_kind(request.identity().kind())).bind(request.identity().sha256().to_vec()).bind(request.destination_workspace_id().as_str()).bind(now).fetch_one(&self.pool).await.map_err(|_| AuthorizationError::Unavailable)?;
        if allowed {
            Ok(())
        } else {
            Err(AuthorizationError::Denied)
        }
    }
}

fn certificate_bytes(runner: &AuthorizedRunner) -> Result<Vec<u8>, AuthorizationError> {
    match runner.certificate_identity() {
        RunnerCertificateIdentity::MutualTls(value) => Ok(value.as_bytes().to_vec()),
        RunnerCertificateIdentity::Development => Err(AuthorizationError::Denied),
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
        _ => Err(AuthorizationError::Denied),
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
        Err(AuthorizationError::Denied)
    }
}
