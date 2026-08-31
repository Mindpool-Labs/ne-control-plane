//! Durable runner enrollment authorization domain and request-time port.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use cp_attestation::{ProviderType, VerifiedAttestationIdentity};

use crate::auth::ClientPrincipal;

macro_rules! validated_id {
    ($name:ident, $validator:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            /// Validate and construct this identifier.
            pub fn new(value: impl Into<String>) -> Result<Self, AuthorizationError> {
                let value = value.into();
                if $validator(&value) {
                    Ok(Self(value))
                } else {
                    Err(AuthorizationError::InvalidInput)
                }
            }

            /// Return the validated identifier text.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_tuple(stringify!($name)).field(&self.0).finish()
            }
        }
    };
}

fn is_runner_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    (1..=64).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes[1..]
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(*byte, b'.' | b'_' | b':' | b'-'))
}

fn is_workspace_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    (1..=64).contains(&bytes.len())
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
}

validated_id!(TenantId, is_runner_id, "A validated tenant identifier.");
validated_id!(RunnerId, is_runner_id, "A validated runner identifier.");
validated_id!(
    GrantId,
    is_runner_id,
    "A validated restore-grant identifier."
);
validated_id!(
    WorkspaceId,
    is_workspace_id,
    "A validated workspace identifier."
);
validated_id!(
    SnapshotId,
    is_workspace_id,
    "A validated snapshot identifier."
);

/// SHA-256 fingerprint of a validated runner certificate.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CertificateFingerprint([u8; 32]);

impl CertificateFingerprint {
    /// Wrap exactly one SHA-256 certificate digest.
    #[must_use]
    pub const fn new(value: [u8; 32]) -> Self {
        Self(value)
    }

    /// Return the digest for parameterized durable storage lookup.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for CertificateFingerprint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "CertificateFingerprint({:02x}{:02x}{:02x}{:02x})",
            self.0[0], self.0[1], self.0[2], self.0[3]
        )
    }
}

/// Safe public selector for one enrolled attestation identity binding.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AttestationBindingSelector {
    provider_type: ProviderType,
    identity_sha256: [u8; 32],
}

impl AttestationBindingSelector {
    /// Construct a selector for a supported public attestation provider.
    pub fn new(
        provider_type: ProviderType,
        identity_sha256: [u8; 32],
    ) -> Result<Self, AuthorizationError> {
        match provider_type {
            ProviderType::Software | ProviderType::SevSnp => Ok(Self {
                provider_type,
                identity_sha256,
            }),
            _ => Err(AuthorizationError::InvalidInput),
        }
    }

    /// Return the public provider class.
    #[must_use]
    pub const fn provider_type(&self) -> ProviderType {
        self.provider_type
    }

    /// Return the exact public identity digest for parameterized store selection.
    #[must_use]
    pub const fn identity_sha256(&self) -> &[u8; 32] {
        &self.identity_sha256
    }
}

impl std::fmt::Debug for AttestationBindingSelector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "AttestationBindingSelector {{ provider_type: {:?}, identity_sha256_prefix: {:02x}{:02x}{:02x}{:02x} }}",
            self.provider_type,
            self.identity_sha256[0],
            self.identity_sha256[1],
            self.identity_sha256[2],
            self.identity_sha256[3],
        )
    }
}

/// A stable, non-sensitive authorization outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AuthorizationError {
    /// The principal cannot resolve to an active enrolled runner.
    #[error("runner not authorized")]
    RunnerNotAuthorized,
    /// The runner tenant is disabled or otherwise unavailable for authorization.
    #[error("tenant not authorized")]
    TenantNotAuthorized,
    /// The policy has no active binding for this runner.
    #[error("policy not authorized")]
    PolicyNotAuthorized,
    /// The snapshot is absent or belongs to another tenant.
    #[error("snapshot not authorized")]
    SnapshotNotAuthorized,
    /// The requested restore is outside an active same-runner grant.
    #[error("restore not authorized")]
    RestoreNotAuthorized,
    /// A snapshot identifier already has different immutable authorization data.
    #[error("snapshot binding conflict")]
    SnapshotBindingConflict,
    /// A durable authorization dependency is unavailable.
    #[error("authorization unavailable")]
    Unavailable,
    /// A caller supplied structurally invalid authorization input.
    #[error("invalid authorization input")]
    InvalidInput,
}

/// Certificate identity resolved from the authenticated principal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunnerCertificateIdentity {
    /// A certificate fingerprint validated by the TLS endpoint.
    MutualTls(CertificateFingerprint),
    /// The fixed identity used only by explicit development mode.
    Development,
}

/// An active runner resolved from the authenticated client principal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizedRunner {
    tenant_id: TenantId,
    runner_id: RunnerId,
    certificate_identity: RunnerCertificateIdentity,
}

impl AuthorizedRunner {
    /// Construct a resolved runner. Stores must have validated its lifecycle first.
    #[must_use]
    pub fn new(
        tenant_id: TenantId,
        runner_id: RunnerId,
        certificate_identity: RunnerCertificateIdentity,
    ) -> Self {
        Self {
            tenant_id,
            runner_id,
            certificate_identity,
        }
    }

    /// Return the runner tenant.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }
    /// Return the runner identifier.
    #[must_use]
    pub const fn runner_id(&self) -> &RunnerId {
        &self.runner_id
    }
    /// Return the resolved certificate identity.
    #[must_use]
    pub const fn certificate_identity(&self) -> RunnerCertificateIdentity {
        self.certificate_identity
    }
}

/// Immutable authorization data created after a successful DEK wrap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewSnapshotBinding {
    snapshot_id: SnapshotId,
    source_workspace_id: WorkspaceId,
    manifest_sha256: [u8; 32],
    policy_sha256: [u8; 32],
}

impl NewSnapshotBinding {
    /// Construct immutable snapshot authorization data.
    #[must_use]
    pub const fn new(
        snapshot_id: SnapshotId,
        source_workspace_id: WorkspaceId,
        manifest_sha256: [u8; 32],
        policy_sha256: [u8; 32],
    ) -> Self {
        Self {
            snapshot_id,
            source_workspace_id,
            manifest_sha256,
            policy_sha256,
        }
    }
    /// Return the bound snapshot identifier.
    #[must_use]
    pub const fn snapshot_id(&self) -> &SnapshotId {
        &self.snapshot_id
    }
    /// Return the source workspace identifier.
    #[must_use]
    pub const fn source_workspace_id(&self) -> &WorkspaceId {
        &self.source_workspace_id
    }
    /// Return the immutable manifest digest.
    #[must_use]
    pub const fn manifest_sha256(&self) -> &[u8; 32] {
        &self.manifest_sha256
    }
    /// Return the immutable policy digest.
    #[must_use]
    pub const fn policy_sha256(&self) -> &[u8; 32] {
        &self.policy_sha256
    }
}

/// Immutable release authorization request, including only a verified identity.
#[derive(Debug)]
pub struct ReleaseAuthorization<'a> {
    snapshot_id: &'a SnapshotId,
    destination_workspace_id: &'a WorkspaceId,
    manifest_sha256: &'a [u8; 32],
    policy_sha256: &'a [u8; 32],
    identity: &'a VerifiedAttestationIdentity,
}

impl<'a> ReleaseAuthorization<'a> {
    /// Construct a request from validated, durable-compatible values.
    #[must_use]
    pub const fn new(
        snapshot_id: &'a SnapshotId,
        destination_workspace_id: &'a WorkspaceId,
        manifest_sha256: &'a [u8; 32],
        policy_sha256: &'a [u8; 32],
        identity: &'a VerifiedAttestationIdentity,
    ) -> Self {
        Self {
            snapshot_id,
            destination_workspace_id,
            manifest_sha256,
            policy_sha256,
            identity,
        }
    }
    /// Return the requested snapshot identifier.
    #[must_use]
    pub const fn snapshot_id(&self) -> &'a SnapshotId {
        self.snapshot_id
    }
    /// Return the requested destination workspace.
    #[must_use]
    pub const fn destination_workspace_id(&self) -> &'a WorkspaceId {
        self.destination_workspace_id
    }
    /// Return the request manifest digest.
    #[must_use]
    pub const fn manifest_sha256(&self) -> &'a [u8; 32] {
        self.manifest_sha256
    }
    /// Return the request policy digest.
    #[must_use]
    pub const fn policy_sha256(&self) -> &'a [u8; 32] {
        self.policy_sha256
    }
    /// Return the verified attestation identity.
    #[must_use]
    pub const fn identity(&self) -> &'a VerifiedAttestationIdentity {
        self.identity
    }
}

/// Request-time authorization port. It intentionally excludes administrative mutation.
#[async_trait::async_trait]
pub trait RunnerAuthorizer: Send + Sync + std::fmt::Debug {
    /// Resolve an active runner from an authenticated client principal.
    async fn resolve_active_runner(
        &self,
        principal: &ClientPrincipal,
        now: i64,
    ) -> Result<AuthorizedRunner, AuthorizationError>;
    /// Require an active enrolled policy/identity binding for this runner.
    async fn require_policy_binding(
        &self,
        runner: &AuthorizedRunner,
        policy_sha256: &[u8; 32],
        now: i64,
    ) -> Result<(), AuthorizationError>;
    /// Check immutable snapshot compatibility before expensive KMS work.
    ///
    /// An absent snapshot or an exact binding is compatible. A different
    /// same-tenant binding conflicts; a cross-tenant snapshot is denied.
    async fn check_snapshot_binding(
        &self,
        runner: &AuthorizedRunner,
        binding: &NewSnapshotBinding,
        now: i64,
    ) -> Result<(), AuthorizationError>;
    /// Persist or exactly match immutable snapshot binding data after KMS wrap.
    async fn record_snapshot_binding(
        &self,
        runner: &AuthorizedRunner,
        binding: &NewSnapshotBinding,
        now: i64,
    ) -> Result<(), AuthorizationError>;
    /// Authorize an exact same-runner release request.
    async fn authorize_release(
        &self,
        runner: &AuthorizedRunner,
        request: &ReleaseAuthorization<'_>,
        now: i64,
    ) -> Result<(), AuthorizationError>;
}

#[derive(Debug, Default)]
struct DevelopmentState {
    policies: BTreeSet<[u8; 32]>,
    snapshots: BTreeMap<SnapshotId, NewSnapshotBinding>,
    grants: BTreeSet<(SnapshotId, WorkspaceId)>,
}

/// Ephemeral authorizer for explicit loopback development mode.
#[derive(Debug, Default)]
pub struct InMemoryDevelopmentAuthorizer {
    state: Mutex<DevelopmentState>,
}

impl InMemoryDevelopmentAuthorizer {
    /// Start with no development bindings. State is process-local.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn development_runner() -> Result<AuthorizedRunner, AuthorizationError> {
        Ok(AuthorizedRunner::new(
            TenantId::new("development")?,
            RunnerId::new("development")?,
            RunnerCertificateIdentity::Development,
        ))
    }

    fn same_runner(runner: &AuthorizedRunner) -> bool {
        runner.tenant_id.as_str() == "development"
            && runner.runner_id.as_str() == "development"
            && runner.certificate_identity == RunnerCertificateIdentity::Development
    }
}

#[async_trait::async_trait]
impl RunnerAuthorizer for InMemoryDevelopmentAuthorizer {
    async fn resolve_active_runner(
        &self,
        principal: &ClientPrincipal,
        _now: i64,
    ) -> Result<AuthorizedRunner, AuthorizationError> {
        if principal.is_development() {
            Self::development_runner()
        } else {
            Err(AuthorizationError::RunnerNotAuthorized)
        }
    }

    async fn require_policy_binding(
        &self,
        runner: &AuthorizedRunner,
        policy_sha256: &[u8; 32],
        _now: i64,
    ) -> Result<(), AuthorizationError> {
        if !Self::same_runner(runner) {
            return Err(AuthorizationError::RunnerNotAuthorized);
        }
        let mut state = self
            .state
            .lock()
            .map_err(|_| AuthorizationError::Unavailable)?;
        state.policies.insert(*policy_sha256);
        Ok(())
    }

    async fn check_snapshot_binding(
        &self,
        runner: &AuthorizedRunner,
        binding: &NewSnapshotBinding,
        _now: i64,
    ) -> Result<(), AuthorizationError> {
        if !Self::same_runner(runner) {
            return Err(AuthorizationError::RunnerNotAuthorized);
        }
        let state = self
            .state
            .lock()
            .map_err(|_| AuthorizationError::Unavailable)?;
        match state.snapshots.get(binding.snapshot_id()) {
            Some(existing) if existing == binding => Ok(()),
            Some(_) => Err(AuthorizationError::SnapshotBindingConflict),
            None => Ok(()),
        }
    }

    async fn record_snapshot_binding(
        &self,
        runner: &AuthorizedRunner,
        binding: &NewSnapshotBinding,
        _now: i64,
    ) -> Result<(), AuthorizationError> {
        if !Self::same_runner(runner) {
            return Err(AuthorizationError::RunnerNotAuthorized);
        }
        let mut state = self
            .state
            .lock()
            .map_err(|_| AuthorizationError::Unavailable)?;
        if !state.policies.contains(binding.policy_sha256()) {
            return Err(AuthorizationError::RunnerNotAuthorized);
        }
        match state.snapshots.get(binding.snapshot_id()) {
            Some(existing) if existing == binding => Ok(()),
            Some(_) => Err(AuthorizationError::SnapshotBindingConflict),
            None => {
                state
                    .snapshots
                    .insert(binding.snapshot_id.clone(), binding.clone());
                Ok(())
            }
        }
    }

    async fn authorize_release(
        &self,
        runner: &AuthorizedRunner,
        request: &ReleaseAuthorization<'_>,
        _now: i64,
    ) -> Result<(), AuthorizationError> {
        if !Self::same_runner(runner) {
            return Err(AuthorizationError::RunnerNotAuthorized);
        }
        let mut state = self
            .state
            .lock()
            .map_err(|_| AuthorizationError::Unavailable)?;
        let Some(binding) = state.snapshots.get(request.snapshot_id()) else {
            return Err(AuthorizationError::SnapshotNotAuthorized);
        };
        if binding.manifest_sha256() != request.manifest_sha256()
            || binding.policy_sha256() != request.policy_sha256()
        {
            return Err(AuthorizationError::SnapshotNotAuthorized);
        }
        if !state.policies.contains(request.policy_sha256()) {
            return Err(AuthorizationError::PolicyNotAuthorized);
        }
        state.grants.insert((
            request.snapshot_id().clone(),
            request.destination_workspace_id().clone(),
        ));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::{
        AttestationBindingSelector, AuthorizationError, CertificateFingerprint, GrantId,
        InMemoryDevelopmentAuthorizer, NewSnapshotBinding, ReleaseAuthorization, RunnerAuthorizer,
        SnapshotId, TenantId, WorkspaceId,
    };
    use crate::auth::{AuthMode, BearerToken, ClientPrincipal, authenticate_request};
    use cp_attestation::{
        EvidenceRequest, Measurement, Nonce, ProviderType, SealingPolicy, SealingTrustAnchor,
        VerifiedAttestationIdentity, verify_runner_evidence,
    };
    use ed25519_dalek::SigningKey;
    use ne_attestation::{AttestationProvider, SoftwareProvider};

    fn verified_development_identity() -> VerifiedAttestationIdentity {
        let key = SigningKey::from_bytes(&[0x57; 32]);
        let policy = SealingPolicy {
            accept_provider_types: vec![ProviderType::Software],
            freshness_seconds: 300,
            trust_anchor: SealingTrustAnchor::Software {
                expected_signer: key.verifying_key().to_bytes(),
            },
            expected_measurement: None,
        };
        let request = EvidenceRequest {
            workspace_id: "workspace-development".to_owned(),
            measurement: Measurement([0x58; 32]),
            nonce: Nonce::new(vec![0x59; 32]).unwrap(),
        };
        let evidence = SoftwareProvider::new(key).generate(&request, 10).unwrap();
        verify_runner_evidence(&policy, &evidence, &request.nonce, 10).unwrap()
    }

    #[test]
    fn identifiers_accept_only_their_documented_ascii_grammar() {
        assert!(TenantId::new("tenant-01").is_ok());
        assert!(GrantId::new("grant:01").is_ok());
        assert!(WorkspaceId::new("workspace-01").is_ok());
        assert!(SnapshotId::new("snapshot-01").is_ok());

        for invalid in ["", "-tenant", "tenant/01", "tenant space", &"a".repeat(65)] {
            assert!(TenantId::new(invalid).is_err(), "accepted {invalid:?}");
        }
        for invalid in ["", "snapshot_01", "snapshot:01", &"a".repeat(65)] {
            assert!(SnapshotId::new(invalid).is_err(), "accepted {invalid:?}");
        }
    }

    #[test]
    fn certificate_fingerprint_debug_never_renders_the_complete_digest() {
        let fingerprint = CertificateFingerprint::new([0xabu8; 32]);
        let rendered = format!("{fingerprint:?}");

        assert!(rendered.contains("abababab"), "{rendered}");
        assert!(!rendered.contains(&"ab".repeat(32)), "{rendered}");
    }

    #[test]
    fn attestation_binding_selector_validates_provider_and_redacts_the_full_hash() {
        let selector = AttestationBindingSelector::new(ProviderType::Software, [0xabu8; 32])
            .expect("software is a supported public provider");
        assert_eq!(selector.provider_type(), ProviderType::Software);
        assert_eq!(selector.identity_sha256(), &[0xabu8; 32]);
        let rendered = format!("{selector:?}");
        assert!(rendered.contains("abababab"), "{rendered}");
        assert!(!rendered.contains(&"ab".repeat(32)), "{rendered}");
    }

    #[tokio::test]
    async fn development_authorizer_loses_policy_and_snapshot_state_with_a_new_instance() {
        let principal = authenticate_request(
            &AuthMode::DevelopmentBearer(
                BearerToken::new("development-token-long-enough".to_owned()).unwrap(),
            ),
            None,
            Some("Bearer development-token-long-enough"),
        )
        .unwrap();
        let policy = [3u8; 32];
        let binding = NewSnapshotBinding::new(
            SnapshotId::new("snapshot-01").unwrap(),
            WorkspaceId::new("workspace-01").unwrap(),
            [4u8; 32],
            policy,
        );
        let identity = verified_development_identity();
        let original = InMemoryDevelopmentAuthorizer::new();
        let runner = original
            .resolve_active_runner(&principal, 10)
            .await
            .unwrap();
        original
            .require_policy_binding(&runner, &policy, 10)
            .await
            .unwrap();
        original
            .record_snapshot_binding(&runner, &binding, 10)
            .await
            .unwrap();
        let old_release = ReleaseAuthorization::new(
            binding.snapshot_id(),
            binding.source_workspace_id(),
            binding.manifest_sha256(),
            binding.policy_sha256(),
            &identity,
        );
        assert_eq!(
            original.authorize_release(&runner, &old_release, 10).await,
            Ok(())
        );

        let restarted = InMemoryDevelopmentAuthorizer::new();
        let runner = restarted
            .resolve_active_runner(&principal, 10)
            .await
            .unwrap();
        restarted
            .require_policy_binding(&runner, &policy, 10)
            .await
            .unwrap();
        assert_eq!(
            restarted.authorize_release(&runner, &old_release, 10).await,
            Err(AuthorizationError::SnapshotNotAuthorized),
        );
        let fresh_conflicting_binding = NewSnapshotBinding::new(
            binding.snapshot_id().clone(),
            binding.source_workspace_id().clone(),
            [5u8; 32],
            policy,
        );
        assert_eq!(
            restarted
                .record_snapshot_binding(&runner, &fresh_conflicting_binding, 10)
                .await,
            Ok(()),
        );
    }

    #[tokio::test]
    async fn development_authorizer_auto_grant_allows_the_verified_destination_only() {
        let principal = authenticate_request(
            &AuthMode::DevelopmentBearer(
                BearerToken::new("development-token-long-enough".to_owned()).unwrap(),
            ),
            None,
            Some("Bearer development-token-long-enough"),
        )
        .unwrap();
        let store = InMemoryDevelopmentAuthorizer::new();
        let runner = store.resolve_active_runner(&principal, 10).await.unwrap();
        let policy = [6u8; 32];
        let binding = NewSnapshotBinding::new(
            SnapshotId::new("snapshot-grant").unwrap(),
            WorkspaceId::new("workspace-grant").unwrap(),
            [7u8; 32],
            policy,
        );
        let identity = verified_development_identity();
        store
            .require_policy_binding(&runner, &policy, 10)
            .await
            .unwrap();
        store
            .record_snapshot_binding(&runner, &binding, 10)
            .await
            .unwrap();

        let destination = WorkspaceId::new("workspace-other").unwrap();
        let exact = ReleaseAuthorization::new(
            binding.snapshot_id(),
            &destination,
            binding.manifest_sha256(),
            binding.policy_sha256(),
            &identity,
        );
        assert_eq!(store.authorize_release(&runner, &exact, 10).await, Ok(()));
        let wrong_snapshot = SnapshotId::new("snapshot-wrong").unwrap();
        let wrong_snapshot_request = ReleaseAuthorization::new(
            &wrong_snapshot,
            &destination,
            binding.manifest_sha256(),
            binding.policy_sha256(),
            &identity,
        );
        assert_eq!(
            store
                .authorize_release(&runner, &wrong_snapshot_request, 10)
                .await,
            Err(AuthorizationError::SnapshotNotAuthorized)
        );
        let wrong_policy = [8u8; 32];
        let wrong_policy_request = ReleaseAuthorization::new(
            binding.snapshot_id(),
            &destination,
            binding.manifest_sha256(),
            &wrong_policy,
            &identity,
        );
        assert_eq!(
            store
                .authorize_release(&runner, &wrong_policy_request, 10)
                .await,
            Err(AuthorizationError::SnapshotNotAuthorized)
        );
        let wrong_manifest = [9u8; 32];
        let wrong_manifest_request = ReleaseAuthorization::new(
            binding.snapshot_id(),
            &destination,
            &wrong_manifest,
            binding.policy_sha256(),
            &identity,
        );
        assert_eq!(
            store
                .authorize_release(&runner, &wrong_manifest_request, 10)
                .await,
            Err(AuthorizationError::SnapshotNotAuthorized)
        );
    }

    #[tokio::test]
    async fn development_authorizer_rejects_mutual_tls_principals() {
        let store = InMemoryDevelopmentAuthorizer::new();
        assert_eq!(
            store
                .resolve_active_runner(&ClientPrincipal::from_fingerprint([9u8; 32]), 10)
                .await,
            Err(AuthorizationError::RunnerNotAuthorized),
        );
    }
}
