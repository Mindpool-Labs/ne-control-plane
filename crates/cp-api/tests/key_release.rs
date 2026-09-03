//! End-to-end tests for the key-release endpoints, driven through the router.
//!
//! These exercise the real axum stack — extractors, status codes, and JSON
//! bodies — rather than calling the handlers directly, because the contract
//! the runtime depends on is the HTTP one. The runtime client branches on 200,
//! 401 and 403 and collapses everything else, so the tests assert the exact
//! status for each outcome.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::Extension;
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use cp_api::auth::{AuthMode, BearerToken, ClientPrincipal, authenticate_request};
use cp_api::authorization::{
    AuthorizationError, AuthorizedRunner, InMemoryDevelopmentAuthorizer, NewSnapshotBinding,
    ReleaseAuthorization, RunnerAuthorizer,
};
use cp_api::replay::{InMemoryNonceStore, NonceStore, NonceStoreError};
use cp_api::state::AppState;
use cp_attestation::{
    Evidence, Proof, SealingPolicy, SealingTrustAnchor, VerifiedAttestationIdentity,
    verify_runner_evidence,
};
use cp_kms::{BindingContext, KmsBackend, KmsError, SoftwareKmsBackend, WrappedDek};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt as _;
use ne_attestation::{
    AttestationProvider, EvidenceRequest, Measurement, Nonce, ProviderType, SoftwareProvider,
};
use p384::ecdsa::signature::RandomizedSigner as _;
use p384::ecdsa::{Signature as P384Signature, SigningKey as P384SigningKey};
use p384::pkcs8::DecodePrivateKey as _;
use rand::rngs::OsRng;
use rcgen::{CertificateParams, IsCa, KeyPair, PKCS_ECDSA_P384_SHA384};
use rsa::signature::SignatureEncoding as _;
use rsa::traits::PublicKeyParts as _;
use sha2::{Digest, Sha256, Sha512};
use tokio::sync::Semaphore;
use tower::ServiceExt as _;
use zeroize::Zeroizing;

const TOKEN: &str = "test-bearer-token-long-enough";
const ISSUED_AT: i64 = 1_700_000_000;
const NOW: i64 = 1_700_000_010;
const MANIFEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const SNAPSHOT: &str = "01SNAPSHOT";

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

fn policy(freshness_seconds: u64) -> SealingPolicy {
    SealingPolicy {
        accept_provider_types: vec![ProviderType::Software],
        freshness_seconds,
        trust_anchor: SealingTrustAnchor::Software {
            expected_signer: signing_key().verifying_key().to_bytes(),
        },
        expected_measurement: Some(Measurement([3u8; 32])),
    }
}

/// Mint real evidence with the given challenge nonce.
fn evidence_with(nonce_bytes: Vec<u8>, key: &SigningKey) -> (Evidence, Nonce) {
    let nonce = Nonce::new(nonce_bytes).unwrap();
    let req = EvidenceRequest {
        workspace_id: "ws-test".to_owned(),
        measurement: Measurement([3u8; 32]),
        nonce: nonce.clone(),
    };
    let evidence = SoftwareProvider::new(key.clone())
        .generate(&req, ISSUED_AT)
        .unwrap();
    (evidence, nonce)
}

fn evidence() -> (Evidence, Nonce) {
    evidence_with(vec![1u8; 32], &signing_key())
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
    let ark_der = root.der().to_vec();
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
        ark_der,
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
    let signed = ne_attestation::snp_report::signed_bytes(report).unwrap();
    let signature: P384Signature = key.sign_with_rng(&mut OsRng, signed);
    let bytes = signature.to_bytes();
    let (r, s) = bytes.split_at(48);
    let mut amd_signature = [0u8; 512];
    let mut r_field = [0u8; 72];
    r_field[24..].copy_from_slice(r);
    r_field.reverse();
    let mut s_field = [0u8; 72];
    s_field[24..].copy_from_slice(s);
    s_field.reverse();
    amd_signature[..72].copy_from_slice(&r_field);
    amd_signature[72..144].copy_from_slice(&s_field);
    report[ne_attestation::snp_report::SIGNED_LEN..].copy_from_slice(&amd_signature);
}

fn direct_snp_evidence(
    chain: &SyntheticSnpChain,
    nonce: Nonce,
    chip_id: [u8; 64],
    report_id: [u8; 32],
) -> Evidence {
    let request = EvidenceRequest {
        workspace_id: "ws-test".to_owned(),
        measurement: Measurement([3u8; 32]),
        nonce: nonce.clone(),
    };
    let report_data =
        ne_attestation::canonical_report_data(ProviderType::SevSnp, &request, ISSUED_AT);
    let mut report = vec![0u8; ne_attestation::snp_report::REPORT_SIZE];
    report[0x50..0x90].copy_from_slice(&Sha512::digest(&report_data));
    report[0x140..0x160].copy_from_slice(&report_id);
    report[0x1A0..0x1E0].copy_from_slice(&chip_id);
    sign_snp_report(&mut report, &chain.vcek_signing_key);
    Evidence {
        provider_type: ProviderType::SevSnp,
        workspace_id: request.workspace_id,
        measurement: request.measurement,
        nonce: nonce.as_bytes().to_vec(),
        issued_at: ISSUED_AT,
        report_data,
        proof: Proof::SevSnp {
            report,
            vcek_cert_chain: chain.vcek_chain.clone(),
        },
    }
}

fn synthetic_tpm_quote(extra_data: &[u8]) -> Vec<u8> {
    let mut quote = Vec::new();
    quote.extend_from_slice(&0xFF54_4347u32.to_be_bytes());
    quote.extend_from_slice(&0x8018u16.to_be_bytes());
    quote.extend_from_slice(&34u16.to_be_bytes());
    quote.extend_from_slice(&[0u8; 34]);
    quote.extend_from_slice(&u16::try_from(extra_data.len()).unwrap().to_be_bytes());
    quote.extend_from_slice(extra_data);
    quote
}

fn synthetic_tpm2b_public(modulus: &[u8; 256]) -> Vec<u8> {
    let mut public = Vec::new();
    public.extend_from_slice(&0x0001u16.to_be_bytes());
    public.extend_from_slice(&0x000Bu16.to_be_bytes());
    public.extend_from_slice(&0x0005_0472u32.to_be_bytes());
    public.extend_from_slice(&0u16.to_be_bytes());
    public.extend_from_slice(&0x0010u16.to_be_bytes());
    public.extend_from_slice(&0x0014u16.to_be_bytes());
    public.extend_from_slice(&0x000Bu16.to_be_bytes());
    public.extend_from_slice(&2048u16.to_be_bytes());
    public.extend_from_slice(&0u32.to_be_bytes());
    public.extend_from_slice(&256u16.to_be_bytes());
    public.extend_from_slice(modulus);
    [
        u16::try_from(public.len())
            .unwrap()
            .to_be_bytes()
            .as_slice(),
        public.as_slice(),
    ]
    .concat()
}

fn azure_snp_evidence(
    chain: &SyntheticSnpChain,
    ak_private: rsa::RsaPrivateKey,
    nonce: Nonce,
    chip_id: [u8; 64],
    report_id: [u8; 32],
) -> Evidence {
    let ak_public = ak_private.to_public_key();
    let modulus: [u8; 256] = ak_public.n().to_bytes_be().try_into().unwrap();
    let var_data = format!(
        r#"{{"keys":[{{"kid":"HCLAkPub","kty":"RSA","e":"AQAB","n":"{}"}}]}}"#,
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(modulus),
    )
    .into_bytes();
    let request = EvidenceRequest {
        workspace_id: "ws-test".to_owned(),
        measurement: Measurement([3u8; 32]),
        nonce: nonce.clone(),
    };
    let report_data =
        ne_attestation::canonical_report_data(ProviderType::SevSnp, &request, ISSUED_AT);
    let mut report = vec![0u8; ne_attestation::snp_report::REPORT_SIZE];
    report[0x50..0x70].copy_from_slice(&Sha256::digest(&var_data));
    report[0x140..0x160].copy_from_slice(&report_id);
    report[0x1A0..0x1E0].copy_from_slice(&chip_id);
    sign_snp_report(&mut report, &chain.vcek_signing_key);
    let quote_msg = synthetic_tpm_quote(&Sha256::digest(&report_data));
    let quote_sig = rsa::pkcs1v15::SigningKey::<Sha256>::new(ak_private)
        .sign_with_rng(&mut rand::thread_rng(), &quote_msg)
        .to_bytes()
        .to_vec();
    Evidence {
        provider_type: ProviderType::SevSnp,
        workspace_id: request.workspace_id,
        measurement: request.measurement,
        nonce: nonce.as_bytes().to_vec(),
        issued_at: ISSUED_AT,
        report_data,
        proof: Proof::SevSnpAzure {
            report,
            vcek_cert_chain: chain.vcek_chain.clone(),
            var_data,
            ak_pub_tpm2b: synthetic_tpm2b_public(&modulus),
            quote_msg,
            quote_sig,
        },
    }
}

fn verified_identity(
    policy: &SealingPolicy,
    evidence: &Evidence,
    nonce: &Nonce,
) -> VerifiedAttestationIdentity {
    verify_runner_evidence(policy, evidence, nonce, NOW).unwrap()
}

fn app() -> Router {
    cp_api::router(AppState::with_authorizer(
        Arc::new(SoftwareKmsBackend::new(Zeroizing::new([42u8; 32]))),
        Arc::new(InMemoryNonceStore::new()),
        AuthMode::DevelopmentBearer(BearerToken::new(TOKEN.to_owned()).unwrap()),
        Arc::new(InMemoryDevelopmentAuthorizer::new()),
        Arc::new(|| NOW),
    ))
}

fn production_app() -> Router {
    cp_api::router(AppState::new(
        Arc::new(SoftwareKmsBackend::new(Zeroizing::new([42u8; 32]))),
        Arc::new(InMemoryNonceStore::new()),
        AuthMode::MutualTls,
        Arc::new(|| NOW),
    ))
}

/// Version 1 has no durable runner authorization data and must never remain
/// reachable from the default production router.
#[tokio::test]
async fn production_router_does_not_expose_v1_endpoints() {
    for (uri, body) in [
        ("/v1/seal/wrap-dek", wrap_body([1; 32], 300)),
        ("/v1/seal/release-dek", serde_json::json!({})),
    ] {
        let (status, _) = send(&production_app(), post(uri, None, body)).await;

        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
    }
}

/// Even an explicit migration-mode request must not make a production mTLS
/// state expose the development-only v1 aliases.
#[tokio::test]
async fn migration_mode_refuses_to_expose_v1_with_production_authentication() {
    let app = cp_api::router_with_mode(
        AppState::new(
            Arc::new(SoftwareKmsBackend::new(Zeroizing::new([42u8; 32]))),
            Arc::new(InMemoryNonceStore::new()),
            AuthMode::MutualTls,
            Arc::new(|| NOW),
        ),
        cp_api::RouterMode::DevelopmentMigration,
    );
    for (uri, body) in [
        ("/v1/seal/wrap-dek", wrap_body([1; 32], 300)),
        ("/v1/seal/release-dek", serde_json::json!({})),
    ] {
        let (status, _) = send(&app, post(uri, None, body)).await;

        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
    }
}

/// Development migration aliases are opt-in and never alter the production router.
#[tokio::test]
async fn development_migration_mode_exposes_v1_aliases_explicitly() {
    let app = cp_api::router_with_mode(
        AppState::with_authorizer(
            Arc::new(SoftwareKmsBackend::new(Zeroizing::new([42u8; 32]))),
            Arc::new(InMemoryNonceStore::new()),
            AuthMode::DevelopmentBearer(BearerToken::new(TOKEN.to_owned()).unwrap()),
            Arc::new(InMemoryDevelopmentAuthorizer::new()),
            Arc::new(|| NOW),
        ),
        cp_api::RouterMode::DevelopmentMigration,
    );
    let (status, _) = send(
        &app,
        post("/v1/seal/wrap-dek", Some(TOKEN), wrap_body([1; 32], 300)),
    )
    .await;

    assert_eq!(status, StatusCode::OK);
}

#[derive(Debug)]
struct CountingKms {
    inner: SoftwareKmsBackend,
    calls: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl KmsBackend for CountingKms {
    async fn wrap(
        &self,
        dek: &Zeroizing<[u8; 32]>,
        ctx: &BindingContext<'_>,
    ) -> Result<WrappedDek, KmsError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.wrap(dek, ctx).await
    }

    async fn unwrap(
        &self,
        wrapped: &WrappedDek,
        ctx: &BindingContext<'_>,
    ) -> Result<Zeroizing<[u8; 32]>, KmsError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.unwrap(wrapped, ctx).await
    }
}

#[derive(Debug)]
struct CountingNonceStore {
    inner: InMemoryNonceStore,
    claims: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl NonceStore for CountingNonceStore {
    async fn claim(
        &self,
        nonce: &[u8],
        expires_at: i64,
        now: i64,
    ) -> Result<bool, NonceStoreError> {
        self.claims.fetch_add(1, Ordering::SeqCst);
        self.inner.claim(nonce, expires_at, now).await
    }
}

/// A real handler must fail closed when its durable authorizer is unavailable.
#[derive(Debug)]
struct UnavailableAuthorizer;

#[async_trait::async_trait]
impl RunnerAuthorizer for UnavailableAuthorizer {
    async fn resolve_active_runner(
        &self,
        _principal: &ClientPrincipal,
        _now: i64,
    ) -> Result<AuthorizedRunner, AuthorizationError> {
        Err(AuthorizationError::Unavailable)
    }

    async fn require_policy_binding(
        &self,
        _runner: &AuthorizedRunner,
        _policy: &[u8; 32],
        _now: i64,
    ) -> Result<(), AuthorizationError> {
        Err(AuthorizationError::Unavailable)
    }

    async fn check_snapshot_binding(
        &self,
        _runner: &AuthorizedRunner,
        _binding: &NewSnapshotBinding,
        _now: i64,
    ) -> Result<(), AuthorizationError> {
        Err(AuthorizationError::Unavailable)
    }

    async fn record_snapshot_binding(
        &self,
        _runner: &AuthorizedRunner,
        _binding: &NewSnapshotBinding,
        _now: i64,
    ) -> Result<(), AuthorizationError> {
        Err(AuthorizationError::Unavailable)
    }

    async fn authorize_release(
        &self,
        _runner: &AuthorizedRunner,
        _request: &ReleaseAuthorization<'_>,
        _now: i64,
    ) -> Result<(), AuthorizationError> {
        Err(AuthorizationError::Unavailable)
    }
}

/// A nonce-store error must never turn into a successful release claim.
#[derive(Debug)]
struct UnavailableNonceStore;

#[async_trait::async_trait]
impl NonceStore for UnavailableNonceStore {
    async fn claim(
        &self,
        _nonce: &[u8],
        _expires_at: i64,
        _now: i64,
    ) -> Result<bool, NonceStoreError> {
        Err(NonceStoreError::Unavailable(
            "controlled nonce-store outage".to_owned(),
        ))
    }
}

/// Controlled durable transitions layered on top of the real development
/// authorizer. The wrapper always delegates first; each transition models a
/// record that changes after the request has already resolved its capability.
#[derive(Clone, Copy, Debug, Default)]
enum AuthorizationTransition {
    #[default]
    Active,
    RunnerRevoked,
    TenantDisabled,
    PolicyRevoked,
    SnapshotOwnedByOtherTenant,
    SameTenantSnapshotConflict,
    RestoreDenied,
}

#[derive(Debug, Default)]
struct ControlledAuthorizer {
    inner: InMemoryDevelopmentAuthorizer,
    transition: Mutex<AuthorizationTransition>,
}

/// Test adapter that retains the real development authorizer's snapshot and
/// policy behavior while enforcing one verified enrolled identity at release.
#[derive(Debug)]
struct IdentityBoundAuthorizer {
    inner: InMemoryDevelopmentAuthorizer,
    enrolled: VerifiedAttestationIdentity,
}

#[async_trait::async_trait]
impl RunnerAuthorizer for IdentityBoundAuthorizer {
    async fn resolve_active_runner(
        &self,
        principal: &ClientPrincipal,
        now: i64,
    ) -> Result<AuthorizedRunner, AuthorizationError> {
        self.inner.resolve_active_runner(principal, now).await
    }

    async fn require_policy_binding(
        &self,
        runner: &AuthorizedRunner,
        policy: &[u8; 32],
        now: i64,
    ) -> Result<(), AuthorizationError> {
        self.inner.require_policy_binding(runner, policy, now).await
    }

    async fn check_snapshot_binding(
        &self,
        runner: &AuthorizedRunner,
        binding: &NewSnapshotBinding,
        now: i64,
    ) -> Result<(), AuthorizationError> {
        self.inner
            .check_snapshot_binding(runner, binding, now)
            .await
    }

    async fn record_snapshot_binding(
        &self,
        runner: &AuthorizedRunner,
        binding: &NewSnapshotBinding,
        now: i64,
    ) -> Result<(), AuthorizationError> {
        self.inner
            .record_snapshot_binding(runner, binding, now)
            .await
    }

    async fn authorize_release(
        &self,
        runner: &AuthorizedRunner,
        request: &ReleaseAuthorization<'_>,
        now: i64,
    ) -> Result<(), AuthorizationError> {
        self.inner.authorize_release(runner, request, now).await?;
        if request.identity() == &self.enrolled {
            Ok(())
        } else {
            Err(AuthorizationError::RunnerNotAuthorized)
        }
    }
}

impl ControlledAuthorizer {
    fn set(&self, transition: AuthorizationTransition) {
        *self.transition.lock().unwrap() = transition;
    }

    /// Simulate a second, authenticated tenant winning the global snapshot
    /// identifier in its own durable store transaction while this request is
    /// held in the real KMS wrapper.
    fn record_other_tenant_snapshot(&self) {
        self.set(AuthorizationTransition::SnapshotOwnedByOtherTenant);
    }

    fn transition(&self) -> AuthorizationTransition {
        *self.transition.lock().unwrap()
    }

    fn active_runner_error(&self) -> Result<(), AuthorizationError> {
        match self.transition() {
            AuthorizationTransition::RunnerRevoked => Err(AuthorizationError::RunnerNotAuthorized),
            AuthorizationTransition::TenantDisabled => Err(AuthorizationError::TenantNotAuthorized),
            _ => Ok(()),
        }
    }
}

#[async_trait::async_trait]
impl RunnerAuthorizer for ControlledAuthorizer {
    async fn resolve_active_runner(
        &self,
        principal: &ClientPrincipal,
        now: i64,
    ) -> Result<AuthorizedRunner, AuthorizationError> {
        let runner = self.inner.resolve_active_runner(principal, now).await?;
        self.active_runner_error()?;
        Ok(runner)
    }

    async fn require_policy_binding(
        &self,
        runner: &AuthorizedRunner,
        policy: &[u8; 32],
        now: i64,
    ) -> Result<(), AuthorizationError> {
        self.inner
            .require_policy_binding(runner, policy, now)
            .await?;
        match self.transition() {
            AuthorizationTransition::PolicyRevoked => Err(AuthorizationError::PolicyNotAuthorized),
            _ => self.active_runner_error(),
        }
    }

    async fn check_snapshot_binding(
        &self,
        runner: &AuthorizedRunner,
        binding: &NewSnapshotBinding,
        now: i64,
    ) -> Result<(), AuthorizationError> {
        self.inner
            .check_snapshot_binding(runner, binding, now)
            .await?;
        match self.transition() {
            AuthorizationTransition::SnapshotOwnedByOtherTenant => {
                Err(AuthorizationError::SnapshotNotAuthorized)
            }
            AuthorizationTransition::SameTenantSnapshotConflict => {
                Err(AuthorizationError::SnapshotBindingConflict)
            }
            _ => self.active_runner_error(),
        }
    }

    async fn record_snapshot_binding(
        &self,
        runner: &AuthorizedRunner,
        binding: &NewSnapshotBinding,
        now: i64,
    ) -> Result<(), AuthorizationError> {
        // The transition is checked before the delegate's durable mutation:
        // a revoked capability or another tenant's inserted snapshot must
        // leave this request without a local snapshot binding.
        match self.transition() {
            AuthorizationTransition::PolicyRevoked => Err(AuthorizationError::PolicyNotAuthorized),
            AuthorizationTransition::SnapshotOwnedByOtherTenant => {
                Err(AuthorizationError::SnapshotNotAuthorized)
            }
            AuthorizationTransition::SameTenantSnapshotConflict => {
                Err(AuthorizationError::SnapshotBindingConflict)
            }
            _ => {
                self.active_runner_error()?;
                self.inner
                    .record_snapshot_binding(runner, binding, now)
                    .await
            }
        }
    }

    async fn authorize_release(
        &self,
        runner: &AuthorizedRunner,
        request: &ReleaseAuthorization<'_>,
        now: i64,
    ) -> Result<(), AuthorizationError> {
        self.inner.authorize_release(runner, request, now).await?;
        match self.transition() {
            AuthorizationTransition::RestoreDenied => Err(AuthorizationError::RestoreNotAuthorized),
            AuthorizationTransition::PolicyRevoked => Err(AuthorizationError::PolicyNotAuthorized),
            _ => self.active_runner_error(),
        }
    }
}

#[derive(Debug)]
struct DelayedFirstWrapKms {
    inner: SoftwareKmsBackend,
    calls: Arc<AtomicUsize>,
    started: Arc<Semaphore>,
    resume: Arc<Semaphore>,
}

#[async_trait::async_trait]
impl KmsBackend for DelayedFirstWrapKms {
    async fn wrap(
        &self,
        dek: &Zeroizing<[u8; 32]>,
        ctx: &BindingContext<'_>,
    ) -> Result<WrappedDek, KmsError> {
        if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
            self.started.add_permits(1);
            self.resume.acquire().await.unwrap().forget();
        }
        self.inner.wrap(dek, ctx).await
    }

    async fn unwrap(
        &self,
        wrapped: &WrappedDek,
        ctx: &BindingContext<'_>,
    ) -> Result<Zeroizing<[u8; 32]>, KmsError> {
        self.inner.unwrap(wrapped, ctx).await
    }
}

#[derive(Debug)]
struct FailingWrapKms {
    inner: SoftwareKmsBackend,
    calls: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl KmsBackend for FailingWrapKms {
    async fn wrap(
        &self,
        dek: &Zeroizing<[u8; 32]>,
        ctx: &BindingContext<'_>,
    ) -> Result<WrappedDek, KmsError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let _ = self.inner.wrap(dek, ctx).await?;
        Err(KmsError::Unavailable("controlled wrap failure".to_owned()))
    }

    async fn unwrap(
        &self,
        wrapped: &WrappedDek,
        ctx: &BindingContext<'_>,
    ) -> Result<Zeroizing<[u8; 32]>, KmsError> {
        self.inner.unwrap(wrapped, ctx).await
    }
}

#[derive(Debug)]
struct FailingUnwrapKms {
    inner: SoftwareKmsBackend,
    unwrap_calls: Arc<AtomicUsize>,
}

#[derive(Debug)]
struct UnavailableUnwrapKms {
    inner: SoftwareKmsBackend,
    unwrap_calls: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl KmsBackend for UnavailableUnwrapKms {
    async fn wrap(
        &self,
        dek: &Zeroizing<[u8; 32]>,
        ctx: &BindingContext<'_>,
    ) -> Result<WrappedDek, KmsError> {
        self.inner.wrap(dek, ctx).await
    }

    async fn unwrap(
        &self,
        wrapped: &WrappedDek,
        ctx: &BindingContext<'_>,
    ) -> Result<Zeroizing<[u8; 32]>, KmsError> {
        self.unwrap_calls.fetch_add(1, Ordering::SeqCst);
        let _ = self.inner.unwrap(wrapped, ctx).await?;
        Err(KmsError::Unavailable(
            "controlled Transit outage".to_owned(),
        ))
    }
}

#[async_trait::async_trait]
impl KmsBackend for FailingUnwrapKms {
    async fn wrap(
        &self,
        dek: &Zeroizing<[u8; 32]>,
        ctx: &BindingContext<'_>,
    ) -> Result<WrappedDek, KmsError> {
        self.inner.wrap(dek, ctx).await
    }

    async fn unwrap(
        &self,
        wrapped: &WrappedDek,
        ctx: &BindingContext<'_>,
    ) -> Result<Zeroizing<[u8; 32]>, KmsError> {
        self.unwrap_calls.fetch_add(1, Ordering::SeqCst);
        let _ = self.inner.unwrap(wrapped, ctx).await?;
        Err(KmsError::Authentication)
    }
}

fn controlled_app(
    kms: Arc<dyn KmsBackend>,
    nonces: Arc<dyn NonceStore>,
    authorizer: Arc<ControlledAuthorizer>,
) -> Router {
    cp_api::router(AppState::with_authorizer(
        kms,
        nonces,
        AuthMode::DevelopmentBearer(BearerToken::new(TOKEN.to_owned()).unwrap()),
        authorizer,
        Arc::new(|| NOW),
    ))
}

/// Every durable denial keeps its stable public reason, including the one
/// conflict that is safe to expose within the authenticated tenant.
#[tokio::test]
async fn durable_authorization_denials_have_exact_http_mappings() {
    for (transition, status, reason) in [
        (
            AuthorizationTransition::RunnerRevoked,
            StatusCode::FORBIDDEN,
            "runner_not_authorized",
        ),
        (
            AuthorizationTransition::TenantDisabled,
            StatusCode::FORBIDDEN,
            "tenant_not_authorized",
        ),
        (
            AuthorizationTransition::PolicyRevoked,
            StatusCode::FORBIDDEN,
            "policy_not_authorized",
        ),
        (
            AuthorizationTransition::SnapshotOwnedByOtherTenant,
            StatusCode::FORBIDDEN,
            "snapshot_not_authorized",
        ),
        (
            AuthorizationTransition::SameTenantSnapshotConflict,
            StatusCode::CONFLICT,
            "snapshot_binding_conflict",
        ),
    ] {
        let authorizer = Arc::new(ControlledAuthorizer::default());
        authorizer.set(transition);
        let kms_calls = Arc::new(AtomicUsize::new(0));
        let app = controlled_app(
            Arc::new(CountingKms {
                inner: SoftwareKmsBackend::new(Zeroizing::new([42u8; 32])),
                calls: Arc::clone(&kms_calls),
            }),
            Arc::new(InMemoryNonceStore::new()),
            authorizer,
        );

        let (got_status, body) = send(
            &app,
            post("/v2/seal/wrap-dek", Some(TOKEN), wrap_body([0x71; 32], 300)),
        )
        .await;

        assert_eq!(got_status, status, "{reason}: {body}");
        assert_eq!(body["reason"], reason);
        assert_eq!(kms_calls.load(Ordering::SeqCst), 0, "{reason}");
    }
}

/// An authorizer outage is a 503 and it stops before a key operation.
#[tokio::test]
async fn authorizer_outage_returns_503_before_kms() {
    let kms_calls = Arc::new(AtomicUsize::new(0));
    let app = cp_api::router(AppState::with_authorizer(
        Arc::new(CountingKms {
            inner: SoftwareKmsBackend::new(Zeroizing::new([42u8; 32])),
            calls: Arc::clone(&kms_calls),
        }),
        Arc::new(InMemoryNonceStore::new()),
        AuthMode::DevelopmentBearer(BearerToken::new(TOKEN.to_owned()).unwrap()),
        Arc::new(UnavailableAuthorizer),
        Arc::new(|| NOW),
    ));

    let (status, body) = send(
        &app,
        post("/v2/seal/wrap-dek", Some(TOKEN), wrap_body([0x70; 32], 300)),
    )
    .await;

    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(kms_calls.load(Ordering::SeqCst), 0);
}

/// A nonce-store outage is a 503 after authorization but before unwrap.
#[tokio::test]
async fn nonce_store_outage_returns_503_before_unwrap() {
    let kms_calls = Arc::new(AtomicUsize::new(0));
    let kms: Arc<dyn KmsBackend> = Arc::new(CountingKms {
        inner: SoftwareKmsBackend::new(Zeroizing::new([42u8; 32])),
        calls: Arc::clone(&kms_calls),
    });
    let authorizer: Arc<dyn RunnerAuthorizer> = Arc::new(InMemoryDevelopmentAuthorizer::new());
    let setup = cp_api::router(AppState::with_authorizer(
        Arc::clone(&kms),
        Arc::new(InMemoryNonceStore::new()),
        AuthMode::DevelopmentBearer(BearerToken::new(TOKEN.to_owned()).unwrap()),
        Arc::clone(&authorizer),
        Arc::new(|| NOW),
    ));
    let (wrapped, wrap_nonce) = wrap(&setup, [0x71; 32]).await;
    let (ev, nonce) = evidence();
    let app = cp_api::router(AppState::with_authorizer(
        kms,
        Arc::new(UnavailableNonceStore),
        AuthMode::DevelopmentBearer(BearerToken::new(TOKEN.to_owned()).unwrap()),
        authorizer,
        Arc::new(|| NOW),
    ));

    let (status, body) = send(
        &app,
        post(
            "/v2/seal/release-dek",
            Some(TOKEN),
            release_body(&wrapped, &wrap_nonce, &ev, &nonce, 300),
        ),
    )
    .await;

    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(kms_calls.load(Ordering::SeqCst), 1, "unwrap was called");
}

/// A failed KMS wrap cannot create a durable authorization binding. A retry
/// with the same snapshot but a real KMS must therefore be accepted.
#[tokio::test]
async fn kms_wrap_failure_leaves_no_snapshot_binding() {
    let authorizer = Arc::new(ControlledAuthorizer::default());
    let calls = Arc::new(AtomicUsize::new(0));
    let failed = controlled_app(
        Arc::new(FailingWrapKms {
            inner: SoftwareKmsBackend::new(Zeroizing::new([42u8; 32])),
            calls: Arc::clone(&calls),
        }),
        Arc::new(InMemoryNonceStore::new()),
        Arc::clone(&authorizer),
    );

    let (status, body) = send(
        &failed,
        post("/v2/seal/wrap-dek", Some(TOKEN), wrap_body([0x72; 32], 300)),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let retry = controlled_app(
        Arc::new(SoftwareKmsBackend::new(Zeroizing::new([42u8; 32]))),
        Arc::new(InMemoryNonceStore::new()),
        authorizer,
    );
    let (retry_status, retry_body) = send(
        &retry,
        post("/v2/seal/wrap-dek", Some(TOKEN), wrap_body([0x73; 32], 300)),
    )
    .await;
    assert_eq!(retry_status, StatusCode::OK, "{retry_body}");
}

/// A certificate or policy that is revoked while KMS is wrapping is rechecked
/// before persistence, so no ciphertext is returned and no binding survives.
#[tokio::test]
async fn post_kms_revocation_denies_and_leaves_no_snapshot_binding() {
    for (transition, reason) in [
        (
            AuthorizationTransition::RunnerRevoked,
            "runner_not_authorized",
        ),
        (
            AuthorizationTransition::PolicyRevoked,
            "policy_not_authorized",
        ),
    ] {
        let authorizer = Arc::new(ControlledAuthorizer::default());
        let started = Arc::new(Semaphore::new(0));
        let resume = Arc::new(Semaphore::new(0));
        let calls = Arc::new(AtomicUsize::new(0));
        let app = controlled_app(
            Arc::new(DelayedFirstWrapKms {
                inner: SoftwareKmsBackend::new(Zeroizing::new([42u8; 32])),
                calls: Arc::clone(&calls),
                started: Arc::clone(&started),
                resume: Arc::clone(&resume),
            }),
            Arc::new(InMemoryNonceStore::new()),
            Arc::clone(&authorizer),
        );
        let first_app = app.clone();
        let first = tokio::spawn(async move {
            send(
                &first_app,
                post("/v2/seal/wrap-dek", Some(TOKEN), wrap_body([0x74; 32], 300)),
            )
            .await
        });
        started.acquire().await.unwrap().forget();
        authorizer.set(transition);
        resume.add_permits(1);
        let (status, body) = first.await.unwrap();
        assert_eq!(status, StatusCode::FORBIDDEN, "{reason}: {body}");
        assert_eq!(body["reason"], reason);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        authorizer.set(AuthorizationTransition::Active);
        let retry = controlled_app(
            Arc::new(SoftwareKmsBackend::new(Zeroizing::new([42u8; 32]))),
            Arc::new(InMemoryNonceStore::new()),
            authorizer,
        );
        let (retry_status, retry_body) = send(
            &retry,
            post("/v2/seal/wrap-dek", Some(TOKEN), wrap_body([0x75; 32], 300)),
        )
        .await;
        assert_eq!(retry_status, StatusCode::OK, "{reason}: {retry_body}");
    }
}

/// A different same-tenant request that wins while KMS is delayed turns the
/// first response into a 409 and discards its newly wrapped ciphertext.
#[tokio::test]
async fn concurrent_same_tenant_snapshot_binding_returns_conflict_after_kms() {
    let authorizer = Arc::new(ControlledAuthorizer::default());
    let started = Arc::new(Semaphore::new(0));
    let resume = Arc::new(Semaphore::new(0));
    let calls = Arc::new(AtomicUsize::new(0));
    let app = controlled_app(
        Arc::new(DelayedFirstWrapKms {
            inner: SoftwareKmsBackend::new(Zeroizing::new([42u8; 32])),
            calls: Arc::clone(&calls),
            started: Arc::clone(&started),
            resume: Arc::clone(&resume),
        }),
        Arc::new(InMemoryNonceStore::new()),
        authorizer,
    );
    let first_app = app.clone();
    let first = tokio::spawn(async move {
        send(
            &first_app,
            post("/v2/seal/wrap-dek", Some(TOKEN), wrap_body([0x76; 32], 300)),
        )
        .await
    });
    started.acquire().await.unwrap().forget();
    let mut winner = wrap_body([0x77; 32], 300);
    winner["manifest_canonical_sha256"] =
        "1111111111111111111111111111111111111111111111111111111111111111".into();
    let (winner_status, winner_body) =
        send(&app, post("/v2/seal/wrap-dek", Some(TOKEN), winner)).await;
    assert_eq!(winner_status, StatusCode::OK, "{winner_body}");
    resume.add_permits(1);
    let (first_status, first_body) = first.await.unwrap();
    assert_eq!(first_status, StatusCode::CONFLICT, "{first_body}");
    assert_eq!(first_body["reason"], "snapshot_binding_conflict");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

/// A global collision owned by another tenant stays a collapsed denial after
/// KMS; clearing the competing durable record proves this request did not bind.
#[tokio::test]
async fn cross_tenant_snapshot_collision_after_kms_is_not_a_conflict() {
    let authorizer = Arc::new(ControlledAuthorizer::default());
    let started = Arc::new(Semaphore::new(0));
    let resume = Arc::new(Semaphore::new(0));
    let app = controlled_app(
        Arc::new(DelayedFirstWrapKms {
            inner: SoftwareKmsBackend::new(Zeroizing::new([42u8; 32])),
            calls: Arc::new(AtomicUsize::new(0)),
            started: Arc::clone(&started),
            resume: Arc::clone(&resume),
        }),
        Arc::new(InMemoryNonceStore::new()),
        Arc::clone(&authorizer),
    );
    let first_app = app.clone();
    let first = tokio::spawn(async move {
        send(
            &first_app,
            post("/v2/seal/wrap-dek", Some(TOKEN), wrap_body([0x78; 32], 300)),
        )
        .await
    });
    started.acquire().await.unwrap().forget();
    authorizer.record_other_tenant_snapshot();
    resume.add_permits(1);
    let (status, body) = first.await.unwrap();
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["reason"], "snapshot_not_authorized");

    authorizer.set(AuthorizationTransition::Active);
    let retry = controlled_app(
        Arc::new(SoftwareKmsBackend::new(Zeroizing::new([42u8; 32]))),
        Arc::new(InMemoryNonceStore::new()),
        authorizer,
    );
    let (retry_status, retry_body) = send(
        &retry,
        post("/v2/seal/wrap-dek", Some(TOKEN), wrap_body([0x79; 32], 300)),
    )
    .await;
    assert_eq!(retry_status, StatusCode::OK, "{retry_body}");
}

/// Authorization denial and replay each stop before the KMS; a failed unwrap
/// happens after the claim and therefore spends the nonce exactly once.
#[tokio::test]
async fn release_order_preserves_nonce_and_kms_boundaries() {
    let authorizer = Arc::new(ControlledAuthorizer::default());
    let kms_calls = Arc::new(AtomicUsize::new(0));
    let nonce_claims = Arc::new(AtomicUsize::new(0));
    let app = controlled_app(
        Arc::new(CountingKms {
            inner: SoftwareKmsBackend::new(Zeroizing::new([42u8; 32])),
            calls: Arc::clone(&kms_calls),
        }),
        Arc::new(CountingNonceStore {
            inner: InMemoryNonceStore::new(),
            claims: Arc::clone(&nonce_claims),
        }),
        Arc::clone(&authorizer),
    );
    let (wrapped, wrap_nonce) = wrap(&app, [0x7a; 32]).await;
    authorizer.set(AuthorizationTransition::RestoreDenied);
    let (ev, nonce) = evidence();
    let body = release_body(&wrapped, &wrap_nonce, &ev, &nonce, 300);
    let (denied_status, denied_body) = send(
        &app,
        post("/v2/seal/release-dek", Some(TOKEN), body.clone()),
    )
    .await;
    assert_eq!(denied_status, StatusCode::FORBIDDEN, "{denied_body}");
    assert_eq!(denied_body["reason"], "restore_not_authorized");
    assert_eq!(nonce_claims.load(Ordering::SeqCst), 0);
    assert_eq!(kms_calls.load(Ordering::SeqCst), 1);

    authorizer.set(AuthorizationTransition::Active);
    let (first_status, first_body) = send(
        &app,
        post("/v2/seal/release-dek", Some(TOKEN), body.clone()),
    )
    .await;
    assert_eq!(first_status, StatusCode::OK, "{first_body}");
    let calls_after_first = kms_calls.load(Ordering::SeqCst);
    let (replay_status, replay_body) =
        send(&app, post("/v2/seal/release-dek", Some(TOKEN), body)).await;
    assert_eq!(replay_status, StatusCode::FORBIDDEN, "{replay_body}");
    assert_eq!(replay_body["reason"], "nonce_replay");
    assert_eq!(kms_calls.load(Ordering::SeqCst), calls_after_first);

    let failed_authorizer = Arc::new(ControlledAuthorizer::default());
    let unwrap_calls = Arc::new(AtomicUsize::new(0));
    let failed = controlled_app(
        Arc::new(FailingUnwrapKms {
            inner: SoftwareKmsBackend::new(Zeroizing::new([42u8; 32])),
            unwrap_calls: Arc::clone(&unwrap_calls),
        }),
        Arc::new(InMemoryNonceStore::new()),
        failed_authorizer,
    );
    let (failed_wrapped, failed_wrap_nonce) = wrap(&failed, [0x7b; 32]).await;
    let (failed_ev, failed_nonce) = evidence_with(vec![2u8; 32], &signing_key());
    let failed_body = release_body(
        &failed_wrapped,
        &failed_wrap_nonce,
        &failed_ev,
        &failed_nonce,
        300,
    );
    let (unwrap_status, unwrap_body) = send(
        &failed,
        post("/v2/seal/release-dek", Some(TOKEN), failed_body.clone()),
    )
    .await;
    assert_eq!(unwrap_status, StatusCode::FORBIDDEN, "{unwrap_body}");
    assert_eq!(unwrap_body["reason"], "unwrap_failed");
    let (spent_status, spent_body) = send(
        &failed,
        post("/v2/seal/release-dek", Some(TOKEN), failed_body),
    )
    .await;
    assert_eq!(spent_status, StatusCode::FORBIDDEN, "{spent_body}");
    assert_eq!(spent_body["reason"], "nonce_replay");
    assert_eq!(unwrap_calls.load(Ordering::SeqCst), 1);
}

/// A remote KMS outage has one stable public response on both seal paths; its
/// backend diagnostic must never reach the caller.
#[tokio::test]
async fn kms_outage_is_sanitized_for_wrap_and_release() {
    let wrap_authorizer = Arc::new(ControlledAuthorizer::default());
    let wrap_calls = Arc::new(AtomicUsize::new(0));
    let wrap_app = controlled_app(
        Arc::new(FailingWrapKms {
            inner: SoftwareKmsBackend::new(Zeroizing::new([42u8; 32])),
            calls: Arc::clone(&wrap_calls),
        }),
        Arc::new(InMemoryNonceStore::new()),
        wrap_authorizer,
    );
    let (wrap_status, wrap_body) = send(
        &wrap_app,
        post("/v2/seal/wrap-dek", Some(TOKEN), wrap_body([0x7c; 32], 300)),
    )
    .await;
    assert_eq!(wrap_status, StatusCode::SERVICE_UNAVAILABLE, "{wrap_body}");
    assert_eq!(wrap_body["reason"], "service unavailable");
    assert!(!wrap_body.to_string().contains("controlled"));
    assert_eq!(wrap_calls.load(Ordering::SeqCst), 1);

    let authorizer = Arc::new(ControlledAuthorizer::default());
    let setup = controlled_app(
        Arc::new(SoftwareKmsBackend::new(Zeroizing::new([42u8; 32]))),
        Arc::new(InMemoryNonceStore::new()),
        Arc::clone(&authorizer),
    );
    let (wrapped, wrap_nonce) = wrap(&setup, [0x7d; 32]).await;
    let unwrap_calls = Arc::new(AtomicUsize::new(0));
    let release_app = controlled_app(
        Arc::new(UnavailableUnwrapKms {
            inner: SoftwareKmsBackend::new(Zeroizing::new([42u8; 32])),
            unwrap_calls: Arc::clone(&unwrap_calls),
        }),
        Arc::new(InMemoryNonceStore::new()),
        authorizer,
    );
    let (ev, nonce) = evidence_with(vec![3u8; 32], &signing_key());
    let (release_status, release_body) = send(
        &release_app,
        post(
            "/v2/seal/release-dek",
            Some(TOKEN),
            release_body(&wrapped, &wrap_nonce, &ev, &nonce, 300),
        ),
    )
    .await;
    assert_eq!(
        release_status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{release_body}"
    );
    assert_eq!(release_body["reason"], "service unavailable");
    assert!(!release_body.to_string().contains("controlled"));
    assert_eq!(unwrap_calls.load(Ordering::SeqCst), 1);
}

async fn assert_identity_substitution_stops_before_nonce_and_unwrap(
    label: &str,
    policy: SealingPolicy,
    enrolled: VerifiedAttestationIdentity,
    substituted_evidence: Evidence,
    substituted_nonce: Nonce,
    expected_reason: Option<&str>,
) {
    let kms_calls = Arc::new(AtomicUsize::new(0));
    let nonce_claims = Arc::new(AtomicUsize::new(0));
    let app = cp_api::router(AppState::with_authorizer(
        Arc::new(CountingKms {
            inner: SoftwareKmsBackend::new(Zeroizing::new([42u8; 32])),
            calls: Arc::clone(&kms_calls),
        }),
        Arc::new(CountingNonceStore {
            inner: InMemoryNonceStore::new(),
            claims: Arc::clone(&nonce_claims),
        }),
        AuthMode::DevelopmentBearer(BearerToken::new(TOKEN.to_owned()).unwrap()),
        Arc::new(IdentityBoundAuthorizer {
            inner: InMemoryDevelopmentAuthorizer::new(),
            enrolled,
        }),
        Arc::new(|| NOW),
    ));
    let (wrap_status, wrap_response) = send(
        &app,
        post(
            "/v2/seal/wrap-dek",
            Some(TOKEN),
            wrap_body_with_policy([0x6f; 32], policy.clone()),
        ),
    )
    .await;
    assert_eq!(wrap_status, StatusCode::OK, "{label}: {wrap_response}");
    let wrapped = wrap_response["wrapped_dek_b64"].as_str().unwrap();
    let wrap_nonce = wrap_response["wrap_nonce_b64"].as_str().unwrap();

    let (status, body) = send(
        &app,
        post(
            "/v2/seal/release-dek",
            Some(TOKEN),
            release_body_with_policy(
                wrapped,
                wrap_nonce,
                &substituted_evidence,
                &substituted_nonce,
                policy,
            ),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{label}: {body}");
    if let Some(reason) = expected_reason {
        assert_eq!(body["reason"], reason, "{label}: {body}");
    }
    assert_eq!(nonce_claims.load(Ordering::SeqCst), 0, "{label}");
    assert_eq!(kms_calls.load(Ordering::SeqCst), 1, "{label}");
}

/// A different software signer is rejected by the single-signer policy before
/// durable authorization. A different direct SNP report or Azure vTPM AK
/// reaches durable authorization but cannot use identity A's binding. Neither
/// form may reach nonce claim or release KMS access.
#[tokio::test]
async fn identity_substitution_is_denied_before_nonce_and_release_kms() {
    let software_enrolled_key = SigningKey::from_bytes(&[0x61; 32]);
    let software_substituted_key = SigningKey::from_bytes(&[0x62; 32]);
    let software_policy = SealingPolicy {
        accept_provider_types: vec![ProviderType::Software],
        freshness_seconds: 300,
        trust_anchor: SealingTrustAnchor::Software {
            expected_signer: software_enrolled_key.verifying_key().to_bytes(),
        },
        expected_measurement: Some(Measurement([3u8; 32])),
    };
    let software_enrolled_nonce = Nonce::new(vec![0x63; 32]).unwrap();
    let software_enrolled_evidence = SoftwareProvider::new(software_enrolled_key)
        .generate(
            &EvidenceRequest {
                workspace_id: "ws-test".to_owned(),
                measurement: Measurement([3u8; 32]),
                nonce: software_enrolled_nonce.clone(),
            },
            ISSUED_AT,
        )
        .unwrap();
    let software_enrolled_identity = verified_identity(
        &software_policy,
        &software_enrolled_evidence,
        &software_enrolled_nonce,
    );
    let (software_substituted_evidence, software_substituted_nonce) =
        evidence_with(vec![0x64; 32], &software_substituted_key);
    assert_identity_substitution_stops_before_nonce_and_unwrap(
        "software",
        software_policy,
        software_enrolled_identity,
        software_substituted_evidence,
        software_substituted_nonce,
        None,
    )
    .await;

    let direct_chain = synthetic_snp_chain();
    let direct_policy = snp_policy(&direct_chain);
    let direct_enrolled_nonce = Nonce::new(vec![0x65; 32]).unwrap();
    let direct_enrolled_evidence = direct_snp_evidence(
        &direct_chain,
        direct_enrolled_nonce.clone(),
        [0x66; 64],
        [0x67; 32],
    );
    let direct_enrolled_identity = verified_identity(
        &direct_policy,
        &direct_enrolled_evidence,
        &direct_enrolled_nonce,
    );
    let direct_substituted_nonce = Nonce::new(vec![0x68; 32]).unwrap();
    let direct_substituted_evidence = direct_snp_evidence(
        &direct_chain,
        direct_substituted_nonce.clone(),
        [0x69; 64],
        [0x6a; 32],
    );
    assert_identity_substitution_stops_before_nonce_and_unwrap(
        "direct-snp",
        direct_policy,
        direct_enrolled_identity,
        direct_substituted_evidence,
        direct_substituted_nonce,
        Some("runner_not_authorized"),
    )
    .await;

    let azure_chain = synthetic_snp_chain();
    let azure_policy = snp_policy(&azure_chain);
    let mut rng = rand::thread_rng();
    let azure_enrolled_key = rsa::RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let azure_substituted_key = rsa::RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let azure_enrolled_nonce = Nonce::new(vec![0x6b; 32]).unwrap();
    let azure_enrolled_evidence = azure_snp_evidence(
        &azure_chain,
        azure_enrolled_key,
        azure_enrolled_nonce.clone(),
        [0x6c; 64],
        [0x6d; 32],
    );
    let azure_enrolled_identity = verified_identity(
        &azure_policy,
        &azure_enrolled_evidence,
        &azure_enrolled_nonce,
    );
    let azure_substituted_nonce = Nonce::new(vec![0x6e; 32]).unwrap();
    let azure_substituted_evidence = azure_snp_evidence(
        &azure_chain,
        azure_substituted_key,
        azure_substituted_nonce.clone(),
        [0x6c; 64],
        [0x6d; 32],
    );
    assert_identity_substitution_stops_before_nonce_and_unwrap(
        "azure-vtpm",
        azure_policy,
        azure_enrolled_identity,
        azure_substituted_evidence,
        azure_substituted_nonce,
        Some("runner_not_authorized"),
    )
    .await;
}

fn counted_production_app() -> (Router, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let kms_calls = Arc::new(AtomicUsize::new(0));
    let nonce_claims = Arc::new(AtomicUsize::new(0));
    let kms = CountingKms {
        inner: SoftwareKmsBackend::new(Zeroizing::new([42u8; 32])),
        calls: Arc::clone(&kms_calls),
    };
    let nonces = CountingNonceStore {
        inner: InMemoryNonceStore::new(),
        claims: Arc::clone(&nonce_claims),
    };

    (
        cp_api::router(AppState::new(
            Arc::new(kms),
            Arc::new(nonces),
            AuthMode::MutualTls,
            Arc::new(|| NOW),
        )),
        kms_calls,
        nonce_claims,
    )
}

fn post(uri: &str, token: Option<&str>, body: serde_json::Value) -> Request<Body> {
    let mut req = Request::builder().method("POST").uri(uri);
    if let Some(t) = token {
        req = req.header("Authorization", format!("Bearer {t}"));
    }
    req.header("Content-Type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

async fn send(app: &Router, req: Request<Body>) -> (StatusCode, serde_json::Value) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, json)
}

fn wrap_body(dek: [u8; 32], freshness: u64) -> serde_json::Value {
    wrap_body_with_policy(dek, policy(freshness))
}

fn wrap_body_with_policy(dek: [u8; 32], policy: SealingPolicy) -> serde_json::Value {
    serde_json::json!({
        "dek_b64": B64.encode(dek),
        "snapshot_id": SNAPSHOT,
        "workspace_id": "ws-test",
        "manifest_canonical_sha256": MANIFEST,
        "policy": policy,
    })
}

fn release_body(
    wrapped_dek_b64: &str,
    wrap_nonce_b64: &str,
    ev: &Evidence,
    nonce: &Nonce,
    freshness: u64,
) -> serde_json::Value {
    release_body_with_policy(
        wrapped_dek_b64,
        wrap_nonce_b64,
        ev,
        nonce,
        policy(freshness),
    )
}

fn release_body_with_policy(
    wrapped_dek_b64: &str,
    wrap_nonce_b64: &str,
    ev: &Evidence,
    nonce: &Nonce,
    policy: SealingPolicy,
) -> serde_json::Value {
    serde_json::json!({
        "wrapped_dek_b64": wrapped_dek_b64,
        "wrap_nonce_b64": wrap_nonce_b64,
        "snapshot_id": SNAPSHOT,
        "manifest_canonical_sha256": MANIFEST,
        "policy": policy,
        "evidence": ev,
        "nonce_b64": B64.encode(nonce.as_bytes()),
    })
}

/// Wrap a DEK and return `(wrapped_dek_b64, wrap_nonce_b64)`.
async fn wrap(app: &Router, dek: [u8; 32]) -> (String, String) {
    let (status, body) = send(
        app,
        post("/v2/seal/wrap-dek", Some(TOKEN), wrap_body(dek, 300)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    (
        body["wrapped_dek_b64"].as_str().unwrap().to_owned(),
        body["wrap_nonce_b64"].as_str().unwrap().to_owned(),
    )
}

/// A production request is authenticated by the TLS server's certificate
/// identity, not by a bearer credential that a client can replay.
#[tokio::test]
async fn production_without_a_durable_authorizer_denies_an_mtls_principal() {
    let app = production_app().layer(Extension(ClientPrincipal::from_fingerprint([7; 32])));

    let (status, _) = send(
        &app,
        post("/v2/seal/wrap-dek", None, wrap_body([1; 32], 300)),
    )
    .await;

    assert_eq!(status, StatusCode::FORBIDDEN);
}

/// A bearer can authenticate only development traffic; it is never a
/// production replacement for the TLS server's certificate principal.
#[tokio::test]
async fn production_rejects_bearer_without_principal() {
    let (app, kms_calls, _) = counted_production_app();
    let (status, body) = send(
        &app,
        post("/v2/seal/wrap-dek", Some(TOKEN), wrap_body([1; 32], 300)),
    )
    .await;

    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(kms_calls.load(Ordering::SeqCst), 0);
    assert!(!body.to_string().contains(TOKEN), "{body}");
}

/// Authentication must reject this before the invalid evidence can reach the
/// attestation gate, and before it can touch replay protection or the KMS.
#[tokio::test]
async fn production_unauthorized_release_skips_attestation_replay_and_kms() {
    let (app, kms_calls, nonce_claims) = counted_production_app();
    let rejected_signer = SigningKey::from_bytes(&[9u8; 32]);
    let (invalid_evidence, nonce) = evidence_with(vec![4u8; 32], &rejected_signer);

    let (status, body) = send(
        &app,
        post(
            "/v2/seal/release-dek",
            Some(TOKEN),
            release_body(
                &B64.encode([0u8; 48]),
                &B64.encode([0u8; 12]),
                &invalid_evidence,
                &nonce,
                300,
            ),
        ),
    )
    .await;

    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(nonce_claims.load(Ordering::SeqCst), 0);
    assert_eq!(kms_calls.load(Ordering::SeqCst), 0);
    assert!(!body.to_string().contains(TOKEN), "{body}");
}

/// Development mode is explicit: a valid configured bearer authenticates it
/// even without a TLS principal, and receives the fixed development identity.
#[test]
fn development_bearer_returns_the_fixed_development_principal() {
    let auth = AuthMode::DevelopmentBearer(BearerToken::new(TOKEN.to_owned()).unwrap());
    let header = format!("Bearer {TOKEN}");

    let principal = authenticate_request(&auth, None, Some(&header)).unwrap();

    assert_eq!(format!("{principal:?}"), "ClientPrincipal(development)");
}

/// A TLS principal must not become an alternate development credential.
#[tokio::test]
async fn development_rejects_a_principal_without_its_configured_bearer() {
    let app = app().layer(Extension(ClientPrincipal::from_fingerprint([8; 32])));

    for token in [None, Some("wrong-token")] {
        let (status, _) = send(
            &app,
            post("/v2/seal/wrap-dek", token, wrap_body([1; 32], 300)),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "token: {token:?}");
    }
}

/// The whole point: a DEK wrapped at seal time comes back at restore time when
/// the evidence satisfies the policy.
#[tokio::test]
async fn wrap_then_release_round_trips_the_dek() {
    let app = app();
    let dek = [77u8; 32];
    let (wrapped, wrap_nonce) = wrap(&app, dek).await;
    let (ev, nonce) = evidence();

    let (status, body) = send(
        &app,
        post(
            "/v2/seal/release-dek",
            Some(TOKEN),
            release_body(&wrapped, &wrap_nonce, &ev, &nonce, 300),
        ),
    )
    .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    let got = B64.decode(body["dek_b64"].as_str().unwrap()).unwrap();
    assert_eq!(got, dek);
}

/// A spent nonce is refused.
#[tokio::test]
async fn a_replayed_nonce_is_denied_with_403() {
    let app = app();
    let (wrapped, wrap_nonce) = wrap(&app, [77u8; 32]).await;
    let (ev, nonce) = evidence();
    let body = release_body(&wrapped, &wrap_nonce, &ev, &nonce, 300);

    let (first, _) = send(
        &app,
        post("/v2/seal/release-dek", Some(TOKEN), body.clone()),
    )
    .await;
    assert_eq!(first, StatusCode::OK);

    let (second, err) = send(&app, post("/v2/seal/release-dek", Some(TOKEN), body)).await;
    assert_eq!(second, StatusCode::FORBIDDEN);
    assert_eq!(err["reason"], "nonce_replay");
}

/// The gate runs before the replay claim, so a request the gate rejects must
/// not burn the nonce. Otherwise anyone can invalidate a runner's evidence.
#[tokio::test]
async fn a_gate_denial_does_not_spend_the_nonce() {
    let app = app();
    let (wrapped, wrap_nonce) = wrap(&app, [77u8; 32]).await;

    // Evidence signed by a key the policy does not pin.
    let attacker = SigningKey::from_bytes(&[8u8; 32]);
    let (bad_ev, nonce) = evidence_with(vec![1u8; 32], &attacker);

    let (denied, err) = send(
        &app,
        post(
            "/v2/seal/release-dek",
            Some(TOKEN),
            release_body(&wrapped, &wrap_nonce, &bad_ev, &nonce, 300),
        ),
    )
    .await;
    assert_eq!(denied, StatusCode::FORBIDDEN);
    assert!(
        err["reason"].as_str().unwrap().contains("UntrustedSigner"),
        "denial must carry a reason: {err}"
    );

    // The same nonce, now with good evidence, must still work.
    let (good_ev, nonce) = evidence();
    let (status, body) = send(
        &app,
        post(
            "/v2/seal/release-dek",
            Some(TOKEN),
            release_body(&wrapped, &wrap_nonce, &good_ev, &nonce, 300),
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "gate denial spent the nonce: {body}"
    );
}

/// Every distinct gate denial reaches the client as a 403 with a reason, and
/// none of them is reported as an outage.
///
/// This test sweeps the denial kinds that are reachable at this endpoint.
#[tokio::test]
async fn every_gate_denial_is_a_403_with_a_reason_never_a_500() {
    let app = app();
    let (wrapped, wrap_nonce) = wrap(&app, [77u8; 32]).await;

    // Untrusted signer.
    let attacker = SigningKey::from_bytes(&[8u8; 32]);
    let (untrusted, n1) = evidence_with(vec![1u8; 32], &attacker);

    // Measurement mismatch: correct signer, wrong workspace measurement.
    let nonce2 = Nonce::new(vec![2u8; 32]).unwrap();
    let mismatched = SoftwareProvider::new(signing_key())
        .generate(
            &EvidenceRequest {
                workspace_id: "ws-test".to_owned(),
                measurement: Measurement([0xEE; 32]),
                nonce: nonce2.clone(),
            },
            ISSUED_AT,
        )
        .unwrap();

    for (name, ev, nonce, want) in [
        ("untrusted signer", untrusted, n1, "UntrustedSigner"),
        ("measurement mismatch", mismatched, nonce2, "Measurement"),
    ] {
        let (status, err) = send(
            &app,
            post(
                "/v2/seal/release-dek",
                Some(TOKEN),
                release_body(&wrapped, &wrap_nonce, &ev, &nonce, 300),
            ),
        )
        .await;

        assert_eq!(status, StatusCode::FORBIDDEN, "{name}: {err}");
        assert!(
            err["reason"].as_str().unwrap().contains(want),
            "{name}: reason lost: {err}"
        );
    }
}

/// The replay regression both reviewers derived independently.
///
/// The gate's freshness window is symmetric, so evidence stamped ahead of the
/// control plane's clock stays acceptable well past the first claim. When the
/// nonce record was anchored at the claim instant it expired first, and the
/// same blob released the DEK a second time.
#[tokio::test]
async fn evidence_stamped_ahead_of_the_cp_clock_cannot_be_replayed() {
    use std::sync::atomic::{AtomicI64, Ordering};

    // The runtime's clock is 200s ahead: it stamps issued_at = ISSUED_AT while
    // the CP is still at ISSUED_AT - 200.
    static CP_NOW: AtomicI64 = AtomicI64::new(ISSUED_AT - 200);

    let app = cp_api::router(AppState::with_authorizer(
        Arc::new(SoftwareKmsBackend::new(Zeroizing::new([42u8; 32]))),
        Arc::new(InMemoryNonceStore::new()),
        AuthMode::DevelopmentBearer(BearerToken::new(TOKEN.to_owned()).unwrap()),
        Arc::new(InMemoryDevelopmentAuthorizer::new()),
        Arc::new(|| CP_NOW.load(Ordering::SeqCst)),
    ));

    let (wrapped, wrap_nonce) = wrap(&app, [77u8; 32]).await;
    let (ev, nonce) = evidence();
    let body = release_body(&wrapped, &wrap_nonce, &ev, &nonce, 300);

    let (first, _) = send(
        &app,
        post("/v2/seal/release-dek", Some(TOKEN), body.clone()),
    )
    .await;
    assert_eq!(first, StatusCode::OK);

    // Advance past claim_instant + freshness, where the old record died, but
    // stay inside the window where the gate still accepts the evidence.
    CP_NOW.store(ISSUED_AT + 101, Ordering::SeqCst);

    let (second, err) = send(&app, post("/v2/seal/release-dek", Some(TOKEN), body)).await;
    assert_eq!(
        second,
        StatusCode::FORBIDDEN,
        "evidence replayed after the record expired early: {err}"
    );
    assert_eq!(err["reason"], "nonce_replay");
}

/// A trust anchor the release path can never reconstruct must fail at seal
/// time, while the plaintext DEK still exists.
///
/// Accepting it would return 200, the runtime would discard the plaintext,
/// and every later release would fail permanently — the policy is inside the
/// GCM associated data, so it cannot be corrected afterwards.
#[tokio::test]
async fn wrap_rejects_a_trust_anchor_that_release_could_never_accept() {
    let app = app();

    // Find 32 bytes that are genuinely not a decompressible Edwards point,
    // rather than assuming a hardcoded pattern is one. Roughly half of all
    // 32-byte strings qualify, which is why a truncated or mistyped key hits
    // this by accident.
    let bad_signer = (0u8..=255)
        .map(|i| {
            let mut b = [1u8; 32];
            b[31] = i;
            b
        })
        .find(|b| ed25519_dalek::VerifyingKey::from_bytes(b).is_err())
        .expect("no non-point found in the sampled range");

    let mut body = wrap_body([77u8; 32], 300);
    body["policy"]["trust_anchor"]["expected_signer"] = B64.encode(bad_signer).into();

    let (status, err) = send(&app, post("/v2/seal/wrap-dek", Some(TOKEN), body)).await;

    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "wrap accepted an unrecoverable anchor: {err}"
    );
}

/// An unwrap whose binding context does not match is a denial, not a fault.
#[tokio::test]
async fn an_unwrap_under_a_different_policy_is_403() {
    let app = app();
    let (wrapped, wrap_nonce) = wrap(&app, [77u8; 32]).await;
    let (ev, nonce) = evidence();

    // Same shape, different freshness -> different policy hash -> different AAD.
    let (status, err) = send(
        &app,
        post(
            "/v2/seal/release-dek",
            Some(TOKEN),
            release_body(&wrapped, &wrap_nonce, &ev, &nonce, 600),
        ),
    )
    .await;

    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(err["reason"], "snapshot_not_authorized");
}

#[tokio::test]
async fn both_endpoints_reject_a_bad_or_missing_token_with_401() {
    let app = app();
    let (ev, nonce) = evidence();

    for (uri, body) in [
        ("/v2/seal/wrap-dek", wrap_body([77u8; 32], 300)),
        (
            "/v2/seal/release-dek",
            release_body(
                &B64.encode([0u8; 48]),
                &B64.encode([0u8; 12]),
                &ev,
                &nonce,
                300,
            ),
        ),
    ] {
        for token in [None, Some("wrong-token")] {
            let (status, _) = send(&app, post(uri, token, body.clone())).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{uri} with {token:?}");
        }
    }
}

/// Every malformed field is a 400, and none of them is reported as a denial.
#[tokio::test]
async fn malformed_fields_are_400_not_403() {
    let app = app();
    let (ev, nonce) = evidence();
    let ok_wrapped = B64.encode([0u8; 48]);
    let ok_wrap_nonce = B64.encode([0u8; 12]);

    let cases: Vec<(&str, serde_json::Value)> = vec![
        // dek_b64 must contain exactly 32 bytes.
        ("short dek", {
            let mut b = wrap_body([77u8; 32], 300);
            b["dek_b64"] = B64.encode([1u8; 4]).into();
            b
        }),
        ("dek not base64", {
            let mut b = wrap_body([77u8; 32], 300);
            b["dek_b64"] = "!!!not base64!!!".into();
            b
        }),
        // A zero freshness window would disable replay protection.
        ("zero freshness", wrap_body([77u8; 32], 0)),
        ("unbounded freshness", wrap_body([77u8; 32], u64::MAX)),
        // The binding fields are width-checked to keep the AAD unambiguous.
        ("short manifest digest", {
            let mut b = wrap_body([77u8; 32], 300);
            b["manifest_canonical_sha256"] = "abc".into();
            b
        }),
        ("empty snapshot id", {
            let mut b = wrap_body([77u8; 32], 300);
            b["snapshot_id"] = "".into();
            b
        }),
    ];

    for (name, body) in cases {
        let (status, _) = send(&app, post("/v2/seal/wrap-dek", Some(TOKEN), body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "wrap case: {name}");
    }

    // release-dek only: the challenge-nonce bound and invalid non-empty
    // wrap-nonce widths. An empty wrap nonce is the opaque-KMS marker.
    let release_cases: Vec<(&str, serde_json::Value)> = vec![
        ("challenge nonce too short", {
            let mut b = release_body(&ok_wrapped, &ok_wrap_nonce, &ev, &nonce, 300);
            b["nonce_b64"] = B64.encode([1u8; 8]).into();
            b
        }),
        ("challenge nonce too long", {
            let mut b = release_body(&ok_wrapped, &ok_wrap_nonce, &ev, &nonce, 300);
            b["nonce_b64"] = B64.encode([1u8; 65]).into();
            b
        }),
        ("wrap nonce one byte", {
            let mut b = release_body(&ok_wrapped, &ok_wrap_nonce, &ev, &nonce, 300);
            b["wrap_nonce_b64"] = B64.encode([0u8; 1]).into();
            b
        }),
        ("wrap nonce eleven bytes", {
            let mut b = release_body(&ok_wrapped, &ok_wrap_nonce, &ev, &nonce, 300);
            b["wrap_nonce_b64"] = B64.encode([0u8; 11]).into();
            b
        }),
        ("wrap nonce thirteen bytes", {
            let mut b = release_body(&ok_wrapped, &ok_wrap_nonce, &ev, &nonce, 300);
            b["wrap_nonce_b64"] = B64.encode([0u8; 13]).into();
            b
        }),
        ("wrap nonce thirty-two bytes", {
            let mut b = release_body(&ok_wrapped, &ok_wrap_nonce, &ev, &nonce, 300);
            b["wrap_nonce_b64"] = B64.encode([0u8; 32]).into();
            b
        }),
    ];

    for (name, body) in release_cases {
        let (status, _) = send(&app, post("/v2/seal/release-dek", Some(TOKEN), body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "release case: {name}");
    }
}

/// An empty wrap nonce is the opaque-KMS wire marker, not malformed input.
/// The software backend cannot unwrap it, so it fails as a backend fault only
/// after request validation and policy evaluation complete.
#[tokio::test]
async fn opaque_kms_envelope_is_not_a_bad_request() {
    let app = app();
    let _ = wrap(&app, [77u8; 32]).await;
    let (ev, nonce) = evidence();

    let (status, err) = send(
        &app,
        post(
            "/v2/seal/release-dek",
            Some(TOKEN),
            release_body(&B64.encode(b"vault:v1:ciphertext"), "", &ev, &nonce, 300),
        ),
    )
    .await;

    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{err}");
    assert_eq!(err["reason"], "internal error");
}

/// The challenge nonce must be the one inside the evidence. Otherwise the gate
/// checks one value while anti-replay records another, and the same evidence
/// can be spent repeatedly under fresh nonces.
#[tokio::test]
async fn a_challenge_nonce_that_disagrees_with_the_evidence_is_rejected() {
    let app = app();
    let (wrapped, wrap_nonce) = wrap(&app, [77u8; 32]).await;
    let (ev, nonce) = evidence();

    let mut body = release_body(&wrapped, &wrap_nonce, &ev, &nonce, 300);
    body["nonce_b64"] = B64.encode([9u8; 32]).into();

    let (status, err) = send(&app, post("/v2/seal/release-dek", Some(TOKEN), body)).await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        err["reason"].as_str().unwrap().contains("evidence.nonce"),
        "{err}"
    );
}

/// The two `nonce` fields are not interchangeable. Swapping them must fail
/// rather than quietly binding replay protection to the wrong value.
#[tokio::test]
async fn the_two_nonce_fields_are_not_interchangeable() {
    let app = app();
    let (wrapped, wrap_nonce) = wrap(&app, [77u8; 32]).await;
    let (ev, nonce) = evidence();

    let mut body = release_body(&wrapped, &wrap_nonce, &ev, &nonce, 300);
    body["wrap_nonce_b64"] = B64.encode(nonce.as_bytes()).into(); // 32 bytes, not 12
    body["nonce_b64"] = wrap_nonce.clone().into(); // 12 bytes, not 16..=64

    let (status, _) = send(&app, post("/v2/seal/release-dek", Some(TOKEN), body)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// Stale evidence is a gate denial, and the reason survives to the client.
#[tokio::test]
async fn stale_evidence_is_denied_with_a_reason() {
    let app = cp_api::router(AppState::with_authorizer(
        Arc::new(SoftwareKmsBackend::new(Zeroizing::new([42u8; 32]))),
        Arc::new(InMemoryNonceStore::new()),
        AuthMode::DevelopmentBearer(BearerToken::new(TOKEN.to_owned()).unwrap()),
        Arc::new(InMemoryDevelopmentAuthorizer::new()),
        // Far past the policy's 300-second window.
        Arc::new(|| ISSUED_AT + 100_000),
    ));
    let (wrapped, wrap_nonce) = wrap(&app, [77u8; 32]).await;
    let (ev, nonce) = evidence();

    let (status, err) = send(
        &app,
        post(
            "/v2/seal/release-dek",
            Some(TOKEN),
            release_body(&wrapped, &wrap_nonce, &ev, &nonce, 300),
        ),
    )
    .await;

    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(err["reason"].as_str().unwrap().contains("Stale"), "{err}");
}

/// Two snapshots wrapped under the same KEK do not unwrap into each other.
#[tokio::test]
async fn a_dek_does_not_unwrap_against_another_snapshots_binding() {
    let app = app();
    let (wrapped, wrap_nonce) = wrap(&app, [77u8; 32]).await;
    let (ev, nonce) = evidence();

    let mut body = release_body(&wrapped, &wrap_nonce, &ev, &nonce, 300);
    body["snapshot_id"] = "01OTHERSNAPSHOT".into();

    let (status, err) = send(&app, post("/v2/seal/release-dek", Some(TOKEN), body)).await;

    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(err["reason"], "snapshot_not_authorized");
}
