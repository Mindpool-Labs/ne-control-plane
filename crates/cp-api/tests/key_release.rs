//! End-to-end tests for the key-release endpoints, driven through the router.
//!
//! These exercise the real axum stack — extractors, status codes, and JSON
//! bodies — rather than calling the handlers directly, because the contract
//! the runtime depends on is the HTTP one. The runtime client branches on 200,
//! 401 and 403 and collapses everything else, so the tests assert the exact
//! status for each outcome.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Extension;
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use cp_api::auth::{AuthMode, BearerToken, ClientPrincipal, authenticate_request};
use cp_api::replay::{InMemoryNonceStore, NonceStore, NonceStoreError};
use cp_api::state::AppState;
use cp_attestation::{Evidence, SealingPolicy, SealingTrustAnchor};
use cp_kms::{BindingContext, KmsBackend, KmsError, SoftwareKmsBackend, WrappedDek};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt as _;
use ne_attestation::{
    AttestationProvider, EvidenceRequest, Measurement, Nonce, ProviderType, SoftwareProvider,
};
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
        workspace_id: "ws_test".to_owned(),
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

fn app() -> Router {
    cp_api::router(AppState::new(
        Arc::new(SoftwareKmsBackend::new(Zeroizing::new([42u8; 32]))),
        Arc::new(InMemoryNonceStore::new()),
        AuthMode::DevelopmentBearer(BearerToken::new(TOKEN.to_owned()).unwrap()),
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
    serde_json::json!({
        "dek_b64": B64.encode(dek),
        "snapshot_id": SNAPSHOT,
        "manifest_canonical_sha256": MANIFEST,
        "policy": policy(freshness),
    })
}

fn release_body(
    wrapped_dek_b64: &str,
    wrap_nonce_b64: &str,
    ev: &Evidence,
    nonce: &Nonce,
    freshness: u64,
) -> serde_json::Value {
    serde_json::json!({
        "wrapped_dek_b64": wrapped_dek_b64,
        "wrap_nonce_b64": wrap_nonce_b64,
        "snapshot_id": SNAPSHOT,
        "manifest_canonical_sha256": MANIFEST,
        "policy": policy(freshness),
        "evidence": ev,
        "nonce_b64": B64.encode(nonce.as_bytes()),
    })
}

/// Wrap a DEK and return `(wrapped_dek_b64, wrap_nonce_b64)`.
async fn wrap(app: &Router, dek: [u8; 32]) -> (String, String) {
    let (status, body) = send(
        app,
        post("/v1/seal/wrap-dek", Some(TOKEN), wrap_body(dek, 300)),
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
async fn production_accepts_mtls_without_bearer() {
    let app = production_app().layer(Extension(ClientPrincipal::from_fingerprint([7; 32])));

    let (status, _) = send(
        &app,
        post("/v1/seal/wrap-dek", None, wrap_body([1; 32], 300)),
    )
    .await;

    assert_eq!(status, StatusCode::OK);
}

/// A bearer can authenticate only development traffic; it is never a
/// production replacement for the TLS server's certificate principal.
#[tokio::test]
async fn production_rejects_bearer_without_principal() {
    let (app, kms_calls, _) = counted_production_app();
    let (status, body) = send(
        &app,
        post("/v1/seal/wrap-dek", Some(TOKEN), wrap_body([1; 32], 300)),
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
            "/v1/seal/release-dek",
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
            post("/v1/seal/wrap-dek", token, wrap_body([1; 32], 300)),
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
            "/v1/seal/release-dek",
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
        post("/v1/seal/release-dek", Some(TOKEN), body.clone()),
    )
    .await;
    assert_eq!(first, StatusCode::OK);

    let (second, err) = send(&app, post("/v1/seal/release-dek", Some(TOKEN), body)).await;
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
            "/v1/seal/release-dek",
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
            "/v1/seal/release-dek",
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
                workspace_id: "ws_test".to_owned(),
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
                "/v1/seal/release-dek",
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

    let app = cp_api::router(AppState::new(
        Arc::new(SoftwareKmsBackend::new(Zeroizing::new([42u8; 32]))),
        Arc::new(InMemoryNonceStore::new()),
        AuthMode::DevelopmentBearer(BearerToken::new(TOKEN.to_owned()).unwrap()),
        Arc::new(|| CP_NOW.load(Ordering::SeqCst)),
    ));

    let (wrapped, wrap_nonce) = wrap(&app, [77u8; 32]).await;
    let (ev, nonce) = evidence();
    let body = release_body(&wrapped, &wrap_nonce, &ev, &nonce, 300);

    let (first, _) = send(
        &app,
        post("/v1/seal/release-dek", Some(TOKEN), body.clone()),
    )
    .await;
    assert_eq!(first, StatusCode::OK);

    // Advance past claim_instant + freshness, where the old record died, but
    // stay inside the window where the gate still accepts the evidence.
    CP_NOW.store(ISSUED_AT + 101, Ordering::SeqCst);

    let (second, err) = send(&app, post("/v1/seal/release-dek", Some(TOKEN), body)).await;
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

    let (status, err) = send(&app, post("/v1/seal/wrap-dek", Some(TOKEN), body)).await;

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
            "/v1/seal/release-dek",
            Some(TOKEN),
            release_body(&wrapped, &wrap_nonce, &ev, &nonce, 600),
        ),
    )
    .await;

    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(err["reason"], "unwrap_failed");
}

#[tokio::test]
async fn both_endpoints_reject_a_bad_or_missing_token_with_401() {
    let app = app();
    let (ev, nonce) = evidence();

    for (uri, body) in [
        ("/v1/seal/wrap-dek", wrap_body([77u8; 32], 300)),
        (
            "/v1/seal/release-dek",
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
        let (status, _) = send(&app, post("/v1/seal/wrap-dek", Some(TOKEN), body)).await;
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
        let (status, _) = send(&app, post("/v1/seal/release-dek", Some(TOKEN), body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "release case: {name}");
    }
}

/// An empty wrap nonce is the opaque-KMS wire marker, not malformed input.
/// The software backend cannot unwrap it, so it fails as a backend fault only
/// after request validation and policy evaluation complete.
#[tokio::test]
async fn opaque_kms_envelope_is_not_a_bad_request() {
    let app = app();
    let (ev, nonce) = evidence();

    let (status, err) = send(
        &app,
        post(
            "/v1/seal/release-dek",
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

    let (status, err) = send(&app, post("/v1/seal/release-dek", Some(TOKEN), body)).await;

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

    let (status, _) = send(&app, post("/v1/seal/release-dek", Some(TOKEN), body)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// Stale evidence is a gate denial, and the reason survives to the client.
#[tokio::test]
async fn stale_evidence_is_denied_with_a_reason() {
    let app = cp_api::router(AppState::new(
        Arc::new(SoftwareKmsBackend::new(Zeroizing::new([42u8; 32]))),
        Arc::new(InMemoryNonceStore::new()),
        AuthMode::DevelopmentBearer(BearerToken::new(TOKEN.to_owned()).unwrap()),
        // Far past the policy's 300-second window.
        Arc::new(|| ISSUED_AT + 100_000),
    ));
    let (wrapped, wrap_nonce) = wrap(&app, [77u8; 32]).await;
    let (ev, nonce) = evidence();

    let (status, err) = send(
        &app,
        post(
            "/v1/seal/release-dek",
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

    let (status, err) = send(&app, post("/v1/seal/release-dek", Some(TOKEN), body)).await;

    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(err["reason"], "unwrap_failed");
}
