//! The sealed-snapshot key-release endpoints.
//!
//! `POST /v2/seal/wrap-dek` at seal time, `POST /v2/seal/release-dek` at
//! restore time. The wire contract is defined by the runtime client in
//! `ne_seal::key_release_cp`; the structs below mirror it field for field.
//!
//! # Two fields named "nonce" mean different things
//!
//! `wrap_nonce_b64` is either the 12-byte AES-GCM nonce that wrapped the DEK,
//! or empty for an opaque KMS envelope. It is not secret.
//!
//! `nonce_b64` is the attestation challenge nonce. It is 16..=64 bytes and it
//! is what anti-replay is enforced on.
//!
//! Conflating them would bind replay protection to a value the caller can
//! vary freely per request while replaying the same evidence. They are parsed
//! by separate functions into separate types for that reason.

use axum::extract::State;
use axum::http::HeaderMap;
use axum::{Extension, Json};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use cp_attestation::{Evidence, Nonce, SealingPolicy};
use cp_kms::{BindingContext, WrappedDek};
use zeroize::Zeroizing;

use crate::auth::{ClientPrincipal, authenticate_request};
use crate::authorization::{NewSnapshotBinding, ReleaseAuthorization, SnapshotId, WorkspaceId};
use crate::error::ApiError;
use crate::state::AppState;

/// Shortest attestation freshness window the control plane will honour.
///
/// A policy asking for less is refused rather than silently widened, because
/// widening it would change the policy bytes and therefore the DEK-wrap
/// associated data.
pub const MIN_FRESHNESS_SECONDS: u64 = 30;

/// Longest attestation freshness window the control plane will honour.
///
/// Policies outside the bounded range are rejected so evidence cannot remain
/// valid indefinitely.
pub const MAX_FRESHNESS_SECONDS: u64 = 24 * 60 * 60;

/// The instant a spent nonce's record may be dropped.
///
/// # Why this is anchored at `issued_at` and not at `now`
///
/// The gate accepts evidence while `|now - issued_at| <= freshness`
/// (`ne_attestation::verify`). That window is anchored at `issued_at` and is
/// **symmetric**, so it spans `issued_at - F ..= issued_at + F` — width `2F`,
/// not `F`.
///
/// A claim can land before `issued_at` when negative clock skew is tolerated.
/// Retention based on the claim instant would then expire before the evidence
/// becomes unacceptable and open a replay window.
///
/// The last instant the evidence can be accepted is `issued_at + F`, so that
/// is exactly how long the record must live. Returning an absolute instant
/// leaves the store no arithmetic to get wrong.
///
/// `freshness_seconds` is bounded by [`validate_freshness_band`] before this
/// is called, so the retention is bounded by `2 * MAX_FRESHNESS_SECONDS`.
#[must_use]
pub fn replay_expires_at(issued_at: i64, policy_freshness_seconds: u64) -> i64 {
    let freshness =
        i64::try_from(policy_freshness_seconds.min(MAX_FRESHNESS_SECONDS)).unwrap_or(i64::MAX);
    issued_at.saturating_add(freshness)
}

/// Reject a policy whose freshness window is outside the honoured band.
///
/// # Errors
///
/// Returns [`ApiError::BadRequest`] when the window is too short or too long.
pub fn validate_freshness_band(policy: &SealingPolicy) -> Result<(), ApiError> {
    let secs = policy.freshness_seconds;
    if !(MIN_FRESHNESS_SECONDS..=MAX_FRESHNESS_SECONDS).contains(&secs) {
        return Err(ApiError::BadRequest(format!(
            "policy.freshness_seconds must be {MIN_FRESHNESS_SECONDS}..={MAX_FRESHNESS_SECONDS}, got {secs}"
        )));
    }
    Ok(())
}

/// `POST /v2/seal/wrap-dek` request. Mirrors `ne_seal::key_release_cp::WrapReq`.
///
/// `Debug` is hand-written below: `dek_b64` is a plaintext data-encryption key
/// in directly decodable form, and a derived `Debug` would put it in any log
/// line that formats the request.
#[derive(serde::Deserialize)]
pub struct WrapDekRequest {
    /// Base64 of the 32-byte DEK to wrap.
    pub dek_b64: String,
    /// ULID/ID of the snapshot this DEK belongs to.
    pub snapshot_id: String,
    /// Source workspace asserted by the enrolled runner.
    pub workspace_id: String,
    /// Hex SHA-256 of the companion manifest's canonical bytes.
    pub manifest_canonical_sha256: String,
    /// The attestation policy the restore-time gate will enforce.
    pub policy: SealingPolicy,
}

impl std::fmt::Debug for WrapDekRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WrapDekRequest")
            .field("dek_b64", &"<redacted>")
            .field("snapshot_id", &self.snapshot_id)
            .field("workspace_id", &self.workspace_id)
            .field("manifest_canonical_sha256", &self.manifest_canonical_sha256)
            .field("policy", &self.policy)
            .finish()
    }
}

/// `POST /v2/seal/wrap-dek` response. Mirrors `ne_seal::key_release_cp::WrapOk`.
#[derive(Debug, serde::Serialize)]
pub struct WrapDekResponse {
    /// Base64 of the AES-256-GCM ciphertext.
    pub wrapped_dek_b64: String,
    /// Base64 of the 12-byte GCM nonce, or empty for an opaque KMS envelope.
    pub wrap_nonce_b64: String,
}

/// `POST /v2/seal/release-dek` request. Mirrors
/// `ne_seal::key_release_cp::ReleaseReq`.
#[derive(Debug, serde::Deserialize)]
pub struct ReleaseDekRequest {
    /// Base64 of the wrapped DEK ciphertext.
    pub wrapped_dek_b64: String,
    /// Base64 of the 12-byte **GCM wrap** nonce, or empty for an opaque KMS
    /// envelope. Not the challenge.
    pub wrap_nonce_b64: String,
    /// ULID/ID of the snapshot.
    pub snapshot_id: String,
    /// Hex SHA-256 of the companion manifest's canonical bytes.
    pub manifest_canonical_sha256: String,
    /// The attestation policy this seal demands.
    pub policy: SealingPolicy,
    /// The attestation evidence to evaluate.
    pub evidence: Evidence,
    /// Base64 of the 16..=64 byte **attestation challenge** nonce. Not the
    /// GCM wrap nonce.
    pub nonce_b64: String,
}

/// `POST /v2/seal/release-dek` response. Mirrors
/// `ne_seal::key_release_cp::ReleaseOk`.
///
/// Holds the base64 in a `Zeroizing<String>` and hand-writes both `Debug` and
/// `Serialize`, so the released key is wiped on drop and cannot reach a log.
///
/// The residual exposure is the serialized copy inside axum's response buffer,
/// which this type does not own and cannot wipe.
pub struct ReleaseDekResponse {
    dek_b64: Zeroizing<String>,
}

impl ReleaseDekResponse {
    /// Wrap an already-encoded DEK.
    #[must_use]
    pub fn new(dek_b64: Zeroizing<String>) -> Self {
        Self { dek_b64 }
    }
}

impl std::fmt::Debug for ReleaseDekResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReleaseDekResponse")
            .field("dek_b64", &"<redacted>")
            .finish()
    }
}

impl serde::Serialize for ReleaseDekResponse {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct as _;
        let mut st = s.serialize_struct("ReleaseDekResponse", 1)?;
        st.serialize_field("dek_b64", self.dek_b64.as_str())?;
        st.end()
    }
}

/// Decode base64 into exactly 32 bytes, zeroized.
///
/// `[u8; 32]` rejects malformed values before they can produce an unusable
/// envelope.
fn decode_dek(field: &str, value: &str) -> Result<Zeroizing<[u8; 32]>, ApiError> {
    let raw = Zeroizing::new(
        B64.decode(value.as_bytes())
            .map_err(|_| ApiError::BadRequest(format!("{field} is not valid base64")))?,
    );
    let arr: [u8; 32] = raw
        .as_slice()
        .try_into()
        .map_err(|_| ApiError::BadRequest(format!("{field} must decode to 32 bytes")))?;
    Ok(Zeroizing::new(arr))
}

/// Decode base64 into bytes.
fn decode_b64(field: &str, value: &str) -> Result<Vec<u8>, ApiError> {
    B64.decode(value.as_bytes())
        .map_err(|_| ApiError::BadRequest(format!("{field} is not valid base64")))
}

/// Decode the attestation challenge nonce.
///
/// `Nonce::new` enforces the 16..=64 byte protocol bound at the request edge.
fn decode_challenge_nonce(value: &str) -> Result<Nonce, ApiError> {
    let bytes = decode_b64("nonce_b64", value)?;
    let len = bytes.len();
    Nonce::new(bytes).ok_or_else(|| {
        ApiError::BadRequest(format!("nonce_b64 must decode to 16..=64 bytes, got {len}"))
    })
}

fn decode_manifest_hash(value: &str) -> Result<[u8; 32], ApiError> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(ApiError::BadRequest(
            "manifest_canonical_sha256 must be 64 lowercase hex characters".to_owned(),
        ));
    }
    let mut hash = [0u8; 32];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        let pair = std::str::from_utf8(pair)
            .map_err(|_| ApiError::BadRequest("invalid manifest hash".to_owned()))?;
        hash[index] = u8::from_str_radix(pair, 16)
            .map_err(|_| ApiError::BadRequest("invalid manifest hash".to_owned()))?;
    }
    Ok(hash)
}

/// Extract the policy digest encoded by the runtime-defined wrap binding.
///
/// Both enrollment and request handling use this exact digest to select a
/// durable policy binding. The associated-data layout is owned by `ne-seal`,
/// so callers must not reimplement its serialization.
pub fn policy_sha256(ctx: &BindingContext<'_>) -> Result<[u8; 32], ApiError> {
    let associated_data = ctx.associated_data();
    associated_data[associated_data.len().saturating_sub(32)..]
        .try_into()
        .map_err(|_| ApiError::Internal("invalid binding associated data".to_owned()))
}

/// `POST /v2/seal/wrap-dek`.
///
/// Seal-time wrap. There is no attestation gate here: the caller is proving
/// nothing yet, it is asking for a DEK to be bound to a policy that will be
/// enforced later. A failure is therefore always a fault, never a denial.
///
/// # Errors
///
/// 400 on malformed input, 401 on bad credentials, 500 if the backend fails.
pub async fn wrap_dek(
    State(state): State<AppState>,
    principal: Option<Extension<ClientPrincipal>>,
    headers: HeaderMap,
    Json(body): Json<WrapDekRequest>,
) -> Result<Json<WrapDekResponse>, ApiError> {
    // ---- parse and bound input -----------------------------------------
    let dek = decode_dek("dek_b64", &body.dek_b64)?;
    let snapshot_id = SnapshotId::new(body.snapshot_id.clone())?;
    let workspace_id = WorkspaceId::new(body.workspace_id.clone())?;
    let manifest_sha256 = decode_manifest_hash(&body.manifest_canonical_sha256)?;
    let ctx = BindingContext::new(
        &body.snapshot_id,
        &body.manifest_canonical_sha256,
        &body.policy,
    )?;

    // ---- authenticate and resolve -------------------------------------
    let principal = authenticate_request(
        &state.auth,
        principal.as_ref().map(|p| &p.0),
        bearer(&headers),
    )?;
    let now = (state.now)();
    let runner = state
        .authorizer
        .resolve_active_runner(&principal, now)
        .await?;

    // ---- policy and immutable snapshot precheck ------------------------
    validate_freshness_band(&body.policy)?;
    cp_attestation::validate_sealing_policy(&body.policy)?;
    let policy_sha256 = policy_sha256(&ctx)?;
    state
        .authorizer
        .require_policy_binding(&runner, &policy_sha256, now)
        .await?;
    let binding =
        NewSnapshotBinding::new(snapshot_id, workspace_id, manifest_sha256, policy_sha256);
    state
        .authorizer
        .check_snapshot_binding(&runner, &binding, now)
        .await?;

    // ---- KMS then durable transactionally rechecked binding ------------
    let wrapped = state.kms.wrap(&dek, &ctx).await?;
    state
        .authorizer
        .record_snapshot_binding(&runner, &binding, now)
        .await?;
    let (ciphertext, nonce) = wrapped.into_wire();

    Ok(Json(WrapDekResponse {
        wrapped_dek_b64: B64.encode(ciphertext),
        wrap_nonce_b64: B64.encode(nonce),
    }))
}

/// `POST /v2/seal/release-dek`.
///
/// # The check order is load-bearing
///
/// `parse → validate → auth → attestation gate → replay claim → unwrap`.
///
/// The replay claim comes **after** the gate on purpose. A nonce is a
/// single-use credential, and spending it before the gate has accepted the
/// evidence would let anyone burn a legitimate runner's nonce with a garbage
/// request — a denial of service against the restore path. The gate is pure
/// and offline, so running it first costs nothing.
///
/// The claim comes **before** the unwrap so that a caller cannot retry an
/// authenticated-but-failing unwrap repeatedly against one nonce.
///
/// # Errors
///
/// 400 on malformed input, 401 on bad credentials, 403 on a gate denial, a replay,
/// or an unwrap authentication failure, 503 on dependency unavailability, and
/// 500 on another internal fault.
pub async fn release_dek(
    State(state): State<AppState>,
    principal: Option<Extension<ClientPrincipal>>,
    headers: HeaderMap,
    Json(body): Json<ReleaseDekRequest>,
) -> Result<Json<ReleaseDekResponse>, ApiError> {
    // ---- parse and bound input -----------------------------------------
    let challenge = decode_challenge_nonce(&body.nonce_b64)?;
    let wrapped = WrappedDek::from_wire(
        decode_b64("wrapped_dek_b64", &body.wrapped_dek_b64)?,
        &decode_b64("wrap_nonce_b64", &body.wrap_nonce_b64)?,
    )?;
    validate_freshness_band(&body.policy)?;
    let snapshot_id = SnapshotId::new(body.snapshot_id.clone())?;
    let manifest_sha256 = decode_manifest_hash(&body.manifest_canonical_sha256)?;
    let ctx = BindingContext::new(
        &body.snapshot_id,
        &body.manifest_canonical_sha256,
        &body.policy,
    )?;

    // The challenge must be the one inside the evidence. The runtime derives
    // `nonce_b64` from `evidence.nonce`, so a mismatch means the caller is
    // either confused or trying to have the gate check one value while replay
    // protection records another.
    if challenge.as_bytes() != body.evidence.nonce.as_slice() {
        return Err(ApiError::BadRequest(
            "nonce_b64 does not match evidence.nonce".to_owned(),
        ));
    }

    // ---- authenticate and resolve -------------------------------------
    let principal = authenticate_request(
        &state.auth,
        principal.as_ref().map(|p| &p.0),
        bearer(&headers),
    )?;
    let now = (state.now)();
    let runner = state
        .authorizer
        .resolve_active_runner(&principal, now)
        .await?;

    // ---- verify evidence and authorize durable state -------------------
    cp_attestation::validate_sealing_policy(&body.policy)?;
    let identity =
        cp_attestation::verify_runner_evidence(&body.policy, &body.evidence, &challenge, now)?;
    let destination_workspace_id = WorkspaceId::new(body.evidence.workspace_id.clone())?;
    let policy_sha256 = policy_sha256(&ctx)?;
    let authorization = ReleaseAuthorization::new(
        &snapshot_id,
        &destination_workspace_id,
        &manifest_sha256,
        &policy_sha256,
        &identity,
    );
    state
        .authorizer
        .authorize_release(&runner, &authorization, now)
        .await?;

    // ---- replay claim ---------------------------------------------------
    let expires_at = replay_expires_at(body.evidence.issued_at, body.policy.freshness_seconds);
    if !state
        .nonces
        .claim(challenge.as_bytes(), expires_at, now)
        .await?
    {
        return Err(ApiError::Denied("nonce_replay".to_owned()));
    }

    // ---- unwrap ---------------------------------------------------------
    let dek = state.kms.unwrap(&wrapped, &ctx).await?;

    Ok(Json(ReleaseDekResponse::new(Zeroizing::new(
        B64.encode(dek.as_slice()),
    ))))
}

/// Extract the `Authorization` header as a string, if it is valid UTF-8.
fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::{
        MAX_FRESHNESS_SECONDS, MIN_FRESHNESS_SECONDS, decode_challenge_nonce, replay_expires_at,
        validate_freshness_band,
    };
    use crate::error::ApiError;
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as B64;
    use cp_attestation::{ProviderType, SealingPolicy, SealingTrustAnchor};

    fn policy(freshness_seconds: u64) -> SealingPolicy {
        SealingPolicy {
            accept_provider_types: vec![ProviderType::Software],
            freshness_seconds,
            trust_anchor: SealingTrustAnchor::Software {
                expected_signer: [9u8; 32],
            },
            expected_measurement: None,
        }
    }

    /// The gate's acceptance window, restated here so the test below is
    /// checking the retention against the real rule rather than against the
    /// implementation's own idea of it.
    ///
    /// `ne_attestation::verify` accepts while `|now - issued_at| <= f`.
    fn gate_accepts(now: i64, issued_at: i64, f: u64) -> bool {
        now.saturating_sub(issued_at).saturating_abs() <= i64::try_from(f).unwrap_or(i64::MAX)
    }

    /// The freshness band is validated, not silently rewritten. Rewriting it
    /// would change the policy hash and break every unwrap.
    #[test]
    fn freshness_outside_the_band_is_rejected() {
        assert!(validate_freshness_band(&policy(0)).is_err());
        assert!(validate_freshness_band(&policy(MIN_FRESHNESS_SECONDS - 1)).is_err());
        assert!(validate_freshness_band(&policy(MAX_FRESHNESS_SECONDS + 1)).is_err());
        assert!(validate_freshness_band(&policy(u64::MAX)).is_err());

        assert!(validate_freshness_band(&policy(MIN_FRESHNESS_SECONDS)).is_ok());
        assert!(validate_freshness_band(&policy(300)).is_ok());
        assert!(validate_freshness_band(&policy(MAX_FRESHNESS_SECONDS)).is_ok());
    }

    #[test]
    fn an_out_of_band_freshness_is_a_client_error_not_a_denial() {
        let err = validate_freshness_band(&policy(0)).unwrap_err();
        assert!(matches!(err, ApiError::BadRequest(_)), "{err:?}");
    }

    /// The record must outlive the evidence at **every** claim instant the
    /// gate would accept, including instants before `issued_at`.
    ///
    /// The acceptance window is symmetric and `2f` wide. This test sweeps the
    /// whole window, including claims before `issued_at`, instead of
    /// spot-checking the arithmetic.
    #[test]
    fn the_record_outlives_the_evidence_at_every_acceptable_claim_instant() {
        const ISSUED_AT: i64 = 1_700_000_000;

        for f in [MIN_FRESHNESS_SECONDS, 300, 3_600, MAX_FRESHNESS_SECONDS] {
            let expires_at = replay_expires_at(ISSUED_AT, f);
            let span = i64::try_from(f).unwrap();

            // Every instant at which the gate still accepts this evidence.
            for claim_at in [
                ISSUED_AT - span, // earliest accepted: the negative-skew edge
                ISSUED_AT - span / 2,
                ISSUED_AT,
                ISSUED_AT + span / 2,
                ISSUED_AT + span, // latest accepted
            ] {
                assert!(gate_accepts(claim_at, ISSUED_AT, f));
                assert!(
                    expires_at >= claim_at,
                    "f={f}: record expired at {expires_at} but the gate still \
                     accepts at {claim_at}"
                );
            }

            // And the record dies no later than the evidence does, so the
            // store cannot grow without bound.
            assert!(!gate_accepts(expires_at + 1, ISSUED_AT, f));
        }
    }

    /// The regression that the old one-sided invariant hid: a runtime clock
    /// running ahead of the control plane.
    #[test]
    fn negative_clock_skew_does_not_open_a_replay_window() {
        const ISSUED_AT: i64 = 1_700_000_000;
        const F: u64 = 300;

        // The runtime's clock is 200s ahead, so the CP claims at issued_at-200.
        let claim_at = ISSUED_AT - 200;
        let expires_at = replay_expires_at(ISSUED_AT, F);

        // The old formula gave claim_at + F = ISSUED_AT + 100, which expired
        // while the gate still accepted the evidence until ISSUED_AT + 300.
        assert!(expires_at > claim_at + i64::try_from(F).unwrap());
        assert_eq!(expires_at, ISSUED_AT + 300);
        assert!(!gate_accepts(expires_at + 1, ISSUED_AT, F));
    }

    /// The challenge-nonce bound is enforced here, independently of the
    /// separate check that it equals `evidence.nonce`.
    ///
    /// Through the router these two checks both produce 400, so a test that
    /// only asserts the status cannot tell them apart. This one calls the
    /// decoder directly.
    #[test]
    fn the_challenge_nonce_length_bound_is_enforced() {
        for len in [0usize, 1, 15, 65, 128] {
            let encoded = B64.encode(vec![7u8; len]);
            assert!(
                decode_challenge_nonce(&encoded).is_err(),
                "accepted a {len}-byte challenge nonce"
            );
        }
        for len in [16usize, 32, 64] {
            let encoded = B64.encode(vec![7u8; len]);
            assert!(
                decode_challenge_nonce(&encoded).is_ok(),
                "rejected a {len}-byte challenge nonce"
            );
        }
        assert!(decode_challenge_nonce("!!not base64!!").is_err());
    }
}
