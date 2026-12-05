//! Key management for the NeuronEdge Enclave control plane.
//!
//! Wraps data-encryption keys for sealed snapshots at seal time, and unwraps
//! them only on an attestation policy match. Key-encryption keys
//! never leave the backing KMS.
//!
//! Backends are pluggable. Only the internal software backend for evaluation is
//! implemented. Production KMS and HSM backends are not implemented.
//!
//! Only the pluggable key-operation abstraction and the software backend are
//! implemented so far. HTTP, routing, auth, and the nonce/anti-replay cache
//! are `cp-api`'s job. Production KMS and HSM backends are not implemented.
//!
//! Cryptography is **not** reimplemented here. The `ne-seal` crate from the
//! Apache-2.0 runtime defines the AES-256-GCM wrap/unwrap and the
//! AAD binding (`snapshot_id` + manifest hash + policy hash) and is called
//! verbatim — see [`SoftwareKmsBackend`]. This crate contributes backend
//! selection, input validation, and secret hygiene at the Rust-type level; it
//! contributes no independent cipher or associated-data construction, since
//! any divergence from the runtime's construction would be a
//! wire-compatibility bug and a security failure.
//!
//! # Deployment constraint: do not fork after first use
//!
//! `ne-seal` draws its GCM wrap nonce from `rand::thread_rng()`, a
//! `ReseedingRng<ChaCha12Core, OsRng>`. A forked child reseeds only just
//! before its next block generation, so up to 60 bytes of already-generated
//! buffer — five 12-byte nonces — are returned identically in parent and
//! child. Nonce reuse under one KEK is catastrophic for AES-GCM. A server
//! hosting a [`KmsBackend`] must not `fork()` after its first wrap.

use ne_seal::types::{DekEnvelope, KekProvider, SealingPolicy};
use zeroize::Zeroizing;

mod transit;

pub use transit::{TransitConfig, TransitKmsBackend};

/// Length in bytes of an AES-GCM wrap nonce.
pub const WRAP_NONCE_LEN: usize = 12;

/// Length of a hex-encoded SHA-256 digest.
const SHA256_HEX_LEN: usize = 64;

/// Maximum accepted `snapshot_id` length.
const SNAPSHOT_ID_MAX_LEN: usize = 64;

/// The binding context `ne-seal`'s AES-GCM associated data commits to.
///
/// # Why the fields are validated rather than merely documented
///
/// `ne-seal`'s `wrap_ad` is the concatenation `domain ‖ snapshot_id ‖
/// manifest_hash ‖ policy_hash` with no separators and no length prefixes.
/// `policy_hash` is a fixed 32 bytes in the final position, so the policy is
/// unambiguously bound. The other two share one movable boundary: wrapping
/// under `("01SNAP", "manifesthash")` and unwrapping under `("01SNAPmanifest",
/// "hash")` produces byte-identical associated data, and GCM authenticates.
/// A caller that authorises on `snapshot_id` would hand the victim's DEK to
/// the holder of a prefix-extended ID.
///
/// [`BindingContext::new`] closes this by pinning `manifest_canonical_sha256`
/// to exactly [`SHA256_HEX_LEN`] lowercase hex characters. A fixed-width
/// suffix makes the split point unique regardless of `snapshot_id`. The
/// `snapshot_id` charset restriction is defence in depth on top of that.
///
/// # This check has no counterpart in the runtime — do not remove it
///
/// `ne_seal::orchestration::check_binding` is *not* an equivalent guard. It
/// compares the seal's two fields against the manifest's for **agreement**;
/// it constrains the format of neither. Nothing in the runtime enforces the
/// charset, the width, or the lowercase-hex property.
///
/// Those properties hold there only as a side effect of how the values are
/// produced: `snapshot_id` comes from `Ulid::to_string` (Crockford base32) and
/// the digest from `hex::encode`. The control plane accepts these values from
/// the wire, where no such producer is guaranteed, so this is the only
/// enforcement anywhere. Deleting it as redundant reopens the boundary-shift
/// attack that `boundary_shifted_binding_pair_cannot_be_constructed` covers.
#[derive(Debug, Clone, Copy)]
pub struct BindingContext<'a> {
    snapshot_id: &'a str,
    manifest_canonical_sha256: &'a str,
    policy: &'a SealingPolicy,
}

impl<'a> BindingContext<'a> {
    /// Validate and construct a binding context.
    ///
    /// # Errors
    ///
    /// Returns [`KmsError::InvalidBinding`] if `snapshot_id` is empty, longer
    /// than [`SNAPSHOT_ID_MAX_LEN`], or contains a character outside
    /// `[A-Za-z0-9_-]`; or if `manifest_canonical_sha256` is not exactly
    /// [`SHA256_HEX_LEN`] lowercase hex characters.
    pub fn new(
        snapshot_id: &'a str,
        manifest_canonical_sha256: &'a str,
        policy: &'a SealingPolicy,
    ) -> Result<Self, KmsError> {
        if snapshot_id.is_empty() {
            return Err(KmsError::InvalidBinding("snapshot_id is empty"));
        }
        if snapshot_id.len() > SNAPSHOT_ID_MAX_LEN {
            return Err(KmsError::InvalidBinding("snapshot_id is too long"));
        }
        if !snapshot_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(KmsError::InvalidBinding(
                "snapshot_id has a character outside [A-Za-z0-9_-]",
            ));
        }
        if manifest_canonical_sha256.len() != SHA256_HEX_LEN {
            return Err(KmsError::InvalidBinding(
                "manifest_canonical_sha256 is not 64 characters",
            ));
        }
        if !manifest_canonical_sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(KmsError::InvalidBinding(
                "manifest_canonical_sha256 is not lowercase hex",
            ));
        }
        Ok(Self {
            snapshot_id,
            manifest_canonical_sha256,
            policy,
        })
    }

    /// ULID/ID of the snapshot this DEK belongs to.
    #[must_use]
    pub const fn snapshot_id(&self) -> &'a str {
        self.snapshot_id
    }

    /// Hex SHA-256 of the companion snapshot manifest's canonical bytes.
    #[must_use]
    pub const fn manifest_canonical_sha256(&self) -> &'a str {
        self.manifest_canonical_sha256
    }

    /// The attestation policy the restore-time gate will enforce.
    #[must_use]
    pub const fn policy(&self) -> &'a SealingPolicy {
        self.policy
    }

    /// The runtime-defined associated data for this DEK-wrap binding.
    #[must_use]
    pub fn associated_data(&self) -> Vec<u8> {
        ne_seal::kek::dek_wrap_associated_data(
            self.snapshot_id,
            self.manifest_canonical_sha256,
            self.policy,
        )
    }
}

/// A wrapped DEK: the AES-256-GCM ciphertext and the nonce that produced it.
///
/// Deliberately not `ne_seal::types::DekEnvelope`. That type carries a third
/// field, `kek_provider`, which never crosses the control plane's wire in
/// either direction — the `/v2/seal/wrap-dek` response is
/// `{wrapped_dek_b64, wrap_nonce_b64}` and the runtime stamps the provider
/// itself in `ne_seal::orchestration`. Returning `DekEnvelope` would force
/// `cp-api` to invent a value for a field nothing reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WrappedDek {
    /// AES-256-GCM ciphertext under the software backend's KEK.
    SoftwareAesGcm {
        /// AES-256-GCM ciphertext of the 32-byte DEK under the KEK.
        ciphertext: Vec<u8>,
        /// The GCM nonce used for this wrap.
        nonce: [u8; WRAP_NONCE_LEN],
    },
    /// Opaque ciphertext held by an external KMS.
    OpaqueKms {
        /// The KMS-owned ciphertext; its format is backend-specific.
        ciphertext: Vec<u8>,
    },
}

impl WrappedDek {
    /// Build a [`WrappedDek`] from wire-decoded parts.
    ///
    /// # Errors
    ///
    /// Returns [`KmsError::InvalidWrapNonce`] if `nonce` is neither empty nor
    /// exactly [`WRAP_NONCE_LEN`] bytes. An empty nonce is the wire marker for
    /// an opaque KMS envelope, while any other non-AES-GCM width is malformed
    /// input and must map to 400.
    pub fn from_wire(ciphertext: Vec<u8>, nonce: &[u8]) -> Result<Self, KmsError> {
        match nonce {
            [] => Ok(Self::OpaqueKms { ciphertext }),
            nonce if nonce.len() == WRAP_NONCE_LEN => {
                let nonce: [u8; WRAP_NONCE_LEN] = nonce
                    .try_into()
                    .map_err(|_| KmsError::InvalidWrapNonce { got: nonce.len() })?;
                Ok(Self::SoftwareAesGcm { ciphertext, nonce })
            }
            _ => Err(KmsError::InvalidWrapNonce { got: nonce.len() }),
        }
    }

    /// Convert this envelope to its stable wire representation.
    #[must_use]
    pub fn into_wire(self) -> (Vec<u8>, Vec<u8>) {
        match self {
            Self::SoftwareAesGcm { ciphertext, nonce } => (ciphertext, nonce.to_vec()),
            Self::OpaqueKms { ciphertext } => (ciphertext, Vec::new()),
        }
    }
}

/// Errors from a [`KmsBackend`] operation. Never carries secret material.
///
/// The variants exist to keep three outcomes apart that a single transparent
/// wrapper would collapse: a malformed request (400), a denied unwrap (403),
/// and a broken backend (500). The API must preserve these distinct outcomes.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum KmsError {
    /// GCM authentication failed: the ciphertext, nonce, or AAD binding does
    /// not match what this KEK wrapped. A denial, not a fault — map to 403.
    ///
    /// Carries no detail on purpose. Which element of the binding mismatched
    /// is an oracle, and the caller supplied all of them.
    #[error("wrapped DEK failed authentication")]
    Authentication,

    /// The binding context is malformed. Caller error — map to 400.
    #[error("invalid binding context: {0}")]
    InvalidBinding(&'static str),

    /// The wrap nonce is the wrong length. Caller error — map to 400.
    #[error("wrap nonce must be {WRAP_NONCE_LEN} bytes, got {got}")]
    InvalidWrapNonce {
        /// The length actually supplied.
        got: usize,
    },

    /// An envelope belongs to another KMS backend. This is a backend
    /// selection fault, not a client authentication denial.
    #[error("wrapped DEK is not a software AES-GCM envelope")]
    InvalidEnvelopeKind,

    /// A required KMS dependency is unavailable. The detail is for sanitized
    /// server-side diagnostics only and must never reach the client.
    #[error("kms dependency unavailable: {0}")]
    Unavailable(String),

    /// The backend itself failed: bad key material, an unreachable KMS, or a
    /// response the backend could not parse. A fault, not a denial — map to
    /// 500, and never let it masquerade as a policy decision.
    ///
    /// The message is generated by this crate, never forwarded verbatim from
    /// a dependency, so no internal string reaches the wire.
    #[error("kms backend failure: {0}")]
    Backend(String),
}

impl KmsError {
    /// Translate a `ne-seal` error into this crate's taxonomy.
    ///
    /// Only `CiphertextCorrupt` is a denial. Everything else reaching this
    /// point means the backend is broken, because every caller-supplied input
    /// was validated before the call.
    fn from_seal(err: &ne_seal::SealError) -> Self {
        match err {
            ne_seal::SealError::CiphertextCorrupt => Self::Authentication,
            other => Self::Backend(format!("ne-seal: {other}")),
        }
    }
}

/// A pluggable key-management backend for sealed-snapshot DEK operations.
///
/// Implementations own a key-encryption key (KEK) and expose only wrap and
/// unwrap over a caller-supplied DEK; the KEK itself never leaves the
/// backend. Fallible with [`KmsError`] rather than panicking — a KMS call is
/// on the release path for customer data and must never abort the process.
///
/// Async and `dyn`-compatible: every backend past the software one is a
/// network call, and `cp-api` holds the selected backend as
/// `Arc<dyn KmsBackend>` inside axum state. `Send + Sync` and the async
/// signature are therefore part of the contract from the start — adding
/// either later would break every implementor.
#[async_trait::async_trait]
pub trait KmsBackend: Send + Sync + std::fmt::Debug {
    /// Wrap `dek` under this backend's KEK, binding the ciphertext to `ctx`
    /// via `ne-seal`'s AAD construction.
    ///
    /// # Errors
    ///
    /// Returns [`KmsError::Backend`] if the underlying encryption fails.
    /// A wrap has no caller-supplied ciphertext to authenticate, so it can
    /// never yield [`KmsError::Authentication`].
    async fn wrap(
        &self,
        dek: &Zeroizing<[u8; 32]>,
        ctx: &BindingContext<'_>,
    ) -> Result<WrappedDek, KmsError>;

    /// Unwrap `wrapped` under this backend's KEK, verifying it was wrapped
    /// against the same `ctx`.
    ///
    /// # Errors
    ///
    /// Returns [`KmsError::Authentication`] if GCM authentication fails —
    /// including a `ctx` that differs from the one supplied at wrap time — or
    /// [`KmsError::Backend`] if the backend itself is broken.
    async fn unwrap(
        &self,
        wrapped: &WrappedDek,
        ctx: &BindingContext<'_>,
    ) -> Result<Zeroizing<[u8; 32]>, KmsError>;
}

/// A [`KmsBackend`] backed by a raw 32-byte KEK held in process memory.
///
/// The KEK is supplied at construction, not derived here — deriving a KEK
/// from an Ed25519 signing key is the runtime's software-fallback path
/// (`ne_seal::kek::derive_kek`), not the control plane's.
///
/// Evaluation-only — production backends (AWS KMS, HashiCorp
/// Vault, Azure Key Vault, GCP KMS, PKCS#11 HSM) hold the KEK outside this
/// process and are added as further [`KmsBackend`] implementations.
pub struct SoftwareKmsBackend {
    kek: Zeroizing<[u8; 32]>,
}

/// Hand-written so the KEK cannot reach a log.
///
/// `Zeroizing` derives `Debug` and forwards to the inner value, so a derived
/// `Debug` here would print all 32 KEK bytes. One `tracing::debug!(?state)`
/// on an axum `AppState` holding this backend would then write the
/// key-encryption key into the log pipeline, turning the log store into a key
/// store. `ne_seal::key_release_cp::ControlPlaneKeyReleaseClient` hand-writes
/// `Debug` for the same reason.
impl std::fmt::Debug for SoftwareKmsBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SoftwareKmsBackend")
            .field("kek", &"<redacted>")
            .finish()
    }
}

impl SoftwareKmsBackend {
    /// Construct a backend over an already-provisioned 32-byte KEK.
    #[must_use]
    pub fn new(kek: Zeroizing<[u8; 32]>) -> Self {
        Self { kek }
    }
}

#[async_trait::async_trait]
impl KmsBackend for SoftwareKmsBackend {
    async fn wrap(
        &self,
        dek: &Zeroizing<[u8; 32]>,
        ctx: &BindingContext<'_>,
    ) -> Result<WrappedDek, KmsError> {
        // `wrap_dek`, not `wrap_dek_with_nonce`. The latter exists solely for
        // the wasm seam, which has no host RNG; calling it from a native
        // server would copy the nonce-draw invariant into this crate, where no
        // gate pins it against the runtime's.
        let envelope = ne_seal::kek::wrap_dek(
            dek,
            &self.kek,
            KekProvider::ControlPlane,
            ctx.snapshot_id,
            ctx.manifest_canonical_sha256,
            ctx.policy,
        )
        .map_err(|e| KmsError::from_seal(&e))?;

        WrappedDek::from_wire(envelope.wrapped_dek, &envelope.wrap_nonce)
    }

    async fn unwrap(
        &self,
        wrapped: &WrappedDek,
        ctx: &BindingContext<'_>,
    ) -> Result<Zeroizing<[u8; 32]>, KmsError> {
        let (ciphertext, nonce) = match wrapped {
            WrappedDek::SoftwareAesGcm { ciphertext, nonce } => (ciphertext, nonce),
            WrappedDek::OpaqueKms { .. } => return Err(KmsError::InvalidEnvelopeKind),
        };

        // `kek_provider` is inert on this path: `unwrap_dek` never reads it,
        // and the release-dek request carries no such field. It is set here
        // only to satisfy the struct.
        let envelope = DekEnvelope {
            kek_provider: KekProvider::ControlPlane,
            wrapped_dek: ciphertext.clone(),
            wrap_nonce: nonce.to_vec(),
        };
        ne_seal::kek::unwrap_dek(
            &envelope,
            &self.kek,
            ctx.snapshot_id,
            ctx.manifest_canonical_sha256,
            ctx.policy,
        )
        .map_err(|e| KmsError::from_seal(&e))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::{BindingContext, KmsBackend, KmsError, SoftwareKmsBackend, WrappedDek};
    use ne_attestation::ProviderType;
    use ne_seal::types::{SealingPolicy, SealingTrustAnchor};
    use zeroize::Zeroizing;

    /// A valid 64-char lowercase-hex manifest digest.
    const MH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn kek(seed: u8) -> Zeroizing<[u8; 32]> {
        Zeroizing::new([seed; 32])
    }

    fn dek() -> Zeroizing<[u8; 32]> {
        Zeroizing::new([77u8; 32])
    }

    fn policy() -> SealingPolicy {
        SealingPolicy {
            accept_provider_types: vec![ProviderType::Software],
            freshness_seconds: 300,
            trust_anchor: SealingTrustAnchor::Software {
                expected_signer: [9u8; 32],
            },
            expected_measurement: None,
        }
    }

    fn ctx<'a>(
        snapshot_id: &'a str,
        manifest_hash: &'a str,
        policy: &'a SealingPolicy,
    ) -> BindingContext<'a> {
        BindingContext::new(snapshot_id, manifest_hash, policy).unwrap()
    }

    /// The core contract: what `wrap` produces, `unwrap` recovers, given an
    /// identical binding context.
    #[tokio::test]
    async fn round_trip_wrap_then_unwrap_returns_original_dek() {
        let backend = SoftwareKmsBackend::new(kek(1));
        let p = policy();
        let d = dek();

        let w = backend.wrap(&d, &ctx("01SNAP", MH, &p)).await.unwrap();
        let back = backend.unwrap(&w, &ctx("01SNAP", MH, &p)).await.unwrap();

        assert_eq!(*back, *d);
    }

    /// A `snapshot_id` swap is caught by the AAD binding, not silently
    /// accepted.
    #[tokio::test]
    async fn unwrap_fails_with_wrong_snapshot_id() {
        let backend = SoftwareKmsBackend::new(kek(1));
        let p = policy();
        let w = backend.wrap(&dek(), &ctx("01SNAP", MH, &p)).await.unwrap();

        let err = backend
            .unwrap(&w, &ctx("OTHER-SNAP", MH, &p))
            .await
            .unwrap_err();

        assert!(matches!(err, KmsError::Authentication));
    }

    /// The boundary-shift attack the fixed-width manifest digest closes.
    ///
    /// `ne-seal`'s AAD is an undelimited concatenation, so before validation
    /// existed, wrapping under `("01SNAP", "manifesthash")` and unwrapping
    /// under `("01SNAPmanifest", "hash")` produced identical associated data
    /// and the DEK came back. Both of those manifest values are now rejected
    /// for width, so the shifted pair can never be constructed.
    #[test]
    fn boundary_shifted_binding_pair_cannot_be_constructed() {
        let p = policy();

        // The original attack pair, verbatim.
        assert!(BindingContext::new("01SNAP", "manifesthash", &p).is_err());
        assert!(BindingContext::new("01SNAPmanifest", "hash", &p).is_err());

        // And the general case: moving one character across the boundary of a
        // valid pair always leaves a manifest digest of the wrong width.
        let shifted_id = format!("01SNAP{}", &MH[..1]);
        assert!(BindingContext::new(&shifted_id, &MH[1..], &p).is_err());
    }

    /// A manifest swap (the DEK re-attached to a different snapshot's
    /// manifest) is caught by the AAD binding.
    #[tokio::test]
    async fn unwrap_fails_with_wrong_manifest_hash() {
        let backend = SoftwareKmsBackend::new(kek(1));
        let p = policy();
        let other = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
        let w = backend.wrap(&dek(), &ctx("01SNAP", MH, &p)).await.unwrap();

        let err = backend
            .unwrap(&w, &ctx("01SNAP", other, &p))
            .await
            .unwrap_err();

        assert!(matches!(err, KmsError::Authentication));
    }

    /// A relaxed policy presented at unwrap time (the attack this AAD binding
    /// exists to prevent: swap in a weaker attestation policy post-seal) is
    /// rejected.
    #[tokio::test]
    async fn unwrap_fails_with_different_policy() {
        let backend = SoftwareKmsBackend::new(kek(1));
        let p = policy();
        let w = backend.wrap(&dek(), &ctx("01SNAP", MH, &p)).await.unwrap();

        let mut relaxed = policy();
        relaxed.freshness_seconds = 999_999;
        let err = backend
            .unwrap(&w, &ctx("01SNAP", MH, &relaxed))
            .await
            .unwrap_err();

        assert!(matches!(err, KmsError::Authentication));
    }

    /// Unwrap under a KEK other than the one that wrapped the DEK fails.
    #[tokio::test]
    async fn unwrap_fails_with_wrong_kek() {
        let p = policy();
        let w = SoftwareKmsBackend::new(kek(1))
            .wrap(&dek(), &ctx("01SNAP", MH, &p))
            .await
            .unwrap();

        let err = SoftwareKmsBackend::new(kek(2))
            .unwrap(&w, &ctx("01SNAP", MH, &p))
            .await
            .unwrap_err();

        assert!(matches!(err, KmsError::Authentication));
    }

    /// A tampered wrap nonce fails GCM authentication — and lands on
    /// `Authentication`, not on the malformed-input variant.
    #[tokio::test]
    async fn unwrap_fails_with_tampered_nonce() {
        let backend = SoftwareKmsBackend::new(kek(1));
        let p = policy();
        let w = backend.wrap(&dek(), &ctx("01SNAP", MH, &p)).await.unwrap();
        let (ciphertext, mut nonce) = w.into_wire();
        nonce[0] ^= 0xFF;
        let w = WrappedDek::from_wire(ciphertext, &nonce).unwrap();

        let err = backend
            .unwrap(&w, &ctx("01SNAP", MH, &p))
            .await
            .unwrap_err();

        assert!(matches!(err, KmsError::Authentication));
    }

    /// A single flipped ciphertext bit fails GCM authentication.
    #[tokio::test]
    async fn unwrap_fails_with_bit_flipped_ciphertext() {
        let backend = SoftwareKmsBackend::new(kek(1));
        let p = policy();
        let w = backend.wrap(&dek(), &ctx("01SNAP", MH, &p)).await.unwrap();
        let (mut ciphertext, nonce) = w.into_wire();
        ciphertext[0] ^= 0xFF;
        let w = WrappedDek::from_wire(ciphertext, &nonce).unwrap();

        let err = backend
            .unwrap(&w, &ctx("01SNAP", MH, &p))
            .await
            .unwrap_err();

        assert!(matches!(err, KmsError::Authentication));
    }

    /// Two wraps of the same DEK never reuse a nonce and never produce
    /// identical ciphertext — the property AES-GCM depends on for its
    /// security bound.
    #[tokio::test]
    async fn distinct_wraps_produce_distinct_nonces_and_ciphertexts() {
        let backend = SoftwareKmsBackend::new(kek(1));
        let p = policy();
        let d = dek();

        let a = backend.wrap(&d, &ctx("01SNAP", MH, &p)).await.unwrap();
        let b = backend.wrap(&d, &ctx("01SNAP", MH, &p)).await.unwrap();

        let (a_ciphertext, a_nonce) = a.into_wire();
        let (b_ciphertext, b_nonce) = b.into_wire();
        assert_ne!(a_nonce, b_nonce);
        assert_ne!(a_ciphertext, b_ciphertext);
    }

    /// An empty wire nonce is the stable representation of an opaque KMS
    /// envelope; it is not a malformed AES-GCM nonce.
    #[test]
    fn empty_nonce_is_an_opaque_kms_envelope() {
        let wrapped = WrappedDek::from_wire(b"vault:v1:ciphertext".to_vec(), &[]).unwrap();

        assert!(matches!(wrapped, WrappedDek::OpaqueKms { .. }));
        assert!(wrapped.into_wire().1.is_empty());
    }

    /// A twelve-byte wire nonce is the stable representation of a software
    /// AES-GCM envelope.
    #[test]
    fn twelve_byte_nonce_is_a_software_envelope() {
        let wrapped = WrappedDek::from_wire(vec![7; 48], &[3; 12]).unwrap();

        assert!(matches!(wrapped, WrappedDek::SoftwareAesGcm { .. }));
    }

    /// All non-empty nonce widths other than AES-GCM's twelve bytes remain
    /// malformed client input.
    #[test]
    fn unsupported_nonce_lengths_are_client_errors() {
        for bad in [vec![0u8; 1], vec![0u8; 11], vec![0u8; 13], vec![0u8; 32]] {
            let n = bad.len();
            let err = WrappedDek::from_wire(vec![0u8; 48], &bad).unwrap_err();
            assert!(
                matches!(err, KmsError::InvalidWrapNonce { got } if got == n),
                "length {n} gave {err:?}"
            );
        }
    }

    /// The software backend must not reinterpret an opaque KMS ciphertext as
    /// an AES-GCM envelope under its in-process KEK.
    #[tokio::test]
    async fn software_backend_rejects_an_opaque_kms_envelope() {
        let backend = SoftwareKmsBackend::new(kek(1));
        let p = policy();
        let wrapped = WrappedDek::from_wire(b"vault:v1:ciphertext".to_vec(), &[]).unwrap();

        let err = backend
            .unwrap(&wrapped, &ctx("01SNAP", MH, &p))
            .await
            .unwrap_err();

        assert!(matches!(err, KmsError::InvalidEnvelopeKind));
    }

    /// The control plane derives its AAD through the runtime helper, so both
    /// sides bind the exact same domain and canonical policy bytes.
    #[test]
    fn binding_context_uses_the_runtime_dek_wrap_associated_data() {
        let p = policy();
        let binding = ctx("01SNAP", MH, &p);

        assert_eq!(
            binding.associated_data(),
            ne_seal::kek::dek_wrap_associated_data("01SNAP", MH, &p)
        );
    }

    /// Every rejected binding shape, and the accepted one.
    #[test]
    fn binding_context_validates_both_fields() {
        let p = policy();
        let upper = "0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef";

        assert!(BindingContext::new("", MH, &p).is_err(), "empty id");
        assert!(
            BindingContext::new(&"a".repeat(65), MH, &p).is_err(),
            "id too long"
        );
        assert!(
            BindingContext::new("01SNAP/../x", MH, &p).is_err(),
            "id charset"
        );
        assert!(
            BindingContext::new("01SNAP", &MH[..63], &p).is_err(),
            "digest too short"
        );
        assert!(
            BindingContext::new("01SNAP", &format!("{MH}0"), &p).is_err(),
            "digest too long"
        );
        assert!(
            BindingContext::new("01SNAP", upper, &p).is_err(),
            "digest uppercase"
        );
        assert!(
            BindingContext::new("01SNAP", &"g".repeat(64), &p).is_err(),
            "digest non-hex"
        );

        let ok = BindingContext::new("01SNAP-id_9", MH, &p).unwrap();
        assert_eq!(ok.snapshot_id(), "01SNAP-id_9");
        assert_eq!(ok.manifest_canonical_sha256(), MH);
    }

    /// The KEK must never reach a log through `Debug`.
    #[test]
    fn debug_does_not_print_the_kek() {
        let backend = SoftwareKmsBackend::new(kek(0xAB));
        let rendered = format!("{backend:?}");

        // A derived `Debug` on `Zeroizing<[u8; 32]>` prints decimal, so that
        // is the representation this has to exclude. The hex form is checked
        // too, in case the field type ever changes to one that prints hex.
        assert!(!rendered.contains("171"), "decimal KEK byte: {rendered}");
        assert!(!rendered.contains("ab"), "hex KEK byte: {rendered}");
        assert!(rendered.contains("<redacted>"), "{rendered}");

        // Guard the guard: raw KEK bytes really would print decimal 171 if
        // unredacted, so the assertions above test something that can fail.
        let leaky = format!("{:?}", *kek(0xAB));
        assert!(
            leaky.contains("171"),
            "raw KEK byte debug format changed: {leaky}"
        );
    }

    /// Public canonical-policy test vector for the **Software** trust anchor.
    ///
    /// This pins `ne-seal`'s canonical form against an independently built
    /// protocol vector.
    ///
    /// The expected base64 is derived from the raw signer bytes rather than
    /// pasted, so a wrong reconstruction of it can't make this test pass by
    /// construction.
    ///
    #[test]
    fn software_policy_canonical_bytes_matches_protocol_test_vector() {
        use base64::Engine as _;

        let signer = [0x09u8; 32];
        let p = SealingPolicy {
            accept_provider_types: vec![ProviderType::Software],
            freshness_seconds: 300,
            trust_anchor: SealingTrustAnchor::Software {
                expected_signer: signer,
            },
            expected_measurement: None,
        };

        let signer_b64 = base64::engine::general_purpose::STANDARD.encode(signer);
        let expected_bytes = format!(
            "{{\"accept_provider_types\":[\"software\"],\"ctx\":\"ne-enclave-sealing-policy-v1\",\
             \"expected_measurement\":null,\"freshness_seconds\":300,\"trust_anchor\":{{\
             \"expected_signer\":\"{signer_b64}\",\"kind\":\"software\"}}}}"
        );
        let expected_hash = "cb8285b3a7e52831265b644140ccdd6eed652c8ec2604d2fa4f4fadc8add407f";

        assert_eq!(
            ne_seal::kek::policy_canonical_bytes(&p).as_slice(),
            expected_bytes.as_bytes(),
        );
        assert_eq!(hex::encode(ne_seal::kek::policy_hash(&p)), expected_hash);
    }

    /// Canonical policy bytes must preserve exact `u64` values for `SevSnp`
    /// anchors. `min_tcb` can exceed 2^53, so floating-point rounding is not
    /// valid for this protocol field. This test locks the exact decimal form
    /// and rejects a nearby rounded value.
    #[test]
    fn sev_snp_policy_canonical_bytes_preserve_exact_u64_values() {
        let p = SealingPolicy {
            accept_provider_types: vec![ProviderType::SevSnp],
            freshness_seconds: 300,
            trust_anchor: SealingTrustAnchor::SevSnp {
                amd_product_root_der: vec![0xAA, 0xBB],
                expected_host_cvm_meas: None,
                min_tcb: 792_633_534_417_207_304,
                guest_policy: 0x0003_0000,
            },
            expected_measurement: None,
        };

        let canonical = String::from_utf8(ne_seal::kek::policy_canonical_bytes(&p)).unwrap();

        // The runtime canonical form emits exact u64 values as strings, which
        // keeps their representation stable across JSON implementations.
        assert!(
            canonical.contains("\"min_tcb\":\"792633534417207304\""),
            "{canonical}"
        );
        assert!(
            canonical.contains("\"guest_policy\":\"196608\""),
            "{canonical}"
        );
        // A rounded decimal representation is not valid for this field.
        assert!(
            !canonical.contains("792633534417207300"),
            "rust unexpectedly matched the JS rounding: {canonical}"
        );
    }
}
