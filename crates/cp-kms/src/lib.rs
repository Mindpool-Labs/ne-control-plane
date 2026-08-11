//! Key management for the NeuronEdge Enclave control plane.
//!
//! Wraps data-encryption keys for sealed snapshots at seal time, and unwraps
//! them only on an attestation policy match (ARCH §18.7). Key-encryption keys
//! never leave the backing KMS.
//!
//! Backends are pluggable. The intended set, in the order PRD §17 resolves
//! them: an internal software backend for evaluation, AWS KMS, HashiCorp
//! Vault, Azure Key Vault, GCP KMS, and PKCS#11 HSM in Phase 3.
//!
//! A prior TypeScript implementation of this contract (`SoftwareKmsBackend`
//! and `AwsKmsBackend`, wedge 7.9) established the wire format and the
//! anti-replay design. It is a specification reference, not a dependency; note
//! that its AWS path was mock-tested only and never exercised against a live
//! KMS account.
//!
//! Only the pluggable key-operation abstraction and the software backend are
//! implemented so far (ARCH §18.7 scope: wrap/unwrap only). HTTP, routing,
//! auth, and the nonce/anti-replay cache are `cp-api`'s job.
//!
//! Cryptography is **not** reimplemented here. The audited `ne-seal` crate
//! from the Apache-2.0 runtime defines the AES-256-GCM wrap/unwrap and the
//! AAD binding (`snapshot_id` + manifest hash + policy hash) and is called
//! verbatim — see [`SoftwareKmsBackend`]. This crate contributes backend
//! selection and secret hygiene at the Rust-type level; it contributes no
//! independent cipher or associated-data construction, since any divergence
//! from the runtime's construction would be a wire-compatibility bug and a
//! security defect.

use ne_seal::types::{DekEnvelope, KekProvider, SealingPolicy};
use rand::RngCore;
use zeroize::Zeroizing;

/// The binding context `ne-seal`'s AES-GCM associated data commits to.
///
/// Identical on `wrap` and `unwrap`: any element differing between the two
/// calls (a swapped snapshot, a re-attached manifest, or a relaxed policy)
/// makes `unwrap` fail authentication rather than silently succeed against
/// the wrong context.
#[derive(Debug, Clone, Copy)]
pub struct BindingContext<'a> {
    /// ULID/ID of the snapshot this DEK belongs to.
    pub snapshot_id: &'a str,
    /// Hex SHA-256 of the companion snapshot manifest's canonical bytes.
    pub manifest_canonical_sha256: &'a str,
    /// The attestation policy the restore-time gate will enforce.
    pub policy: &'a SealingPolicy,
}

/// Errors from a [`KmsBackend`] operation. Never carries secret material.
#[derive(Debug, thiserror::Error)]
pub enum KmsError {
    /// The underlying `ne-seal` wrap or unwrap call failed (bad crypto
    /// material, or GCM authentication failure from a ciphertext, nonce, or
    /// AAD-binding mismatch).
    #[error(transparent)]
    Seal(#[from] ne_seal::SealError),
}

/// A pluggable key-management backend for sealed-snapshot DEK operations.
///
/// Implementations own a key-encryption key (KEK) and expose only wrap and
/// unwrap over a caller-supplied DEK; the KEK itself never leaves the
/// backend. Fallible with [`KmsError`] rather than panicking — a KMS call is
/// on the release path for customer data and must never abort the process.
pub trait KmsBackend {
    /// Wrap `dek` under this backend's KEK, binding the ciphertext to `ctx`
    /// via `ne-seal`'s AAD construction.
    ///
    /// # Errors
    ///
    /// Returns [`KmsError`] if the underlying AES-GCM encryption fails.
    fn wrap(
        &self,
        dek: &Zeroizing<[u8; 32]>,
        ctx: &BindingContext<'_>,
    ) -> Result<DekEnvelope, KmsError>;

    /// Unwrap `envelope` under this backend's KEK, verifying it was wrapped
    /// against the same `ctx`.
    ///
    /// # Errors
    ///
    /// Returns [`KmsError`] if GCM authentication fails — including a
    /// `ctx` that differs from the one supplied at wrap time.
    fn unwrap(
        &self,
        envelope: &DekEnvelope,
        ctx: &BindingContext<'_>,
    ) -> Result<Zeroizing<[u8; 32]>, KmsError>;
}

/// A [`KmsBackend`] backed by a raw 32-byte KEK held in process memory.
///
/// The KEK is supplied at construction, not derived here — deriving a KEK
/// from an Ed25519 signing key is the runtime's software-fallback path
/// (`ne_seal::kek::derive_kek`), not the control plane's. This backend
/// tags every envelope it produces [`KekProvider::ControlPlane`], the wire
/// signal that distinguishes it from the runtime's own fallback wraps.
///
/// Evaluation-only per PRD §17 — production backends (AWS KMS, HashiCorp
/// Vault, Azure Key Vault, GCP KMS, PKCS#11 HSM) hold the KEK outside this
/// process and are added as further [`KmsBackend`] implementations.
#[derive(Debug)]
pub struct SoftwareKmsBackend {
    kek: Zeroizing<[u8; 32]>,
}

impl SoftwareKmsBackend {
    /// Construct a backend over an already-provisioned 32-byte KEK.
    #[must_use]
    pub fn new(kek: Zeroizing<[u8; 32]>) -> Self {
        Self { kek }
    }
}

impl KmsBackend for SoftwareKmsBackend {
    fn wrap(
        &self,
        dek: &Zeroizing<[u8; 32]>,
        ctx: &BindingContext<'_>,
    ) -> Result<DekEnvelope, KmsError> {
        let mut nonce = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce);
        let wrapped_dek = ne_seal::kek::wrap_dek_with_nonce(
            dek,
            &self.kek,
            &nonce,
            ctx.snapshot_id,
            ctx.manifest_canonical_sha256,
            ctx.policy,
        )?;
        Ok(DekEnvelope {
            kek_provider: KekProvider::ControlPlane,
            wrapped_dek,
            wrap_nonce: nonce.to_vec(),
        })
    }

    fn unwrap(
        &self,
        envelope: &DekEnvelope,
        ctx: &BindingContext<'_>,
    ) -> Result<Zeroizing<[u8; 32]>, KmsError> {
        let dek = ne_seal::kek::unwrap_dek(
            envelope,
            &self.kek,
            ctx.snapshot_id,
            ctx.manifest_canonical_sha256,
            ctx.policy,
        )?;
        Ok(dek)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::{BindingContext, KmsBackend, KmsError, SoftwareKmsBackend};
    use ne_attestation::ProviderType;
    use ne_seal::types::{SealingPolicy, SealingTrustAnchor};
    use zeroize::Zeroizing;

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
        BindingContext {
            snapshot_id,
            manifest_canonical_sha256: manifest_hash,
            policy,
        }
    }

    /// The core contract: what `wrap` produces, `unwrap` recovers, given an
    /// identical binding context.
    #[test]
    fn round_trip_wrap_then_unwrap_returns_original_dek() {
        let backend = SoftwareKmsBackend::new(kek(1));
        let p = policy();
        let d = dek();

        let env = backend
            .wrap(&d, &ctx("01SNAP", "manifesthash", &p))
            .unwrap();
        let back = backend
            .unwrap(&env, &ctx("01SNAP", "manifesthash", &p))
            .unwrap();

        assert_eq!(*back, *d);
    }

    /// A `snapshot_id` swap is caught by the AAD binding, not silently
    /// accepted.
    #[test]
    fn unwrap_fails_with_wrong_snapshot_id() {
        let backend = SoftwareKmsBackend::new(kek(1));
        let p = policy();
        let env = backend
            .wrap(&dek(), &ctx("01SNAP", "manifesthash", &p))
            .unwrap();

        let err = backend
            .unwrap(&env, &ctx("OTHER-SNAP", "manifesthash", &p))
            .unwrap_err();

        assert!(matches!(
            err,
            KmsError::Seal(ne_seal::SealError::CiphertextCorrupt)
        ));
    }

    /// A manifest swap (the DEK re-attached to a different snapshot's
    /// manifest) is caught by the AAD binding.
    #[test]
    fn unwrap_fails_with_wrong_manifest_hash() {
        let backend = SoftwareKmsBackend::new(kek(1));
        let p = policy();
        let env = backend
            .wrap(&dek(), &ctx("01SNAP", "manifesthash", &p))
            .unwrap();

        let err = backend
            .unwrap(&env, &ctx("01SNAP", "other-hash", &p))
            .unwrap_err();

        assert!(matches!(
            err,
            KmsError::Seal(ne_seal::SealError::CiphertextCorrupt)
        ));
    }

    /// A relaxed policy presented at unwrap time (the attack this AAD binding
    /// exists to prevent: swap in a weaker attestation policy post-seal) is
    /// rejected.
    #[test]
    fn unwrap_fails_with_different_policy() {
        let backend = SoftwareKmsBackend::new(kek(1));
        let p = policy();
        let env = backend
            .wrap(&dek(), &ctx("01SNAP", "manifesthash", &p))
            .unwrap();

        let mut relaxed = policy();
        relaxed.freshness_seconds = 999_999;
        let err = backend
            .unwrap(&env, &ctx("01SNAP", "manifesthash", &relaxed))
            .unwrap_err();

        assert!(matches!(
            err,
            KmsError::Seal(ne_seal::SealError::CiphertextCorrupt)
        ));
    }

    /// Unwrap under a KEK other than the one that wrapped the DEK fails.
    #[test]
    fn unwrap_fails_with_wrong_kek() {
        let p = policy();
        let env = SoftwareKmsBackend::new(kek(1))
            .wrap(&dek(), &ctx("01SNAP", "manifesthash", &p))
            .unwrap();

        let err = SoftwareKmsBackend::new(kek(2))
            .unwrap(&env, &ctx("01SNAP", "manifesthash", &p))
            .unwrap_err();

        assert!(matches!(
            err,
            KmsError::Seal(ne_seal::SealError::CiphertextCorrupt)
        ));
    }

    /// A tampered wrap nonce fails GCM authentication.
    #[test]
    fn unwrap_fails_with_tampered_nonce() {
        let backend = SoftwareKmsBackend::new(kek(1));
        let p = policy();
        let mut env = backend
            .wrap(&dek(), &ctx("01SNAP", "manifesthash", &p))
            .unwrap();
        env.wrap_nonce[0] ^= 0xFF;

        let err = backend
            .unwrap(&env, &ctx("01SNAP", "manifesthash", &p))
            .unwrap_err();

        assert!(matches!(err, KmsError::Seal(_)));
    }

    /// A single flipped ciphertext bit fails GCM authentication.
    #[test]
    fn unwrap_fails_with_bit_flipped_ciphertext() {
        let backend = SoftwareKmsBackend::new(kek(1));
        let p = policy();
        let mut env = backend
            .wrap(&dek(), &ctx("01SNAP", "manifesthash", &p))
            .unwrap();
        env.wrapped_dek[0] ^= 0xFF;

        let err = backend
            .unwrap(&env, &ctx("01SNAP", "manifesthash", &p))
            .unwrap_err();

        assert!(matches!(
            err,
            KmsError::Seal(ne_seal::SealError::CiphertextCorrupt)
        ));
    }

    /// Two wraps of the same DEK never reuse a nonce and never produce
    /// identical ciphertext — the property AES-GCM depends on for its
    /// security bound.
    #[test]
    fn distinct_wraps_produce_distinct_nonces_and_ciphertexts() {
        let backend = SoftwareKmsBackend::new(kek(1));
        let p = policy();
        let d = dek();

        let a = backend
            .wrap(&d, &ctx("01SNAP", "manifesthash", &p))
            .unwrap();
        let b = backend
            .wrap(&d, &ctx("01SNAP", "manifesthash", &p))
            .unwrap();

        assert_ne!(a.wrap_nonce, b.wrap_nonce);
        assert_ne!(a.wrapped_dek, b.wrapped_dek);
    }

    /// Cross-implementation parity: the TypeScript Worker's independent
    /// `policy_canonical_bytes`/`policy_hash` port must agree with
    /// `ne-seal`'s byte for byte. This hash feeds the AWS KMS encryption
    /// context on the Worker side, so a mismatch here means the Worker and
    /// the runtime disagree about policy identity — a snapshot sealed by one
    /// could not be unsealed via the other.
    ///
    /// The expected base64 is derived from the raw signer bytes rather than
    /// pasted, so a wrong reconstruction of it can't make this test pass by
    /// construction.
    #[test]
    fn policy_canonical_bytes_matches_typescript_worker_golden_vector() {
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
}
