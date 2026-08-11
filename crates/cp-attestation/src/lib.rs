//! Attestation policy engine for the NeuronEdge Enclave control plane.
//!
//! This crate owns the *authoritative* evaluation of attestation evidence
//! against operator-defined policy (ARCH §18.6). The runtime performs a
//! fail-fast local check for latency and UX; this crate is the security
//! boundary, and a disagreement between the two is resolved in favour of this
//! one.
//!
//! Cryptographic verification is **not** reimplemented here. The audited
//! `ne-attestation` crate from the Apache-2.0 runtime is linked directly and
//! its verifier is called verbatim — see [`verify_evidence`]. This crate
//! contributes policy selection, freshness bounds, tenant binding, and the
//! release decision; it contributes no signature or certificate-chain logic.
//!
//! This module is also the single point at which the runtime crate is
//! consumed. Other control-plane crates depend on the re-exports below rather
//! than on `ne-attestation` directly, so the Apache→BSL dependency edge stays
//! visible in exactly one manifest.
//!
//! The policy engine itself — policy storage, selection, and the
//! `attestation.policy_matched` / `attestation.key_release_denied` events —
//! is not yet implemented.

pub use ne_attestation::{
    AttestationError, CvmMeasurement, Evidence, EvidenceRequest, FailReason, Measurement, Nonce,
    ProviderType, TrustAnchor, VerifyOutcome, VerifyParams,
};

/// Verify an attestation [`Evidence`] envelope against `params`.
///
/// Delegates verbatim to [`ne_attestation::verify`]. The indirection exists to
/// keep the runtime dependency in one place, not to add behaviour: any
/// divergence between this and the runtime's verifier would be a security
/// defect, since both are meant to reach the same verdict on the same input.
///
/// Policy *selection* — deciding which [`VerifyParams`] apply to a given
/// request — is the control plane's job and does not live here yet.
#[must_use]
pub fn verify_evidence(evidence: &Evidence, params: &VerifyParams<'_>) -> VerifyOutcome {
    ne_attestation::verify(evidence, params)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::{ProviderType, TrustAnchor, VerifyOutcome, VerifyParams, verify_evidence};
    use ed25519_dalek::SigningKey;
    use ne_attestation::{
        AttestationProvider, EvidenceRequest, Measurement, Nonce, SoftwareProvider,
    };
    use std::time::Duration;

    // Fixed so the freshness window is deterministic; `verify` applies it
    // symmetrically around `now`.
    const ISSUED_AT: i64 = 1_700_000_000;

    fn signing_key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn request() -> EvidenceRequest {
        EvidenceRequest {
            workspace_id: "ws_test".to_owned(),
            measurement: Measurement([1u8; 32]),
            nonce: Nonce::new(vec![9u8; 32]).unwrap(),
        }
    }

    /// The Apache runtime's verifier, linked directly into this BSL crate,
    /// accepts evidence its own provider produced. This is the round trip the
    /// control plane's key-release path depends on.
    #[test]
    fn software_evidence_round_trips() {
        let key = signing_key();
        let verifying = key.verifying_key();
        let req = request();
        let evidence = SoftwareProvider::new(key)
            .generate(&req, ISSUED_AT)
            .unwrap();

        let outcome = verify_evidence(
            &evidence,
            &VerifyParams {
                expected_nonce: &req.nonce,
                expected_measurement: Some(&req.measurement),
                accept_provider_types: &[ProviderType::Software],
                freshness: Duration::from_secs(300),
                now: ISSUED_AT,
                trust_anchor: TrustAnchor::Software {
                    expected_signer: &verifying,
                },
            },
        );

        assert_eq!(outcome, VerifyOutcome::Verified);
    }

    /// Evidence signed by a key the caller did not pin is rejected before any
    /// cryptographic check (the runtime's F1 property). Asserted here because
    /// the control plane is the component that supplies the trust anchor, so a
    /// regression in this direction would be ours to cause.
    #[test]
    fn evidence_from_unpinned_signer_is_rejected() {
        let attacker = SigningKey::from_bytes(&[8u8; 32]);
        let pinned = signing_key().verifying_key();
        let req = request();
        let evidence = SoftwareProvider::new(attacker)
            .generate(&req, ISSUED_AT)
            .unwrap();

        let outcome = verify_evidence(
            &evidence,
            &VerifyParams {
                expected_nonce: &req.nonce,
                expected_measurement: Some(&req.measurement),
                accept_provider_types: &[ProviderType::Software],
                freshness: Duration::from_secs(300),
                now: ISSUED_AT,
                trust_anchor: TrustAnchor::Software {
                    expected_signer: &pinned,
                },
            },
        );

        assert_eq!(
            outcome,
            VerifyOutcome::Failed(super::FailReason::UntrustedSigner)
        );
    }

    /// Stale evidence fails the freshness bound. The control plane owns this
    /// parameter (ARCH §18.6 `freshness_max_seconds`), so it is worth pinning
    /// that the runtime enforces what we pass.
    #[test]
    fn stale_evidence_is_rejected() {
        let key = signing_key();
        let verifying = key.verifying_key();
        let req = request();
        let evidence = SoftwareProvider::new(key)
            .generate(&req, ISSUED_AT)
            .unwrap();

        let outcome = verify_evidence(
            &evidence,
            &VerifyParams {
                expected_nonce: &req.nonce,
                expected_measurement: Some(&req.measurement),
                accept_provider_types: &[ProviderType::Software],
                freshness: Duration::from_secs(300),
                now: ISSUED_AT + 301,
                trust_anchor: TrustAnchor::Software {
                    expected_signer: &verifying,
                },
            },
        );

        assert_eq!(outcome, VerifyOutcome::Failed(super::FailReason::Stale));
    }
}
