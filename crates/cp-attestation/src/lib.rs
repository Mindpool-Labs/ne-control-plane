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
pub use ne_seal::types::{SealingPolicy, SealingTrustAnchor};

/// Why the attestation gate refused to release a key.
///
/// The three variants exist so a caller can tell a *decision* from a *fault*.
/// [`Self::Denied`] always carries a [`FailReason`]; there is no way to
/// express "denied, reason unknown". That is deliberate — the reference
/// TypeScript implementation could return a false verdict with no reason, and
/// its HTTP layer then reported the denial as a 500, conflating "your evidence
/// was rejected" with "the control plane is broken". Making the reason
/// non-optional removes that state from the type system rather than relying on
/// a convention.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum GateError {
    /// The evidence did not satisfy the policy. A decision — map to 403.
    #[error("attestation denied: {0:?}")]
    Denied(FailReason),

    /// The policy itself could not be parsed: a bad Ed25519 signer, an
    /// unparseable AMD root DER, or a host-CVM measurement of the wrong
    /// length. The caller supplied it — map to 400, not 403. The request was
    /// never evaluated, so calling it a denial would be a lie.
    #[error("malformed policy: {0}")]
    MalformedPolicy(String),

    /// The gate could not run. A fault — map to 500.
    #[error("gate failure: {0}")]
    Internal(String),
}

/// Check that a policy's trust anchor can be reconstructed, without evidence.
///
/// # Why this exists separately from the gate
///
/// The gate rebuilds the borrowed `TrustAnchor` from the owned policy at
/// *release* time. If that reconstruction fails — a 32-byte `expected_signer`
/// that is not a decompressible Edwards point, an unparseable AMD root DER, a
/// host-CVM measurement that is not 48 bytes — the release fails permanently.
///
/// Seal time is the only moment that failure is still recoverable, because
/// the plaintext DEK still exists. Once the wrap returns, the runtime writes
/// `seal.json` and discards the plaintext, and the policy is inside the GCM
/// associated data so it cannot be corrected afterwards. A wrap that accepts
/// an anchor the release path will always reject produces a snapshot that is
/// silently unrecoverable, with a success status at the only point anyone
/// could have acted on it.
///
/// Roughly half of all 32-byte strings are not valid compressed Edwards
/// points, so a truncated or mistyped key reaches this by accident rather
/// than by attack.
///
/// # Errors
///
/// Returns [`GateError::MalformedPolicy`] if the anchor cannot be rebuilt.
pub fn validate_policy_anchor(policy: &SealingPolicy) -> Result<(), GateError> {
    match &policy.trust_anchor {
        SealingTrustAnchor::Software { expected_signer } => {
            ed25519_dalek::VerifyingKey::from_bytes(expected_signer)
                .map_err(|e| GateError::MalformedPolicy(format!("bad expected_signer: {e}")))?;
        }
        SealingTrustAnchor::SevSnp {
            amd_product_root_der,
            expected_host_cvm_meas,
            ..
        } => {
            ne_attestation::vcek::AmdRootCert::from_der(amd_product_root_der)
                .map_err(|e| GateError::MalformedPolicy(format!("ARK parse: {e:?}")))?;
            if let Some(bytes) = expected_host_cvm_meas
                && bytes.len() != 48
            {
                return Err(GateError::MalformedPolicy(
                    "expected_host_cvm_meas not 48 bytes".to_owned(),
                ));
            }
        }
        // `SealingTrustAnchor` is `#[non_exhaustive]`. An anchor this build
        // cannot inspect is one it cannot promise to release against, so
        // refuse to seal under it rather than accept it optimistically.
        other => {
            return Err(GateError::MalformedPolicy(format!(
                "unsupported trust anchor: {other:?}"
            )));
        }
    }
    Ok(())
}

/// Evaluate attestation `evidence` against the `policy` embedded in a seal.
///
/// Delegates verbatim to [`ne_seal::gate::verify_against_policy`], which
/// rebuilds the borrowed [`TrustAnchor`] and [`VerifyParams`] from the owned
/// policy and calls the same verifier as [`verify_evidence`]. The mapping from
/// a policy to verification parameters is security-critical and is not
/// duplicated here.
///
/// `expected_nonce` and `now` are release-time inputs, not policy-derived.
///
/// # Errors
///
/// Returns [`GateError`] — see the variants for the intended HTTP mapping.
pub fn verify_against_sealing_policy(
    policy: &SealingPolicy,
    evidence: &Evidence,
    expected_nonce: &Nonce,
    now: i64,
) -> Result<(), GateError> {
    ne_seal::gate::verify_against_policy(policy, evidence, expected_nonce, now).map_err(|e| match e
    {
        ne_seal::SealError::AttestationGateDenied(reason) => GateError::Denied(reason),
        // Both mean the caller's policy did not parse: a bad Ed25519 signer
        // (`BadCrypto`) or a bad AMD root / MEAS length (`SevSnpPolicy`).
        // Neither reached the verifier, so neither is a denial.
        ne_seal::SealError::SevSnpPolicy(m) | ne_seal::SealError::BadCrypto(m) => {
            GateError::MalformedPolicy(m)
        }
        other => GateError::Internal(format!("ne-seal: {other}")),
    })
}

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
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::{
        GateError, ProviderType, SealingPolicy, SealingTrustAnchor, TrustAnchor, VerifyOutcome,
        VerifyParams, validate_policy_anchor, verify_against_sealing_policy, verify_evidence,
    };
    use ed25519_dalek::SigningKey;
    use ne_attestation::{
        AttestationProvider, EvidenceRequest, Measurement, Nonce, SoftwareProvider,
    };
    use std::time::Duration;

    /// 32 bytes that are not a decompressible Edwards point.
    fn non_point() -> [u8; 32] {
        (0u8..=255)
            .map(|i| {
                let mut b = [1u8; 32];
                b[31] = i;
                b
            })
            .find(|b| ed25519_dalek::VerifyingKey::from_bytes(b).is_err())
            .expect("no non-point found in the sampled range")
    }

    fn sealing_policy(signer: [u8; 32]) -> SealingPolicy {
        SealingPolicy {
            accept_provider_types: vec![ProviderType::Software],
            freshness_seconds: 300,
            trust_anchor: SealingTrustAnchor::Software {
                expected_signer: signer,
            },
            expected_measurement: None,
        }
    }

    /// An anchor the release path cannot rebuild is caught at seal time,
    /// while the plaintext DEK still exists to re-wrap.
    #[test]
    fn validate_policy_anchor_rejects_a_signer_that_is_not_a_point() {
        let err = validate_policy_anchor(&sealing_policy(non_point())).unwrap_err();
        assert!(matches!(err, GateError::MalformedPolicy(_)), "{err:?}");
    }

    #[test]
    fn validate_policy_anchor_accepts_a_real_signer() {
        let signer = signing_key().verifying_key().to_bytes();
        assert!(validate_policy_anchor(&sealing_policy(signer)).is_ok());
    }

    /// An unparseable AMD root is a malformed policy, not a denial.
    #[test]
    fn validate_policy_anchor_rejects_a_bad_amd_root() {
        let policy = SealingPolicy {
            accept_provider_types: vec![ProviderType::SevSnp],
            freshness_seconds: 300,
            trust_anchor: SealingTrustAnchor::SevSnp {
                amd_product_root_der: vec![0u8; 4],
                expected_host_cvm_meas: None,
                min_tcb: 0,
                guest_policy: 0,
            },
            expected_measurement: None,
        };
        let err = validate_policy_anchor(&policy).unwrap_err();
        assert!(matches!(err, GateError::MalformedPolicy(_)), "{err:?}");
    }

    /// The gate mapping: a policy that never parsed is a client error, and it
    /// must not be reported as a denial — no verdict was ever reached.
    #[test]
    fn a_policy_that_never_parsed_is_malformed_not_denied() {
        let key = signing_key();
        let req = request();
        let evidence = SoftwareProvider::new(key)
            .generate(&req, ISSUED_AT)
            .unwrap();

        let err = verify_against_sealing_policy(
            &sealing_policy(non_point()),
            &evidence,
            &req.nonce,
            ISSUED_AT,
        )
        .unwrap_err();

        assert!(matches!(err, GateError::MalformedPolicy(_)), "{err:?}");
    }

    /// A real rejection is a denial, and it always carries a reason — the
    /// state the reference implementation could reach without one.
    #[test]
    fn a_rejected_evidence_is_denied_with_a_reason() {
        let attacker = SigningKey::from_bytes(&[8u8; 32]);
        let pinned = signing_key().verifying_key().to_bytes();
        let req = request();
        let evidence = SoftwareProvider::new(attacker)
            .generate(&req, ISSUED_AT)
            .unwrap();

        let err = verify_against_sealing_policy(
            &sealing_policy(pinned),
            &evidence,
            &req.nonce,
            ISSUED_AT,
        )
        .unwrap_err();

        match err {
            GateError::Denied(reason) => {
                assert_eq!(reason, super::FailReason::UntrustedSigner);
            }
            other => panic!("expected a denial, got {other:?}"),
        }
    }

    /// The happy path through the sealing-policy form of the gate.
    #[test]
    fn verify_against_sealing_policy_opens_for_valid_evidence() {
        let key = signing_key();
        let signer = key.verifying_key().to_bytes();
        let req = request();
        let evidence = SoftwareProvider::new(key)
            .generate(&req, ISSUED_AT)
            .unwrap();

        verify_against_sealing_policy(&sealing_policy(signer), &evidence, &req.nonce, ISSUED_AT)
            .unwrap();
    }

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
