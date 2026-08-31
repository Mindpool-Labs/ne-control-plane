//! Attestation policy engine for the NeuronEdge Enclave control plane.
//!
//! This crate owns the *authoritative* evaluation of attestation evidence
//! against operator-defined policy. The runtime performs a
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
    Proof, ProviderType, TrustAnchor, VerifyOutcome, VerifyParams,
};
pub use ne_seal::types::{SealingPolicy, SealingTrustAnchor};

/// The verified evidence form from which a runner identity was derived.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentityKind {
    /// Identity derived from a verified software Ed25519 signer.
    SoftwareSigner,
    /// Identity derived from a verified direct SEV-SNP report.
    SevSnpReport,
    /// Identity derived from verified Azure SEV-SNP and vTPM evidence.
    AzureSevSnpVtpm,
}

/// Opaque runner identity extracted only after authoritative verification.
///
/// Its fields remain private so callers cannot make an enrolled identity from
/// raw evidence bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct VerifiedAttestationIdentity {
    kind: IdentityKind,
    sha256: [u8; 32],
}

impl VerifiedAttestationIdentity {
    /// Return the verified evidence form that produced this identity.
    #[must_use]
    pub const fn kind(&self) -> IdentityKind {
        self.kind
    }

    /// Return the public provider class from the verified evidence.
    #[must_use]
    pub const fn provider_type(&self) -> ProviderType {
        match self.kind {
            IdentityKind::SoftwareSigner => ProviderType::Software,
            IdentityKind::SevSnpReport | IdentityKind::AzureSevSnpVtpm => ProviderType::SevSnp,
        }
    }

    /// Return the domain-separated SHA-256 identity hash.
    #[must_use]
    pub const fn sha256(&self) -> &[u8; 32] {
        &self.sha256
    }
}

impl std::fmt::Debug for VerifiedAttestationIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "VerifiedAttestationIdentity {{ kind: {:?}, sha256_prefix: {:02x}{:02x}{:02x}{:02x} }}",
            self.kind, self.sha256[0], self.sha256[1], self.sha256[2], self.sha256[3]
        )
    }
}

/// Why the attestation gate refused to release a key.
///
/// The three variants exist so a caller can tell a *decision* from a *fault*.
/// [`Self::Denied`] always carries a [`FailReason`]; there is no way to
/// express "denied, reason unknown". That keeps a rejected attestation
/// distinct from a control-plane failure. Making the reason non-optional
/// removes the ambiguous state from the type system rather than relying on a
/// convention.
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

/// Validate the control-plane constraints that the public sealing-policy wire
/// type intentionally leaves to its consumer.
///
/// The public type owns serde shape validation. This boundary adds the
/// enrollment contract: exactly one distinct provider, a bounded evidence
/// freshness interval, and a trust anchor compatible with that provider.
///
/// # Errors
///
/// Returns [`GateError::MalformedPolicy`] when the policy is unusable for
/// enrollment or release.
pub fn validate_sealing_policy(policy: &SealingPolicy) -> Result<(), GateError> {
    if policy.accept_provider_types.is_empty() {
        return Err(GateError::MalformedPolicy(
            "accept_provider_types must not be empty".to_owned(),
        ));
    }
    if policy.accept_provider_types.len() != 1 {
        return Err(GateError::MalformedPolicy(
            "exactly one accepted provider is required".to_owned(),
        ));
    }
    if !(30..=3_600).contains(&policy.freshness_seconds) {
        return Err(GateError::MalformedPolicy(
            "freshness_seconds must be in 30..=3600".to_owned(),
        ));
    }

    let Some(provider) = policy.accept_provider_types.first() else {
        return Err(GateError::MalformedPolicy(
            "accept_provider_types must not be empty".to_owned(),
        ));
    };
    let compatible = matches!(
        (provider, &policy.trust_anchor),
        (ProviderType::Software, SealingTrustAnchor::Software { .. })
            | (ProviderType::SevSnp, SealingTrustAnchor::SevSnp { .. })
    );
    if !compatible {
        return Err(GateError::MalformedPolicy(
            "accepted provider and trust anchor are incompatible".to_owned(),
        ));
    }

    validate_policy_anchor(policy)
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

/// Verify runner evidence and derive its opaque provider-specific identity.
///
/// The evidence verifier is always called before identity extraction. This
/// protects enrollment bindings from raw, unverified signer keys, SNP report
/// fields, or Azure AK encodings.
///
/// # Errors
///
/// Returns [`GateError`] when policy validation or evidence verification fails,
/// or when verified evidence cannot be parsed into its required identity data.
pub fn verify_runner_evidence(
    policy: &SealingPolicy,
    evidence: &Evidence,
    expected_nonce: &Nonce,
    now: i64,
) -> Result<VerifiedAttestationIdentity, GateError> {
    validate_sealing_policy(policy)?;
    verify_against_sealing_policy(policy, evidence, expected_nonce, now)?;

    match &evidence.proof {
        Proof::Software { signer_pubkey, .. } => Ok(VerifiedAttestationIdentity {
            kind: IdentityKind::SoftwareSigner,
            sha256: identity_sha256(
                b"ne-cp-attestation-identity-v1/software\0",
                &[signer_pubkey],
            ),
        }),
        Proof::SevSnp { report, .. } => {
            let fields = ne_attestation::snp_report::parse(report).ok_or_else(|| {
                GateError::Internal("verified SEV-SNP report did not parse".to_owned())
            })?;
            Ok(VerifiedAttestationIdentity {
                kind: IdentityKind::SevSnpReport,
                sha256: identity_sha256(
                    b"ne-cp-attestation-identity-v1/sev-snp\0",
                    &[&fields.chip_id, fields.report_id()],
                ),
            })
        }
        Proof::SevSnpAzure {
            report,
            ak_pub_tpm2b,
            ..
        } => {
            let fields = ne_attestation::snp_report::parse(report).ok_or_else(|| {
                GateError::Internal("verified Azure SEV-SNP report did not parse".to_owned())
            })?;
            let modulus = ne_attestation::azure_ak_rsa_modulus(ak_pub_tpm2b).map_err(|_| {
                GateError::Internal("verified Azure AK did not have a canonical modulus".to_owned())
            })?;
            Ok(VerifiedAttestationIdentity {
                kind: IdentityKind::AzureSevSnpVtpm,
                sha256: identity_sha256(
                    b"ne-cp-attestation-identity-v1/sev-snp-azure\0",
                    &[&fields.chip_id, fields.report_id(), &modulus],
                ),
            })
        }
        _ => Err(GateError::Internal(
            "verified evidence used an unsupported proof kind".to_owned(),
        )),
    }
}

fn identity_sha256(domain: &[u8], components: &[&[u8]]) -> [u8; 32] {
    use sha2::Digest as _;

    let mut hash = sha2::Sha256::new();
    hash.update(domain);
    for component in components {
        hash.update(component);
    }
    hash.finalize().into()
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
        Evidence, GateError, IdentityKind, ProviderType, SealingPolicy, SealingTrustAnchor,
        TrustAnchor, VerifyOutcome, VerifyParams, validate_policy_anchor,
        verify_against_sealing_policy, verify_evidence, verify_runner_evidence,
    };
    use ed25519_dalek::SigningKey;
    use ne_attestation::{
        AttestationProvider, EvidenceRequest, Measurement, Nonce, Proof, SoftwareProvider,
    };
    use p384::ecdsa::signature::RandomizedSigner as _;
    use p384::ecdsa::{Signature as P384Signature, SigningKey as P384SigningKey};
    use p384::pkcs8::DecodePrivateKey as _;
    use rand::rngs::OsRng;
    use rcgen::{CertificateParams, IsCa, KeyPair, PKCS_ECDSA_P384_SHA384};
    use rsa::signature::SignatureEncoding as _;
    use rsa::traits::PublicKeyParts as _;
    use sha2::{Digest, Sha256};
    use std::fmt::Write as _;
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

    /// A policy must describe one distinct provider, use the enrollment
    /// freshness interval, and pair that provider with its matching anchor.
    #[test]
    fn semantic_policy_validation_rejects_unusable_provider_configuration() {
        let signer = signing_key().verifying_key().to_bytes();
        let invalid_policies = [
            SealingPolicy {
                accept_provider_types: Vec::new(),
                ..sealing_policy(signer)
            },
            SealingPolicy {
                accept_provider_types: vec![ProviderType::Software, ProviderType::Software],
                ..sealing_policy(signer)
            },
            SealingPolicy {
                freshness_seconds: 29,
                ..sealing_policy(signer)
            },
            SealingPolicy {
                freshness_seconds: 3_601,
                ..sealing_policy(signer)
            },
            SealingPolicy {
                accept_provider_types: vec![ProviderType::SevSnp],
                ..sealing_policy(signer)
            },
        ];

        for policy in invalid_policies {
            let err = super::validate_sealing_policy(&policy).unwrap_err();
            assert!(matches!(err, GateError::MalformedPolicy(_)), "{err:?}");
        }
    }

    /// A software policy that has a real signer, exactly one compatible
    /// provider, and an in-range freshness bound is usable by the gate.
    #[test]
    fn semantic_policy_validation_accepts_a_usable_software_policy() {
        let signer = signing_key().verifying_key().to_bytes();
        for freshness_seconds in [30, 3_600] {
            let policy = SealingPolicy {
                freshness_seconds,
                ..sealing_policy(signer)
            };
            assert!(super::validate_sealing_policy(&policy).is_ok());
        }
    }

    /// The public wire type rejects fields that this control plane does not
    /// understand, before private semantic validation is reached.
    #[test]
    fn sealing_policy_serde_rejects_unknown_public_fields() {
        let signer = signing_key().verifying_key().to_bytes();
        let mut policy = serde_json::to_value(sealing_policy(signer)).unwrap();
        policy["unexpected"] = serde_json::Value::Bool(true);
        assert!(serde_json::from_value::<SealingPolicy>(policy).is_err());

        let mut policy = serde_json::to_value(sealing_policy(signer)).unwrap();
        policy["trust_anchor"]["unexpected"] = serde_json::Value::Bool(true);
        assert!(serde_json::from_value::<SealingPolicy>(policy).is_err());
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

    /// A real rejection is a denial, and it always carries a reason.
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

    fn request_with_nonce(byte: u8) -> EvidenceRequest {
        EvidenceRequest {
            workspace_id: "ws_test".to_owned(),
            measurement: Measurement([1u8; 32]),
            nonce: Nonce::new(vec![byte; 32]).unwrap(),
        }
    }

    fn software_identity_hash(signer: [u8; 32]) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"ne-cp-attestation-identity-v1/software\0");
        hash.update(signer);
        hash.finalize().into()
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
        let mut intermediate_params =
            CertificateParams::new(vec!["ne-test-ask".to_owned()]).unwrap();
        intermediate_params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let intermediate = intermediate_params
            .signed_by(&intermediate_key, &root, &root_key)
            .unwrap();

        let vcek_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let vcek_params = CertificateParams::new(vec!["ne-test-vcek".to_owned()]).unwrap();
        let vcek = vcek_params
            .signed_by(&vcek_key, &intermediate, &intermediate_key)
            .unwrap();
        let vcek_signing_key = P384SigningKey::from_pkcs8_der(&vcek_key.serialize_der()).unwrap();

        SyntheticSnpChain {
            vcek_signing_key,
            vcek_chain: [vcek.der().as_ref(), intermediate.der().as_ref()].concat(),
            ark_der,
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
        let signature_start = ne_attestation::snp_report::SIGNED_LEN;
        report[signature_start..].copy_from_slice(&amd_signature);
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

    fn direct_snp_evidence(
        chain: &SyntheticSnpChain,
        nonce: Nonce,
        chip_id: [u8; 64],
        report_id: [u8; 32],
        issued_at: i64,
    ) -> Evidence {
        let request = EvidenceRequest {
            workspace_id: "ws_test".to_owned(),
            measurement: Measurement([1u8; 32]),
            nonce: nonce.clone(),
        };
        let report_data =
            ne_attestation::canonical_report_data(ProviderType::SevSnp, &request, issued_at);
        let mut report = vec![0u8; ne_attestation::snp_report::REPORT_SIZE];
        let report_hash: [u8; 64] = sha2::Sha512::digest(&report_data).into();
        report[0x50..0x90].copy_from_slice(&report_hash);
        report[0x140..0x160].copy_from_slice(&report_id);
        report[0x1A0..0x1E0].copy_from_slice(&chip_id);
        sign_snp_report(&mut report, &chain.vcek_signing_key);
        Evidence {
            provider_type: ProviderType::SevSnp,
            workspace_id: request.workspace_id,
            measurement: request.measurement,
            nonce: nonce.as_bytes().to_vec(),
            issued_at,
            report_data,
            proof: Proof::SevSnp {
                report,
                vcek_cert_chain: chain.vcek_chain.clone(),
            },
        }
    }

    fn direct_snp_identity_hash(chip_id: [u8; 64], report_id: [u8; 32]) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"ne-cp-attestation-identity-v1/sev-snp\0");
        hash.update(chip_id);
        hash.update(report_id);
        hash.finalize().into()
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
        let size = u16::try_from(public.len()).unwrap();
        [size.to_be_bytes().as_slice(), public.as_slice()].concat()
    }

    fn azure_snp_evidence(
        chain: &SyntheticSnpChain,
        ak_private: rsa::RsaPrivateKey,
        nonce: Nonce,
        chip_id: [u8; 64],
        report_id: [u8; 32],
        issued_at: i64,
    ) -> Evidence {
        use base64::Engine as _;

        let ak_public = ak_private.to_public_key();
        let modulus: [u8; 256] = ak_public.n().to_bytes_be().try_into().unwrap();
        let var_data = format!(
            r#"{{"keys":[{{"kid":"HCLAkPub","kty":"RSA","e":"AQAB","n":"{}"}}]}}"#,
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(modulus),
        )
        .into_bytes();
        let request = EvidenceRequest {
            workspace_id: "ws_test".to_owned(),
            measurement: Measurement([1u8; 32]),
            nonce: nonce.clone(),
        };
        let report_data =
            ne_attestation::canonical_report_data(ProviderType::SevSnp, &request, issued_at);
        let mut report = vec![0u8; ne_attestation::snp_report::REPORT_SIZE];
        report[0x50..0x70].copy_from_slice(&Sha256::digest(&var_data));
        report[0x140..0x160].copy_from_slice(&report_id);
        report[0x1A0..0x1E0].copy_from_slice(&chip_id);
        sign_snp_report(&mut report, &chain.vcek_signing_key);
        let quote_msg = synthetic_tpm_quote(&Sha256::digest(&report_data));
        let signature = rsa::pkcs1v15::SigningKey::<Sha256>::new(ak_private)
            .sign_with_rng(&mut rand::thread_rng(), &quote_msg)
            .to_bytes()
            .to_vec();
        Evidence {
            provider_type: ProviderType::SevSnp,
            workspace_id: request.workspace_id,
            measurement: request.measurement,
            nonce: nonce.as_bytes().to_vec(),
            issued_at,
            report_data,
            proof: Proof::SevSnpAzure {
                report,
                vcek_cert_chain: chain.vcek_chain.clone(),
                var_data,
                ak_pub_tpm2b: synthetic_tpm2b_public(&modulus),
                quote_msg,
                quote_sig: signature,
            },
        }
    }

    fn azure_snp_identity_hash(
        chip_id: [u8; 64],
        report_id: [u8; 32],
        ak_private: &rsa::RsaPrivateKey,
    ) -> [u8; 32] {
        let modulus = ak_private.to_public_key().n().to_bytes_be();
        let mut hash = Sha256::new();
        hash.update(b"ne-cp-attestation-identity-v1/sev-snp-azure\0");
        hash.update(chip_id);
        hash.update(report_id);
        hash.update(modulus);
        hash.finalize().into()
    }

    fn lower_hex(bytes: &[u8]) -> String {
        let mut encoded = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            write!(&mut encoded, "{byte:02x}").unwrap();
        }
        encoded
    }

    /// The same public SNP policy validates both hardware proof forms; the
    /// verified proof variant, not policy syntax, selects the private kind.
    #[test]
    fn semantic_policy_validation_accepts_the_shared_snp_policy() {
        let chain = synthetic_snp_chain();
        assert!(super::validate_sealing_policy(&snp_policy(&chain)).is_ok());
    }

    #[test]
    fn semantic_policy_validation_rejects_an_unusable_snp_anchor() {
        let policy = SealingPolicy {
            accept_provider_types: vec![ProviderType::SevSnp],
            freshness_seconds: 300,
            trust_anchor: SealingTrustAnchor::SevSnp {
                amd_product_root_der: vec![0u8; 4],
                expected_host_cvm_meas: Some(vec![0u8; 47]),
                min_tcb: 0,
                guest_policy: 0,
            },
            expected_measurement: None,
        };
        let err = super::validate_sealing_policy(&policy).unwrap_err();
        assert!(matches!(err, GateError::MalformedPolicy(_)), "{err:?}");
    }

    /// The public policy vocabulary intentionally shares `SevSnp` for the
    /// direct report and Azure vTPM proof forms. The private identity kind is
    /// selected only after the authoritative verifier accepted one proof form.
    #[test]
    fn policy_vocabulary_shares_the_snp_anchor_for_direct_and_azure_evidence() {
        let direct_snp_provider = ProviderType::SevSnp;
        let azure_vtpm_provider = ProviderType::SevSnp;
        assert_eq!(direct_snp_provider, azure_vtpm_provider);

        let anchor = SealingTrustAnchor::SevSnp {
            amd_product_root_der: vec![0u8; 4],
            expected_host_cvm_meas: None,
            min_tcb: 0,
            guest_policy: 0,
        };
        assert!(matches!(anchor, SealingTrustAnchor::SevSnp { .. }));
    }

    /// A software identity derives from the verified signer only. Different
    /// evidence from the same signer must keep the runner binding stable.
    #[test]
    fn verified_software_evidence_derives_a_stable_signer_identity() {
        let key = signing_key();
        let signer = key.verifying_key().to_bytes();
        let policy = sealing_policy(signer);
        let request_one = request_with_nonce(10);
        let request_two = request_with_nonce(11);
        let evidence_one = SoftwareProvider::new(key.clone())
            .generate(&request_one, ISSUED_AT)
            .unwrap();
        let evidence_two = SoftwareProvider::new(key)
            .generate(&request_two, ISSUED_AT + 1)
            .unwrap();

        let one =
            verify_runner_evidence(&policy, &evidence_one, &request_one.nonce, ISSUED_AT).unwrap();
        let two = verify_runner_evidence(&policy, &evidence_two, &request_two.nonce, ISSUED_AT + 1)
            .unwrap();

        assert_eq!(one.kind(), IdentityKind::SoftwareSigner);
        assert_eq!(one.sha256(), &software_identity_hash(signer));
        assert_eq!(one, two);
    }

    /// A distinct trusted signer must not inherit another runner's identity.
    #[test]
    fn verified_software_evidence_from_a_different_signer_has_a_different_identity() {
        let first = signing_key();
        let second = SigningKey::from_bytes(&[8u8; 32]);
        let first_policy = sealing_policy(first.verifying_key().to_bytes());
        let second_policy = sealing_policy(second.verifying_key().to_bytes());
        let first_request = request_with_nonce(12);
        let second_request = request_with_nonce(13);
        let first_evidence = SoftwareProvider::new(first)
            .generate(&first_request, ISSUED_AT)
            .unwrap();
        let second_evidence = SoftwareProvider::new(second)
            .generate(&second_request, ISSUED_AT)
            .unwrap();

        let first_identity = verify_runner_evidence(
            &first_policy,
            &first_evidence,
            &first_request.nonce,
            ISSUED_AT,
        )
        .unwrap();
        let second_identity = verify_runner_evidence(
            &second_policy,
            &second_evidence,
            &second_request.nonce,
            ISSUED_AT,
        )
        .unwrap();

        assert_ne!(first_identity, second_identity);
    }

    /// Evidence that fails verification produces an error, never an identity
    /// that a caller could bind to a runner.
    #[test]
    fn invalid_evidence_cannot_produce_a_verified_identity() {
        let key = signing_key();
        let request = request_with_nonce(14);
        let mut evidence = SoftwareProvider::new(key.clone())
            .generate(&request, ISSUED_AT)
            .unwrap();
        let Proof::Software { signature, .. } = &mut evidence.proof else {
            panic!("software provider must produce software evidence");
        };
        signature[0] ^= 1;

        let err = verify_runner_evidence(
            &sealing_policy(key.verifying_key().to_bytes()),
            &evidence,
            &request.nonce,
            ISSUED_AT,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            GateError::Denied(super::FailReason::BadSignature)
        ));
    }

    /// A signed direct SNP report mutation must be rejected before its report
    /// identity can be exposed to an enrollment caller.
    #[test]
    fn invalid_direct_snp_evidence_cannot_produce_a_verified_identity() {
        let chain = synthetic_snp_chain();
        let policy = snp_policy(&chain);
        let nonce = Nonce::new(vec![31; 32]).unwrap();
        let mut evidence =
            direct_snp_evidence(&chain, nonce.clone(), [0x61; 64], [0x62; 32], ISSUED_AT);
        let Proof::SevSnp { report, .. } = &mut evidence.proof else {
            panic!("direct helper must produce direct SNP evidence");
        };
        report[0x140] ^= 1;

        let err = verify_runner_evidence(&policy, &evidence, &nonce, ISSUED_AT).unwrap_err();
        assert!(matches!(
            err,
            GateError::Denied(super::FailReason::BadSignature)
        ));
    }

    /// A failed Azure vTPM quote authentication must be rejected before its AK
    /// modulus can contribute to an identity.
    #[test]
    fn invalid_azure_snp_evidence_cannot_produce_a_verified_identity() {
        let chain = synthetic_snp_chain();
        let policy = snp_policy(&chain);
        let nonce = Nonce::new(vec![32; 32]).unwrap();
        let mut rng = rand::thread_rng();
        let ak_private = rsa::RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let mut evidence = azure_snp_evidence(
            &chain,
            ak_private,
            nonce.clone(),
            [0x71; 64],
            [0x72; 32],
            ISSUED_AT,
        );
        let Proof::SevSnpAzure { quote_sig, .. } = &mut evidence.proof else {
            panic!("Azure helper must produce Azure SNP evidence");
        };
        quote_sig[0] ^= 1;

        let err = verify_runner_evidence(&policy, &evidence, &nonce, ISSUED_AT).unwrap_err();
        assert!(matches!(
            err,
            GateError::Denied(super::FailReason::TpmQuoteInvalid)
        ));
    }

    /// The debug form supports operational correlation without revealing the
    /// complete enrolled identity hash.
    #[test]
    fn verified_identity_debug_redacts_the_complete_hash() {
        let key = signing_key();
        let policy = sealing_policy(key.verifying_key().to_bytes());
        let request = request_with_nonce(33);
        let evidence = SoftwareProvider::new(key)
            .generate(&request, ISSUED_AT)
            .unwrap();
        let identity =
            verify_runner_evidence(&policy, &evidence, &request.nonce, ISSUED_AT).unwrap();

        let rendered = format!("{identity:?}");
        let prefix = lower_hex(&identity.sha256()[..4]);
        let complete = lower_hex(identity.sha256());
        assert!(rendered.contains("SoftwareSigner"), "{rendered}");
        assert!(rendered.contains(&prefix), "{rendered}");
        assert!(!rendered.contains(&complete), "{rendered}");
    }

    /// The direct SNP runner identity includes signed `CHIP_ID` and `REPORT_ID`,
    /// not mutable envelope fields such as the request nonce.
    #[test]
    fn verified_direct_snp_evidence_derives_a_stable_report_identity() {
        let chain = synthetic_snp_chain();
        let policy = snp_policy(&chain);
        let chip_id = [0x41; 64];
        let report_id = [0x42; 32];
        let first_nonce = Nonce::new(vec![21; 32]).unwrap();
        let second_nonce = Nonce::new(vec![22; 32]).unwrap();
        let changed_report_id = [0x43; 32];
        let first = direct_snp_evidence(&chain, first_nonce.clone(), chip_id, report_id, ISSUED_AT);
        let second = direct_snp_evidence(
            &chain,
            second_nonce.clone(),
            chip_id,
            report_id,
            ISSUED_AT + 1,
        );
        let changed = direct_snp_evidence(
            &chain,
            Nonce::new(vec![23; 32]).unwrap(),
            chip_id,
            changed_report_id,
            ISSUED_AT + 2,
        );

        let first_identity =
            verify_runner_evidence(&policy, &first, &first_nonce, ISSUED_AT).unwrap();
        let second_identity =
            verify_runner_evidence(&policy, &second, &second_nonce, ISSUED_AT + 1).unwrap();
        let changed_identity = verify_runner_evidence(
            &policy,
            &changed,
            &Nonce::new(vec![23; 32]).unwrap(),
            ISSUED_AT + 2,
        )
        .unwrap();

        assert_eq!(first_identity.kind(), IdentityKind::SevSnpReport);
        assert_eq!(
            first_identity.sha256(),
            &direct_snp_identity_hash(chip_id, report_id)
        );
        assert_eq!(first_identity, second_identity);
        assert_ne!(first_identity, changed_identity);
    }

    /// Azure runner identity carries the authenticated canonical 256-byte AK
    /// modulus in addition to the signed SNP `CHIP_ID` and `REPORT_ID`.
    #[test]
    fn verified_azure_snp_evidence_derives_a_stable_vtpm_identity() {
        let chain = synthetic_snp_chain();
        let policy = snp_policy(&chain);
        let mut rng = rand::thread_rng();
        let ak_private = rsa::RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let chip_id = [0x51; 64];
        let report_id = [0x52; 32];
        let first_nonce = Nonce::new(vec![24; 32]).unwrap();
        let second_nonce = Nonce::new(vec![25; 32]).unwrap();
        let first = azure_snp_evidence(
            &chain,
            ak_private.clone(),
            first_nonce.clone(),
            chip_id,
            report_id,
            ISSUED_AT,
        );
        let second = azure_snp_evidence(
            &chain,
            ak_private.clone(),
            second_nonce.clone(),
            chip_id,
            report_id,
            ISSUED_AT + 1,
        );
        let changed = azure_snp_evidence(
            &chain,
            ak_private.clone(),
            Nonce::new(vec![26; 32]).unwrap(),
            chip_id,
            [0x53; 32],
            ISSUED_AT + 2,
        );

        let first_identity =
            verify_runner_evidence(&policy, &first, &first_nonce, ISSUED_AT).unwrap();
        let second_identity =
            verify_runner_evidence(&policy, &second, &second_nonce, ISSUED_AT + 1).unwrap();
        let changed_identity = verify_runner_evidence(
            &policy,
            &changed,
            &Nonce::new(vec![26; 32]).unwrap(),
            ISSUED_AT + 2,
        )
        .unwrap();

        assert_eq!(first_identity.kind(), IdentityKind::AzureSevSnpVtpm);
        assert_eq!(
            first_identity.sha256(),
            &azure_snp_identity_hash(chip_id, report_id, &ak_private)
        );
        assert_eq!(first_identity, second_identity);
        assert_ne!(first_identity, changed_identity);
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
    /// freshness parameter, so it is worth pinning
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
