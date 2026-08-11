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
//! its verifier is called verbatim. This crate contributes policy selection,
//! freshness enforcement, tenant binding, and the release decision — not
//! signature or certificate-chain checking.
//!
//! Not yet implemented.
