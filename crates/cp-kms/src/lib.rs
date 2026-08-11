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
//! Not yet implemented.
