//! Control plane API surface.
//!
//! Hosts the REST and gRPC endpoints that runners, SDK clients, and the
//! operator dashboard talk to (ARCH §18.1). The two load-bearing paths are the
//! runner job poll (ARCH §18.2 — pull-based, so runners can sit behind NAT)
//! and the sealed-snapshot key release, which delegates its decision to
//! `cp-attestation` and its key handling to `cp-kms`.
//!
//! The binary entry point lands with the first endpoint. This crate is
//! currently a library so the workspace builds and the lint gates run.
//!
//! Not yet implemented.
