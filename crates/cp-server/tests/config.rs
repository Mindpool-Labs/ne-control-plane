//! Parser and configuration conversion regression tests.
#![allow(clippy::unwrap_used)]

use std::{path::PathBuf, time::Duration};

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use clap::Parser;
use cp_server::{Cli, Readiness, probe_router};
use http_body_util::BodyExt as _;
use tower::ServiceExt as _;

fn full_test_cli() -> Cli {
    Cli::try_parse_from([
        "cp-server",
        "serve",
        "--confirm-no-v1-control-plane-seals",
        "--database-url-file",
        "/db",
        "--transit-token-file",
        "/transit-token",
        "--transit-url",
        "https://transit.example.test",
        "--transit-mount",
        "transit",
        "--transit-key",
        "control-plane",
        "--tls-cert-file",
        "/tls-cert",
        "--tls-key-file",
        "/tls-key",
        "--runner-ca-file",
        "/runner-ca",
    ])
    .unwrap()
}

fn full_test_cli_with(additional_arguments: &[&str]) -> Cli {
    let mut arguments = vec![
        "cp-server",
        "serve",
        "--confirm-no-v1-control-plane-seals",
        "--database-url-file",
        "/db",
        "--transit-token-file",
        "/transit-token",
        "--transit-url",
        "https://transit.example.test",
        "--transit-mount",
        "transit",
        "--transit-key",
        "control-plane",
        "--tls-cert-file",
        "/tls-cert",
        "--tls-key-file",
        "/tls-key",
        "--runner-ca-file",
        "/runner-ca",
    ];
    arguments.extend_from_slice(additional_arguments);
    Cli::try_parse_from(arguments).unwrap()
}

#[test]
fn production_requires_every_secret_path() {
    let err = Cli::try_parse_from([
        "cp-server",
        "serve",
        "--confirm-no-v1-control-plane-seals",
        "--database-url-file",
        "/db",
    ])
    .unwrap()
    .into_serve_config()
    .unwrap_err();
    assert!(err.to_string().contains("required"));
}

/// Local administrative commands must have an explicit, non-listening CLI
/// surface before their durable effects are implemented.
#[test]
fn enrollment_and_lifecycle_commands_parse_with_their_required_identifiers() {
    for arguments in [
        [
            "cp-server",
            "tenant",
            "create",
            "--database-url-file",
            "/db",
            "--tenant-id",
            "tenant-1",
        ]
        .as_slice(),
        [
            "cp-server",
            "tenant",
            "disable",
            "--database-url-file",
            "/db",
            "--tenant-id",
            "tenant-1",
        ]
        .as_slice(),
        [
            "cp-server",
            "runner",
            "attestation",
            "bind",
            "--admin-database-url-file",
            "/admin-db",
            "--tenant-id",
            "tenant-1",
            "--runner-id",
            "runner-1",
            "--certificate-file",
            "/certificate.pem",
            "--runner-ca-file",
            "/runner-ca.pem",
            "--policy-file",
            "/policy.json",
            "--evidence-file",
            "/evidence.json",
            "--nonce-file",
            "/nonce",
        ]
        .as_slice(),
        [
            "cp-server",
            "runner",
            "enroll",
            "--database-url-file",
            "/db",
            "--tenant-id",
            "tenant-1",
            "--runner-id",
            "runner-1",
            "--certificate-file",
            "/certificate.pem",
            "--runner-ca-file",
            "/runner-ca.pem",
            "--policy-file",
            "/policy.json",
            "--evidence-file",
            "/evidence.json",
            "--nonce-file",
            "/nonce",
        ]
        .as_slice(),
        [
            "cp-server",
            "runner",
            "suspend",
            "--database-url-file",
            "/db",
            "--runner-id",
            "runner-1",
        ]
        .as_slice(),
        [
            "cp-server",
            "runner",
            "revoke",
            "--database-url-file",
            "/db",
            "--runner-id",
            "runner-1",
        ]
        .as_slice(),
        [
            "cp-server",
            "certificate",
            "rotate",
            "--database-url-file",
            "/db",
            "--tenant-id",
            "tenant-1",
            "--runner-id",
            "runner-1",
            "--certificate-file",
            "/certificate.pem",
            "--runner-ca-file",
            "/runner-ca.pem",
        ]
        .as_slice(),
        [
            "cp-server",
            "certificate",
            "revoke",
            "--database-url-file",
            "/db",
            "--certificate-file",
            "/certificate.pem",
        ]
        .as_slice(),
        [
            "cp-server",
            "binding",
            "revoke",
            "--database-url-file",
            "/db",
            "--tenant-id",
            "tenant-1",
            "--runner-id",
            "runner-1",
            "--policy-file",
            "/policy.json",
            "--provider",
            "software",
            "--identity-sha256",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ]
        .as_slice(),
        [
            "cp-server",
            "grant",
            "create",
            "--database-url-file",
            "/db",
            "--grant-id",
            "grant-1",
            "--tenant-id",
            "tenant-1",
            "--runner-id",
            "runner-1",
            "--snapshot-id",
            "snapshot-1",
            "--destination-workspace-id",
            "workspace-1",
            "--not-before",
            "10",
            "--expires-at",
            "20",
        ]
        .as_slice(),
        [
            "cp-server",
            "grant",
            "revoke",
            "--database-url-file",
            "/db",
            "--grant-id",
            "grant-1",
        ]
        .as_slice(),
    ] {
        assert!(Cli::try_parse_from(arguments).is_ok(), "{arguments:?}");
    }
}

#[test]
fn migrate_and_lifecycle_use_only_the_administrative_database_url_file() {
    assert!(
        Cli::try_parse_from(["cp-server", "migrate", "--database-url-file", "/serve-db",])
            .unwrap()
            .into_migrate_config()
            .is_err()
    );
    assert!(
        Cli::try_parse_from([
            "cp-server",
            "migrate",
            "--admin-database-url-file",
            "/admin-db",
        ])
        .unwrap()
        .into_migrate_config()
        .is_ok()
    );
    assert!(
        Cli::try_parse_from([
            "cp-server",
            "tenant",
            "create",
            "--database-url-file",
            "/serve-db",
            "--tenant-id",
            "tenant-1",
        ])
        .unwrap()
        .into_admin_config()
        .is_err()
    );
    assert!(
        Cli::try_parse_from([
            "cp-server",
            "tenant",
            "create",
            "--admin-database-url-file",
            "/admin-db",
            "--tenant-id",
            "tenant-1",
        ])
        .unwrap()
        .into_admin_config()
        .is_ok()
    );
}

/// The breaking v1 migration must be acknowledged explicitly before a
/// production server can start.
#[test]
fn production_requires_the_no_v1_seal_confirmation() {
    let error = Cli::try_parse_from([
        "cp-server",
        "serve",
        "--database-url-file",
        "/db",
        "--transit-token-file",
        "/transit-token",
        "--transit-url",
        "https://transit.example.test",
        "--transit-mount",
        "transit",
        "--transit-key",
        "control-plane",
        "--tls-cert-file",
        "/tls-cert",
        "--tls-key-file",
        "/tls-key",
        "--runner-ca-file",
        "/runner-ca",
    ])
    .unwrap()
    .into_serve_config()
    .unwrap_err();
    assert_eq!(
        error.to_string(),
        "production requires --confirm-no-v1-control-plane-seals"
    );
}

/// Development removes production dependencies, but never removes its local
/// bearer credential or loopback-only network boundary.
#[test]
fn development_requires_a_bearer_file_and_loopback_listeners() {
    let missing_token = Cli::try_parse_from(["cp-server", "--development", "serve"])
        .unwrap()
        .into_serve_config()
        .unwrap_err();
    assert_eq!(
        missing_token.to_string(),
        "development requires --development-bearer-token-file"
    );

    let non_loopback = Cli::try_parse_from([
        "cp-server",
        "--development",
        "serve",
        "--development-bearer-token-file",
        "/token",
        "--api-bind",
        "0.0.0.0:8443",
    ])
    .unwrap()
    .into_serve_config()
    .unwrap_err();
    assert_eq!(
        non_loopback.to_string(),
        "development listeners must use loopback addresses"
    );
}

#[test]
fn development_bearer_removes_one_final_line_ending_and_rejects_malformed_values() {
    let directory = tempfile::TempDir::new().unwrap();
    let valid = directory.path().join("valid-token");
    let malformed = directory.path().join("malformed-token");
    std::fs::write(&valid, "development-token-long-enough\r\n").unwrap();
    std::fs::write(&malformed, "development-token-long-enough\n\n").unwrap();

    let valid_config = Cli::try_parse_from([
        "cp-server",
        "--development",
        "serve",
        "--development-bearer-token-file",
        valid.to_str().unwrap(),
    ])
    .unwrap()
    .into_serve_config()
    .unwrap();
    assert!(valid_config.development_bearer_token().is_ok());

    let error = Cli::try_parse_from([
        "cp-server",
        "--development",
        "serve",
        "--development-bearer-token-file",
        malformed.to_str().unwrap(),
    ])
    .unwrap()
    .into_serve_config()
    .unwrap_err();
    assert_eq!(error.to_string(), "development bearer token was invalid");
}

#[test]
fn listener_defaults_are_separate() {
    let cfg = full_test_cli().into_serve_config().unwrap();
    assert_eq!(cfg.api_bind, "0.0.0.0:8443".parse().unwrap());
    assert_eq!(cfg.probe_bind, "127.0.0.1:8081".parse().unwrap());
    assert!(cfg.transit_config().unwrap().ca_cert_file.is_none());
}

/// Detects a server CLI that drops or exposes the optional custom Transit CA.
#[test]
fn custom_transit_ca_path_propagates_and_is_redacted() {
    let ca_path = "/custom-transit-ca.pem";
    let cli = Cli::try_parse_from([
        "cp-server",
        "serve",
        "--confirm-no-v1-control-plane-seals",
        "--database-url-file",
        "/db",
        "--transit-token-file",
        "/transit-token",
        "--transit-ca-cert-file",
        ca_path,
        "--transit-url",
        "https://transit.example.test",
        "--transit-mount",
        "transit",
        "--transit-key",
        "control-plane",
        "--tls-cert-file",
        "/tls-cert",
        "--tls-key-file",
        "/tls-key",
        "--runner-ca-file",
        "/runner-ca",
    ])
    .unwrap();
    let cfg = cli.into_serve_config().unwrap();
    let transit = cfg.transit_config().unwrap();

    assert_eq!(transit.ca_cert_file, Some(PathBuf::from(ca_path)));
    assert!(!format!("{cfg:?}").contains(ca_path));
}

/// Detects configuration errors that disclose a custom Transit CA path.
#[test]
fn custom_transit_ca_path_is_redacted_from_validation_errors() {
    let ca_path = "/custom-transit-ca.pem";
    let err = Cli::try_parse_from([
        "cp-server",
        "serve",
        "--confirm-no-v1-control-plane-seals",
        "--database-url-file",
        "/db",
        "--transit-token-file",
        "/transit-token",
        "--transit-ca-cert-file",
        ca_path,
        "--transit-url",
        "http://127.0.0.1:8200",
        "--transit-mount",
        "transit",
        "--transit-key",
        "control-plane",
        "--tls-cert-file",
        "/tls-cert",
        "--tls-key-file",
        "/tls-key",
        "--runner-ca-file",
        "/runner-ca",
    ])
    .unwrap()
    .into_serve_config()
    .unwrap_err();

    assert!(!err.to_string().contains(ca_path));
}

#[test]
fn production_rejects_http_transit() {
    let err = Cli::try_parse_from([
        "cp-server",
        "serve",
        "--confirm-no-v1-control-plane-seals",
        "--database-url-file",
        "/db",
        "--transit-token-file",
        "/transit-token",
        "--transit-url",
        "http://127.0.0.1:8200",
        "--transit-mount",
        "transit",
        "--transit-key",
        "control-plane",
        "--tls-cert-file",
        "/tls-cert",
        "--tls-key-file",
        "/tls-key",
        "--runner-ca-file",
        "/runner-ca",
    ])
    .unwrap()
    .into_serve_config()
    .unwrap_err();
    assert!(err.to_string().contains("HTTPS"));
}

#[test]
fn development_uses_no_transit_configuration() {
    let directory = tempfile::TempDir::new().unwrap();
    let token_file = directory.path().join("development-token");
    std::fs::write(&token_file, "development-token-long-enough\n").unwrap();
    let cfg = Cli::try_parse_from([
        "cp-server",
        "--development",
        "serve",
        "--development-bearer-token-file",
        token_file.to_str().unwrap(),
    ])
    .unwrap()
    .into_serve_config()
    .unwrap();
    assert!(cfg.is_development());
    assert!(cfg.transit_config().is_err());
}

#[test]
fn serve_defaults_match_operational_limits() {
    let cfg = full_test_cli().into_serve_config().unwrap();
    assert_eq!(cfg.request_timeout, Duration::from_secs(15));
    assert_eq!(cfg.transit_timeout, Duration::from_secs(5));
    assert_eq!(cfg.database_acquire_timeout, Duration::from_secs(2));
    assert_eq!(cfg.database_pool_max, 16);
    assert_eq!(cfg.concurrency_limit, 256);
    assert_eq!(cfg.connection_limit, 1024);
    assert_eq!(cfg.shutdown_drain_timeout, Duration::from_secs(30));
    assert_eq!(cfg.readiness_interval, Duration::from_secs(30));
}

#[test]
fn zero_operational_limits_are_rejected() {
    for (arguments, expected_error) in [
        (
            ["--connection-limit", "0"].as_slice(),
            "connection limit must be greater than zero",
        ),
        (
            ["--concurrency-limit", "0"].as_slice(),
            "concurrency limit must be greater than zero",
        ),
        (
            ["--request-timeout-seconds", "0"].as_slice(),
            "request timeout must be greater than zero",
        ),
    ] {
        let error = full_test_cli_with(arguments)
            .into_serve_config()
            .unwrap_err();
        assert_eq!(error.to_string(), expected_error);
    }
}

#[tokio::test]
async fn aggregate_probes_return_only_their_required_status() {
    let readiness = Readiness::default();
    let router = probe_router(readiness.clone());

    let health = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);
    assert_eq!(
        health
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        b"{\"status\":\"alive\"}"
    );

    let not_ready = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(not_ready.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        not_ready
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        b"{\"status\":\"not_ready\"}"
    );

    readiness.set_postgres_ready(true);
    readiness.set_transit_ready(true);
    let ready = router
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ready.status(), StatusCode::OK);
    assert_eq!(
        ready
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        b"{\"status\":\"ready\"}"
    );
}
