//! Parser and configuration conversion regression tests.
#![allow(clippy::unwrap_used)]

use std::{path::PathBuf, time::Duration};

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use clap::Parser;
use cp_server::{Cli, Readiness, TransitMode, probe_router};
use http_body_util::BodyExt as _;
use tower::ServiceExt as _;

fn full_test_cli() -> Cli {
    Cli::try_parse_from([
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
}

fn full_test_cli_with(additional_arguments: &[&str]) -> Cli {
    let mut arguments = vec![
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
    ];
    arguments.extend_from_slice(additional_arguments);
    Cli::try_parse_from(arguments).unwrap()
}

#[test]
fn production_requires_every_secret_path() {
    let err =
        Cli::try_parse_from(["cp-server", "serve", "--database-url-file", "/db"]).unwrap_err();
    assert!(err.to_string().contains("tls"));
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
fn development_allows_only_loopback_http_transit() {
    let cfg = Cli::try_parse_from([
        "cp-server",
        "--development",
        "serve",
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
    .unwrap();
    assert_eq!(cfg.transit_mode, TransitMode::DevelopmentLoopbackHttp);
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
