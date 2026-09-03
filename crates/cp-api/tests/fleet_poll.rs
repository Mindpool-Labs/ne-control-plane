//! End-to-end fleet-poll route tests.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::Extension;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::IntoResponse as _;
use cp_api::auth::{AuthMode, BearerToken, ClientPrincipal};
use cp_api::fleet::FleetPollObservation;
use cp_api::replay::InMemoryNonceStore;
use cp_api::state::AppState;
use cp_kms::SoftwareKmsBackend;
use cp_runner_svc::{
    FleetPollEffects, FleetPollStore, FleetPollSuccess, FleetService, FleetStoreError,
    FleetStoreOutcome, FleetStoreRejection, MaintenanceLimits, MaintenanceResult,
};
use http_body_util::BodyExt as _;
use ne_protocol::fleet::{FleetPollResponse, FleetReplayStatus};
use serde_json::{Value, json};
use tower::ServiceExt as _;
use zeroize::Zeroizing;

fn production_app() -> axum::Router {
    cp_api::router(AppState::new(
        Arc::new(SoftwareKmsBackend::new(Zeroizing::new([42u8; 32]))),
        Arc::new(InMemoryNonceStore::new()),
        AuthMode::MutualTls,
        Arc::new(|| 1_700_000_010),
    ))
}

const TOKEN: &str = "fleet-test-bearer-token-long-enough";

fn valid_poll() -> Value {
    json!({
        "protocol": { "min_version": 1, "max_version": 1 },
        "process_instance_id": "550e8400-e29b-41d4-a716-446655440000",
        "session": null,
        "request_id": "550e8400-e29b-41d4-a716-446655440001",
        "sequence": 1,
        "capacity": {
            "revision": 1,
            "configured_workspace_ceiling": 1,
            "registered_workspaces": 0,
            "resident_workspaces": 0,
            "runnable_workspaces": 0,
            "allocated_cpu_millicores": 0,
            "allocated_memory_bytes": 0,
            "warm_pool_reserved_slots": 0,
            "profiles": [],
            "operations": []
        },
        "supported_contracts": [],
        "renewals": [],
        "releases": [],
        "terminal_reports": []
    })
}

fn accepted_response(replay_status: FleetReplayStatus) -> FleetPollResponse {
    serde_json::from_value(json!({
        "protocol_version": 1,
        "session": {
            "session_id": "550e8400-e29b-41d4-a716-446655440002",
            "generation": 1
        },
        "request_id": "550e8400-e29b-41d4-a716-446655440001",
        "accepted_sequence": 1,
        "server_time_unix_ms": 1_700_000_010_000_i64,
        "poll_after_ms": 5_000,
        "replay_status": replay_status,
        "leases": []
    }))
    .unwrap()
}

#[derive(Debug)]
struct LifecycleStore {
    active: Arc<AtomicBool>,
    outcome: FleetStoreOutcome,
}

#[async_trait::async_trait]
impl FleetPollStore for LifecycleStore {
    async fn poll(
        &self,
        principal: cp_runner_svc::FleetPrincipal,
        _request: &cp_runner_svc::ValidatedFleetPoll,
    ) -> Result<FleetStoreOutcome, FleetStoreError> {
        if principal.certificate_sha256() != [7; 32] || !self.active.load(Ordering::SeqCst) {
            return Ok(FleetStoreOutcome::Rejected(
                FleetStoreRejection::LifecycleDenied,
            ));
        }
        Ok(self.outcome.clone())
    }

    async fn maintain(
        &self,
        _limits: MaintenanceLimits,
    ) -> Result<MaintenanceResult, FleetStoreError> {
        Err(FleetStoreError::Unavailable)
    }
}

#[derive(Debug)]
struct InternalFailureStore;

#[async_trait::async_trait]
impl FleetPollStore for InternalFailureStore {
    async fn poll(
        &self,
        _principal: cp_runner_svc::FleetPrincipal,
        _request: &cp_runner_svc::ValidatedFleetPoll,
    ) -> Result<FleetStoreOutcome, FleetStoreError> {
        Err(FleetStoreError::Internal)
    }

    async fn maintain(
        &self,
        _limits: MaintenanceLimits,
    ) -> Result<MaintenanceResult, FleetStoreError> {
        Err(FleetStoreError::Internal)
    }
}

fn app_with_store(store: Arc<dyn FleetPollStore>, auth: AuthMode) -> axum::Router {
    cp_api::router(AppState::with_authorizer_and_fleet(
        Arc::new(SoftwareKmsBackend::new(Zeroizing::new([42u8; 32]))),
        Arc::new(InMemoryNonceStore::new()),
        auth,
        Arc::new(cp_api::authorization::InMemoryDevelopmentAuthorizer::new()),
        Arc::new(FleetService::new(store)),
        Arc::new(|| 1_700_000_010),
    ))
}

fn fleet_post(body: impl Into<Body>) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/v1/fleet/poll")
        .body(body.into())
        .unwrap()
}

async fn send(
    app: axum::Router,
    request: Request<Body>,
) -> (StatusCode, Value, axum::http::HeaderMap) {
    let response = app.oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body = serde_json::from_slice(&bytes).unwrap();
    (status, body, headers)
}

/// This catches removal or omission of the fleet-poll route: malformed fleet
/// JSON must reach its stable body parser rather than return the router's 404.
#[tokio::test]
async fn malformed_fleet_body_maps_to_the_stable_protocol_error() {
    let request = Request::builder()
        .method("POST")
        .uri("/v1/fleet/poll")
        .body(Body::from("{"))
        .unwrap();

    let response = production_app().oneshot(request).await.unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

/// This catches parse/auth inversion: an invalid UUID is a public shape error
/// even when the caller did not supply a verified certificate principal.
#[tokio::test]
async fn validation_precedes_fleet_authentication() {
    let mut body = valid_poll();
    body["request_id"] = json!("not-a-uuid");
    let (status, error, _) = send(production_app(), fleet_post(Body::from(body.to_string()))).await;

    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(error["code"], "VALIDATION_FAILED");
}

/// This catches loss of raw duplicate-key parsing: a duplicate unknown member
/// must not be silently accepted before the certificate path is evaluated.
#[tokio::test]
async fn duplicate_unknown_key_is_malformed_before_authentication() {
    let mut body = valid_poll().to_string();
    body.pop();
    body.push_str(",\"future\":1,\"future\":2}");
    let (status, error, _) = send(production_app(), fleet_post(Body::from(body))).await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(error["code"], "MALFORMED_REQUEST");
}

/// This catches delegating fleet JSON decoding to ordinary serde: duplicate
/// known keys, duplicate set values, invalid capacity, and oversized reports
/// each have a stable route-level validation result.
#[tokio::test]
async fn fleet_wire_validation_failures_keep_their_stable_error_class() {
    let duplicate_known = r#"{
        "protocol":{"min_version":1,"max_version":1},
        "process_instance_id":"550e8400-e29b-41d4-a716-446655440000",
        "request_id":"550e8400-e29b-41d4-a716-446655440001",
        "request_id":"550e8400-e29b-41d4-a716-446655440002",
        "session":null,"sequence":1,
        "capacity":{"revision":1,"configured_workspace_ceiling":1,"registered_workspaces":0,"resident_workspaces":0,"runnable_workspaces":0,"allocated_cpu_millicores":0,"allocated_memory_bytes":0,"warm_pool_reserved_slots":0,"profiles":[],"operations":[]},
        "supported_contracts":[],"renewals":[],"releases":[],"terminal_reports":[]
    }"#;
    let mut duplicate_profiles = valid_poll();
    duplicate_profiles["capacity"]["profiles"] = json!(["standard", "standard"]);
    let mut invalid_capacity = valid_poll();
    invalid_capacity["capacity"]["runnable_workspaces"] = json!(1);
    let mut too_many_reports = valid_poll();
    too_many_reports["terminal_reports"] = Value::Array(
        (0..65)
            .map(|index| {
                json!({
                    "job_id": format!("job-{index}"),
                    "lease_id": format!("550e8400-e29b-41d4-a716-44665544{index:04x}"),
                    "attempt_generation": 1,
                    "outcome": "succeeded",
                    "result_code": "OK",
                    "cpu_milliseconds": 0,
                    "output_bytes": 0
                })
            })
            .collect(),
    );

    let cases = [
        (
            duplicate_known.to_owned(),
            StatusCode::BAD_REQUEST,
            "MALFORMED_REQUEST",
        ),
        (
            duplicate_profiles.to_string(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "VALIDATION_FAILED",
        ),
        (
            invalid_capacity.to_string(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "VALIDATION_FAILED",
        ),
        (
            too_many_reports.to_string(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "VALIDATION_FAILED",
        ),
    ];
    for (body, expected_status, expected_code) in cases {
        let (status, error, _) = send(production_app(), fleet_post(Body::from(body))).await;
        assert_eq!(status, expected_status, "{expected_code}");
        assert_eq!(error["code"], expected_code);
    }
}

/// This catches a route body-limit response that bypasses the public fleet
/// error schema, and a limit applied after service work.
#[tokio::test]
async fn fleet_body_limit_uses_the_stable_payload_too_large_error() {
    let body = "x".repeat(cp_api::MAX_BODY_BYTES + 1);
    let (status, error, _) = send(production_app(), fleet_post(Body::from(body))).await;

    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(error["code"], "PAYLOAD_TOO_LARGE");
}

/// This catches treating a caller-supplied body field as identity instead of
/// requiring the TLS server's verified `ClientPrincipal` extension.
#[tokio::test]
async fn fleet_never_accepts_identity_from_the_json_body() {
    let mut body = valid_poll();
    body["certificate_sha256"] = json!("07070707");
    let (status, error, _) = send(production_app(), fleet_post(Body::from(body.to_string()))).await;

    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(error["code"], "UNAUTHENTICATED");
}

/// This catches an accidental development bearer bypass of production fleet
/// certificate binding.
#[tokio::test]
async fn development_identity_cannot_poll_the_fleet() {
    let active = Arc::new(AtomicBool::new(true));
    let app = app_with_store(
        Arc::new(LifecycleStore {
            active,
            outcome: FleetStoreOutcome::Accepted(FleetPollSuccess::new(accepted_response(
                FleetReplayStatus::Fresh,
            ))),
        }),
        AuthMode::DevelopmentBearer(BearerToken::new(TOKEN.to_owned()).unwrap()),
    );
    let request = fleet_post(Body::from(valid_poll().to_string()));
    let mut request = request;
    request.headers_mut().insert(
        axum::http::header::AUTHORIZATION,
        format!("Bearer {TOKEN}").parse().unwrap(),
    );
    let (status, error, _) = send(app, request).await;

    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(error["code"], "UNAUTHENTICATED");
}

/// This catches a handler that trusts retained TLS connection state without
/// rechecking the authoritative lifecycle boundary on each request.
#[tokio::test]
async fn retained_principal_observes_lifecycle_changes_on_its_next_poll() {
    let active = Arc::new(AtomicBool::new(true));
    let app = app_with_store(
        Arc::new(LifecycleStore {
            active: active.clone(),
            outcome: FleetStoreOutcome::Accepted(FleetPollSuccess::new(accepted_response(
                FleetReplayStatus::Fresh,
            ))),
        }),
        AuthMode::MutualTls,
    )
    .layer(Extension(ClientPrincipal::from_fingerprint([7; 32])));

    let (accepted, response, _) = send(
        app.clone(),
        fleet_post(Body::from(valid_poll().to_string())),
    )
    .await;
    assert_eq!(accepted, StatusCode::OK);
    assert_eq!(response["replay_status"], "fresh");

    active.store(false, Ordering::SeqCst);
    let (denied, error, _) = send(app, fleet_post(Body::from(valid_poll().to_string()))).await;
    assert_eq!(denied, StatusCode::FORBIDDEN);
    assert_eq!(error["code"], "LIFECYCLE_DENIED");
}

/// This catches drift in every service-to-HTTP error mapping and prevents
/// guidance fields or retry headers from leaking into unrelated outcomes.
#[tokio::test]
async fn service_rejections_map_to_exact_fleet_http_outcomes() {
    let cases = [
        (
            FleetStoreRejection::LifecycleDenied,
            StatusCode::FORBIDDEN,
            "LIFECYCLE_DENIED",
            None,
            None,
        ),
        (
            FleetStoreRejection::SequenceGap {
                expected_sequence: 2,
                retry_after_ms: 5_000,
            },
            StatusCode::CONFLICT,
            "SEQUENCE_GAP",
            Some(2),
            Some("5"),
        ),
        (
            FleetStoreRejection::RateLimited {
                retry_after_ms: 1_001,
            },
            StatusCode::TOO_MANY_REQUESTS,
            "RATE_LIMITED",
            None,
            Some("2"),
        ),
        (
            FleetStoreRejection::ProtocolIncompatible,
            StatusCode::UPGRADE_REQUIRED,
            "PROTOCOL_CONFLICT",
            None,
            None,
        ),
        (
            FleetStoreRejection::RequestConflict,
            StatusCode::CONFLICT,
            "REQUEST_CONFLICT",
            None,
            None,
        ),
        (
            FleetStoreRejection::SessionFenced,
            StatusCode::CONFLICT,
            "SESSION_FENCED",
            None,
            None,
        ),
        (
            FleetStoreRejection::Unavailable,
            StatusCode::SERVICE_UNAVAILABLE,
            "UNAVAILABLE",
            None,
            Some("1"),
        ),
    ];
    for (outcome, expected_status, expected_code, expected_sequence, expected_retry_after) in cases
    {
        let app = app_with_store(
            Arc::new(LifecycleStore {
                active: Arc::new(AtomicBool::new(true)),
                outcome: FleetStoreOutcome::Rejected(outcome),
            }),
            AuthMode::MutualTls,
        )
        .layer(Extension(ClientPrincipal::from_fingerprint([7; 32])));
        let (status, error, headers) =
            send(app, fleet_post(Body::from(valid_poll().to_string()))).await;

        assert_eq!(status, expected_status, "{expected_code}");
        assert_eq!(error["code"], expected_code);
        assert_eq!(error["expected_sequence"], json!(expected_sequence));
        assert_eq!(
            headers
                .get(axum::http::header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok()),
            expected_retry_after
        );
        if expected_code == "PROTOCOL_CONFLICT" {
            assert_eq!(
                error["supported_protocol"],
                json!({ "min_version": 1, "max_version": 1 })
            );
        } else {
            assert_eq!(error["supported_protocol"], Value::Null);
        }
        if expected_code != "SEQUENCE_GAP" {
            assert_eq!(error["expected_sequence"], Value::Null);
        }
    }
}

/// This catches loss of the successful replay classification at the HTTP
/// boundary, which would make an exact receipt retry look like new work.
#[tokio::test]
async fn successful_replay_classes_cross_the_fleet_http_boundary_unchanged() {
    for replay_status in [
        FleetReplayStatus::Fresh,
        FleetReplayStatus::Replayed,
        FleetReplayStatus::ReceiptObsolete,
        FleetReplayStatus::SuspendedAcknowledgement,
    ] {
        let app = app_with_store(
            Arc::new(LifecycleStore {
                active: Arc::new(AtomicBool::new(true)),
                outcome: FleetStoreOutcome::Accepted(FleetPollSuccess::new(accepted_response(
                    replay_status,
                ))),
            }),
            AuthMode::MutualTls,
        )
        .layer(Extension(ClientPrincipal::from_fingerprint([7; 32])));
        let (status, response, _) =
            send(app, fleet_post(Body::from(valid_poll().to_string()))).await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            response["replay_status"],
            serde_json::to_value(replay_status).unwrap()
        );
        assert!(response["leases"].as_array().unwrap().is_empty());
    }
}

#[tokio::test]
async fn private_fresh_effects_never_reach_the_fleet_protocol_body() {
    let app = app_with_store(
        Arc::new(LifecycleStore {
            active: Arc::new(AtomicBool::new(true)),
            outcome: FleetStoreOutcome::Accepted(FleetPollSuccess::with_effects(
                accepted_response(FleetReplayStatus::Fresh),
                FleetPollEffects::new(2, 3, 4, 5, 7),
            )),
        }),
        AuthMode::MutualTls,
    )
    .layer(Extension(ClientPrincipal::from_fingerprint([7; 32])));

    let (status, response, _) = send(app, fleet_post(Body::from(valid_poll().to_string()))).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(response["replay_status"], "fresh");
    for key in [
        "_assigned_leases",
        "_renewed_leases",
        "_released_leases",
        "_completed_leases",
        "_expired_leases",
    ] {
        assert!(response.get(key).is_none(), "{key} remains private");
    }
}

#[tokio::test]
async fn fresh_effects_reach_only_the_private_observation() {
    let app = app_with_store(
        Arc::new(LifecycleStore {
            active: Arc::new(AtomicBool::new(true)),
            outcome: FleetStoreOutcome::Accepted(FleetPollSuccess::with_effects(
                accepted_response(FleetReplayStatus::Fresh),
                FleetPollEffects::new(2, 3, 4, 5, 7),
            )),
        }),
        AuthMode::MutualTls,
    )
    .layer(Extension(ClientPrincipal::from_fingerprint([7; 32])));

    let response = app
        .oneshot(fleet_post(Body::from(valid_poll().to_string())))
        .await
        .expect("fleet router is infallible");
    let observation = response
        .extensions()
        .get::<FleetPollObservation>()
        .copied()
        .expect("fresh response has private observation");

    assert_eq!(observation.operations().counts(), (2, 3, 4, 5));
    assert_eq!(observation.operations().expired_leases(), 7);
}

/// This catches diagnostics being exposed by the unexpected-failure mapping.
#[tokio::test]
async fn internal_fleet_error_is_a_sanitized_retryable_protocol_response() {
    let response = cp_api::fleet::FleetHttpError::Internal.into_response();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body: Value = serde_json::from_slice(&bytes).unwrap();

    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(body["code"], "INTERNAL");
    assert_eq!(body["expected_sequence"], Value::Null);
    assert_eq!(body["retry_after_ms"], Value::Null);
    assert_eq!(body["supported_protocol"], Value::Null);
}

/// This catches collapsing a commit-ambiguous store failure into retryable
/// availability. The actual handler path must expose only `500 INTERNAL`.
#[tokio::test]
async fn unexpected_store_failure_maps_to_sanitized_internal_through_the_route() {
    let app = app_with_store(Arc::new(InternalFailureStore), AuthMode::MutualTls)
        .layer(Extension(ClientPrincipal::from_fingerprint([7; 32])));
    let (status, error, headers) =
        send(app, fleet_post(Body::from(valid_poll().to_string()))).await;

    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(error["code"], "INTERNAL");
    assert_eq!(error["expected_sequence"], Value::Null);
    assert_eq!(error["retry_after_ms"], Value::Null);
    assert_eq!(error["supported_protocol"], Value::Null);
    assert!(headers.get(axum::http::header::RETRY_AFTER).is_none());
}

/// This catches a future job-intake route becoming reachable through the fleet
/// API. Fleet polling remains the only production fleet mutation surface.
#[tokio::test]
async fn production_router_exposes_no_fleet_job_intake_route() {
    let response = production_app()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/fleet/jobs")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}
