#![allow(clippy::expect_used, clippy::unwrap_used)]
//! Local HTTP contract tests for the Transit-compatible KMS backend.

use std::{
    collections::VecDeque,
    convert::Infallible,
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Router,
    body::{Body, Bytes},
    extract::{Json, State},
    http::{HeaderMap, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::post,
};
use base64::Engine as _;
use cp_kms::{BindingContext, KmsBackend, KmsError, TransitConfig, TransitKmsBackend, WrappedDek};
use ne_attestation::ProviderType;
use ne_seal::types::{SealingPolicy, SealingTrustAnchor};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::{net::TcpListener, task::JoinHandle};
use zeroize::Zeroizing;

const TOKEN: &str = "transit-fixture-token";
const MANIFEST_HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[derive(Clone, Debug)]
struct ResponseSpec {
    status: StatusCode,
    body: String,
    delay: Duration,
    echo_encrypt_plaintext: bool,
    chunks: Option<Vec<Vec<u8>>>,
}

impl ResponseSpec {
    fn json(status: StatusCode, body: Value) -> Self {
        Self {
            status,
            body: body.to_string(),
            delay: Duration::ZERO,
            echo_encrypt_plaintext: false,
            chunks: None,
        }
    }

    fn echo_encrypt_plaintext() -> Self {
        Self {
            status: StatusCode::OK,
            body: String::new(),
            delay: Duration::ZERO,
            echo_encrypt_plaintext: true,
            chunks: None,
        }
    }

    fn chunked(status: StatusCode, chunks: Vec<Vec<u8>>) -> Self {
        Self {
            status,
            body: String::new(),
            delay: Duration::ZERO,
            echo_encrypt_plaintext: false,
            chunks: Some(chunks),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ObservedRequest {
    operation: &'static str,
    path: String,
    authorization: Option<String>,
    body: Value,
}

#[derive(Debug)]
struct FixtureState {
    observed: Mutex<Vec<ObservedRequest>>,
    encrypt_responses: Mutex<VecDeque<ResponseSpec>>,
    decrypt_responses: Mutex<VecDeque<ResponseSpec>>,
}

#[derive(Clone, Debug)]
struct Fixture {
    state: Arc<FixtureState>,
}

impl Fixture {
    fn new(encrypt_responses: Vec<ResponseSpec>, decrypt_responses: Vec<ResponseSpec>) -> Self {
        Self {
            state: Arc::new(FixtureState {
                observed: Mutex::new(Vec::new()),
                encrypt_responses: Mutex::new(encrypt_responses.into()),
                decrypt_responses: Mutex::new(decrypt_responses.into()),
            }),
        }
    }

    fn observed(&self) -> Vec<ObservedRequest> {
        self.state.observed.lock().unwrap().clone()
    }
}

struct LocalTransit {
    endpoint: reqwest::Url,
    fixture: Fixture,
    server: JoinHandle<()>,
}

impl Drop for LocalTransit {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn transit_server(
    encrypt_responses: Vec<ResponseSpec>,
    decrypt_responses: Vec<ResponseSpec>,
) -> LocalTransit {
    let fixture = Fixture::new(encrypt_responses, decrypt_responses);
    let app = Router::new()
        .route("/v1/transit/encrypt/snapshot-kek", post(encrypt))
        .route("/v1/transit/decrypt/snapshot-kek", post(decrypt))
        .with_state(fixture.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address: SocketAddr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    LocalTransit {
        endpoint: format!("http://{address}").parse().unwrap(),
        fixture,
        server,
    }
}

async fn encrypt(
    State(fixture): State<Fixture>,
    uri: Uri,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    respond(fixture, "encrypt", uri, headers, body).await
}

async fn decrypt(
    State(fixture): State<Fixture>,
    uri: Uri,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    respond(fixture, "decrypt", uri, headers, body).await
}

async fn respond(
    fixture: Fixture,
    operation: &'static str,
    uri: Uri,
    headers: HeaderMap,
    body: Value,
) -> Response {
    fixture
        .state
        .observed
        .lock()
        .unwrap()
        .push(ObservedRequest {
            operation,
            path: uri.path().to_owned(),
            authorization: headers
                .get("authorization")
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned),
            body,
        });
    let responses = if operation == "encrypt" {
        &fixture.state.encrypt_responses
    } else {
        &fixture.state.decrypt_responses
    };
    let response = responses.lock().unwrap().pop_front().unwrap_or_else(|| {
        ResponseSpec::json(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"errors": ["missing fixture"]}),
        )
    });
    if !response.delay.is_zero() {
        tokio::time::sleep(response.delay).await;
    }
    if let Some(chunks) = response.chunks {
        let stream = futures_util::stream::iter(
            chunks
                .into_iter()
                .map(|chunk| Ok::<Bytes, Infallible>(Bytes::from(chunk))),
        );
        return Response::builder()
            .status(response.status)
            .header("content-type", "application/json")
            .body(Body::from_stream(stream))
            .unwrap();
    }
    let body = if response.echo_encrypt_plaintext {
        let plaintext = fixture
            .state
            .observed
            .lock()
            .unwrap()
            .iter()
            .find(|request| request.operation == "encrypt")
            .and_then(|request| request.body["plaintext"].as_str())
            .expect("encrypt request recorded before readiness decrypt")
            .to_owned();
        json!({"data": {"plaintext": plaintext}}).to_string()
    } else {
        response.body
    };
    (
        response.status,
        [("content-type", "application/json")],
        body,
    )
        .into_response()
}

fn policy() -> SealingPolicy {
    SealingPolicy {
        accept_provider_types: vec![ProviderType::Software],
        freshness_seconds: 300,
        trust_anchor: SealingTrustAnchor::Software {
            expected_signer: [9; 32],
        },
        expected_measurement: None,
    }
}

fn binding(policy: &SealingPolicy) -> BindingContext<'_> {
    BindingContext::new("01SNAP", MANIFEST_HASH, policy).unwrap()
}

fn config(endpoint: reqwest::Url, token_file: PathBuf) -> TransitConfig {
    TransitConfig {
        endpoint,
        mount: "transit".to_owned(),
        key_name: "snapshot-kek".to_owned(),
        token_file,
        ca_cert_file: None,
        request_timeout: Duration::from_secs(1),
        allow_loopback_http: true,
    }
}

fn token_file(temp: &TempDir, token: &str) -> PathBuf {
    let path = temp.path().join("token");
    std::fs::write(&path, format!("{token}\n")).unwrap();
    path
}

fn backend(config: TransitConfig) -> TransitKmsBackend {
    TransitKmsBackend::new(config).unwrap()
}

fn encrypted(ciphertext: &str) -> ResponseSpec {
    ResponseSpec::json(StatusCode::OK, json!({"data": {"ciphertext": ciphertext}}))
}

fn decrypted(dek: &[u8]) -> ResponseSpec {
    ResponseSpec::json(
        StatusCode::OK,
        json!({"data": {"plaintext": base64::engine::general_purpose::STANDARD.encode(dek)}}),
    )
}

/// Catches a changed path, auth header, request field, or AAD encoding at the
/// actual HTTP boundary.
#[tokio::test]
async fn wrap_and_unwrap_send_the_exact_transit_payloads() {
    let server = transit_server(
        vec![encrypted("transit:v1:opaque")],
        vec![decrypted(&[0x5A; 32])],
    )
    .await;
    let temp = TempDir::new().unwrap();
    let token = token_file(&temp, TOKEN);
    let backend = backend(config(server.endpoint.clone(), token));
    let policy = policy();
    let context = binding(&policy);
    let dek = Zeroizing::new([0x5A; 32]);

    let wrapped = backend.wrap(&dek, &context).await.unwrap();
    assert_eq!(
        wrapped,
        WrappedDek::OpaqueKms {
            ciphertext: b"transit:v1:opaque".to_vec()
        }
    );
    let unwrapped = backend.unwrap(&wrapped, &context).await.unwrap();
    assert_eq!(*unwrapped, [0x5A; 32]);

    let expected_aad = base64::engine::general_purpose::STANDARD.encode(context.associated_data());
    let expected_plaintext = base64::engine::general_purpose::STANDARD.encode([0x5A; 32]);
    assert_eq!(
        server.fixture.observed(),
        vec![
            ObservedRequest {
                operation: "encrypt",
                path: "/v1/transit/encrypt/snapshot-kek".to_owned(),
                authorization: Some(format!("Bearer {TOKEN}")),
                body: json!({"plaintext": expected_plaintext, "associated_data": expected_aad}),
            },
            ObservedRequest {
                operation: "decrypt",
                path: "/v1/transit/decrypt/snapshot-kek".to_owned(),
                authorization: Some(format!("Bearer {TOKEN}")),
                body: json!({"ciphertext": "transit:v1:opaque", "associated_data": expected_aad}),
            },
        ]
    );
}

/// Catches token caching, which would prevent an atomically replaced token
/// file from taking effect without a process restart.
#[tokio::test]
async fn wrap_reloads_an_atomically_replaced_token_file_for_each_operation() {
    let server = transit_server(
        vec![
            encrypted("transit:v1:first"),
            encrypted("transit:v1:second"),
        ],
        Vec::new(),
    )
    .await;
    let temp = TempDir::new().unwrap();
    let token = token_file(&temp, "first-token");
    let backend = backend(config(server.endpoint.clone(), token.clone()));
    let policy = policy();
    let context = binding(&policy);

    backend
        .wrap(&Zeroizing::new([1; 32]), &context)
        .await
        .unwrap();
    let replacement = temp.path().join("replacement-token");
    std::fs::write(&replacement, "second-token\n").unwrap();
    std::fs::rename(replacement, token).unwrap();
    backend
        .wrap(&Zeroizing::new([2; 32]), &context)
        .await
        .unwrap();

    let observed = server.fixture.observed();
    assert_eq!(
        observed[0].authorization.as_deref(),
        Some("Bearer first-token")
    );
    assert_eq!(
        observed[1].authorization.as_deref(),
        Some("Bearer second-token")
    );
}

/// Catches accepting plain HTTP for a non-loopback endpoint or without the
/// explicit development switch.
#[test]
fn configuration_requires_https_except_for_explicit_loopback_development() {
    let temp = TempDir::new().unwrap();
    let token = token_file(&temp, TOKEN);
    let production_http = config("http://kms.example.test".parse().unwrap(), token.clone());
    assert!(TransitKmsBackend::new(production_http).is_err());

    let mut loopback_without_flag = config("http://127.0.0.1:8200".parse().unwrap(), token.clone());
    loopback_without_flag.allow_loopback_http = false;
    assert!(TransitKmsBackend::new(loopback_without_flag).is_err());

    let loopback_with_flag = config("http://127.0.0.1:8200".parse().unwrap(), token.clone());
    assert!(TransitKmsBackend::new(loopback_with_flag).is_ok());

    let mut secure = config("https://kms.example.test".parse().unwrap(), token);
    secure.allow_loopback_http = false;
    assert!(TransitKmsBackend::new(secure).is_ok());

    let mut invalid_mount = config(
        "https://kms.example.test".parse().unwrap(),
        token_file(&temp, TOKEN),
    );
    invalid_mount.mount = "transit/extra".to_owned();
    assert!(TransitKmsBackend::new(invalid_mount).is_err());

    let mut invalid_key = config(
        "https://kms.example.test".parse().unwrap(),
        token_file(&temp, TOKEN),
    );
    invalid_key.key_name = "snapshot key".to_owned();
    assert!(TransitKmsBackend::new(invalid_key).is_err());
}

/// Catches collapsing a Transit authentication failure into an availability
/// fault, or treating backend responses as policy denials.
#[tokio::test]
async fn decrypt_response_classes_map_to_the_kms_taxonomy() {
    let temp = TempDir::new().unwrap();
    let token = token_file(&temp, TOKEN);
    let policy = policy();
    let context = binding(&policy);
    let wrapped = WrappedDek::OpaqueKms {
        ciphertext: b"transit:v1:opaque".to_vec(),
    };

    for status in [
        StatusCode::UNAUTHORIZED,
        StatusCode::FORBIDDEN,
        StatusCode::NOT_FOUND,
        StatusCode::TOO_MANY_REQUESTS,
        StatusCode::INTERNAL_SERVER_ERROR,
        StatusCode::BAD_GATEWAY,
        StatusCode::SERVICE_UNAVAILABLE,
    ] {
        let server = transit_server(
            Vec::new(),
            vec![ResponseSpec::json(
                status,
                json!({"errors": ["not available"]}),
            )],
        )
        .await;
        let result = backend(config(server.endpoint.clone(), token.clone()))
            .unwrap(&wrapped, &context)
            .await;
        assert!(matches!(result, Err(KmsError::Unavailable(_))), "{status}");
    }

    let server = transit_server(
        Vec::new(),
        vec![ResponseSpec::json(
            StatusCode::BAD_REQUEST,
            json!({"errors": ["bad ciphertext"]}),
        )],
    )
    .await;
    let result = backend(config(server.endpoint.clone(), token))
        .unwrap(&wrapped, &context)
        .await;
    assert!(matches!(result, Err(KmsError::Authentication)));
}

/// Catches accepting malformed successful responses, a short DEK, and a
/// network timeout as usable key material.
#[tokio::test]
async fn malformed_or_non_32_byte_or_timed_out_decrypt_is_unavailable() {
    let temp = TempDir::new().unwrap();
    let token = token_file(&temp, TOKEN);
    let policy = policy();
    let context = binding(&policy);
    let wrapped = WrappedDek::OpaqueKms {
        ciphertext: b"transit:v1:opaque".to_vec(),
    };

    let non_utf8_wrapped = WrappedDek::OpaqueKms {
        ciphertext: vec![0xFF],
    };
    let non_utf8_result = backend(config("http://127.0.0.1:1".parse().unwrap(), token.clone()))
        .unwrap(&non_utf8_wrapped, &context)
        .await;
    assert!(matches!(non_utf8_result, Err(KmsError::Unavailable(_))));

    for response in [
        ResponseSpec {
            status: StatusCode::OK,
            body: "not-json".to_owned(),
            delay: Duration::ZERO,
            echo_encrypt_plaintext: false,
            chunks: None,
        },
        decrypted(&[7; 31]),
    ] {
        let server = transit_server(Vec::new(), vec![response]).await;
        let result = backend(config(server.endpoint.clone(), token.clone()))
            .unwrap(&wrapped, &context)
            .await;
        assert!(matches!(result, Err(KmsError::Unavailable(_))));
    }

    let server = transit_server(
        Vec::new(),
        vec![ResponseSpec {
            status: StatusCode::OK,
            body: json!({"data": {"plaintext": base64::engine::general_purpose::STANDARD.encode([7; 32])}}).to_string(),
            delay: Duration::from_millis(100),
            echo_encrypt_plaintext: false,
            chunks: None,
        }],
    )
    .await;
    let mut slow_config = config(server.endpoint.clone(), token);
    slow_config.request_timeout = Duration::from_millis(10);
    let result = backend(slow_config).unwrap(&wrapped, &context).await;
    assert!(matches!(result, Err(KmsError::Unavailable(_))));
}

/// Catches an unbound or incorrectly-sized readiness probe.
#[tokio::test]
async fn readiness_round_trips_a_32_byte_canary_with_its_own_domain() {
    let server = transit_server(
        vec![encrypted("transit:v1:readiness")],
        vec![ResponseSpec::echo_encrypt_plaintext()],
    )
    .await;
    let temp = TempDir::new().unwrap();
    let token = token_file(&temp, TOKEN);
    let backend = backend(config(server.endpoint.clone(), token));

    backend.readiness_check().await.unwrap();

    let expected_aad =
        base64::engine::general_purpose::STANDARD.encode("ne-control-plane-transit-readiness-v1");
    let observed = server.fixture.observed();
    assert_eq!(observed.len(), 2);
    assert_eq!(observed[0].operation, "encrypt");
    assert_eq!(observed[1].operation, "decrypt");
    assert_eq!(observed[0].body["associated_data"], json!(expected_aad));
    assert_eq!(observed[1].body["associated_data"], json!(expected_aad));
    let plaintext = observed[0].body["plaintext"].as_str().unwrap();
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(plaintext)
            .unwrap()
            .len(),
        32
    );
}

/// Catches buffering a valid but oversized chunked KMS success response before
/// enforcing the fixed response-body limit.
#[tokio::test]
async fn oversized_chunked_success_responses_are_unavailable() {
    let temp = TempDir::new().unwrap();
    let token = token_file(&temp, TOKEN);
    let policy = policy();
    let context = binding(&policy);
    let padding = vec![b'x'; 64 * 1024];
    let server = transit_server(
        vec![ResponseSpec::chunked(
            StatusCode::OK,
            vec![
                b"{\"data\":{\"ciphertext\":\"transit:v1:opaque\"},\"padding\":\"".to_vec(),
                padding,
                b"\"}".to_vec(),
            ],
        )],
        Vec::new(),
    )
    .await;
    let result = backend(config(server.endpoint.clone(), token.clone()))
        .wrap(&Zeroizing::new([1; 32]), &context)
        .await;

    assert!(matches!(result, Err(KmsError::Unavailable(_))));

    let plaintext = base64::engine::general_purpose::STANDARD.encode([1; 32]);
    let server = transit_server(
        Vec::new(),
        vec![ResponseSpec::chunked(
            StatusCode::OK,
            vec![
                format!("{{\"data\":{{\"plaintext\":\"{plaintext}\"}},\"padding\":\"").into_bytes(),
                vec![b'x'; 64 * 1024],
                b"\"}".to_vec(),
            ],
        )],
    )
    .await;
    let result = backend(config(server.endpoint.clone(), token))
        .unwrap(
            &WrappedDek::OpaqueKms {
                ciphertext: b"transit:v1:opaque".to_vec(),
            },
            &context,
        )
        .await;

    assert!(matches!(result, Err(KmsError::Unavailable(_))));
}

/// Catches secret, endpoint, mount, or key names escaping through Debug.
#[test]
fn debug_redacts_all_transit_configuration_and_secrets() {
    let temp = TempDir::new().unwrap();
    let token = token_file(&temp, TOKEN);
    let mut config = config("https://kms.private.example".parse().unwrap(), token);
    config.mount = "private-mount".to_owned();
    config.key_name = "private-key".to_owned();
    let rendered = format!("{:?}", TransitKmsBackend::new(config).unwrap());

    for forbidden in [TOKEN, "kms.private.example", "private-mount", "private-key"] {
        assert!(
            !rendered.contains(forbidden),
            "leaked {forbidden}: {rendered}"
        );
    }
    assert!(rendered.contains("<redacted>"));
}
