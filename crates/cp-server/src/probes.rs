//! Aggregate liveness and readiness probe endpoints.

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use axum::{Json, Router, http::StatusCode, routing::get};
use serde::Serialize;

/// Aggregate dependency readiness updated by background checks.
#[derive(Clone, Default)]
pub struct Readiness {
    postgres_ready: Arc<AtomicBool>,
    transit_ready: Arc<AtomicBool>,
}

impl Readiness {
    /// Record the latest aggregate PostgreSQL readiness result.
    pub fn set_postgres_ready(&self, ready: bool) {
        self.postgres_ready.store(ready, Ordering::Release);
    }

    /// Record the latest aggregate Transit readiness result.
    pub fn set_transit_ready(&self, ready: bool) {
        self.transit_ready.store(ready, Ordering::Release);
    }

    fn is_ready(&self) -> bool {
        self.postgres_ready.load(Ordering::Acquire) && self.transit_ready.load(Ordering::Acquire)
    }
}

/// Build the probe-only router.
///
/// The handlers only inspect cached aggregate state. They never call
/// PostgreSQL, Transit, or any other dependency directly.
pub fn probe_router(readiness: Readiness) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .with_state(readiness)
}

async fn healthz() -> (StatusCode, Json<ProbeStatus>) {
    (StatusCode::OK, Json(ProbeStatus { status: "alive" }))
}

async fn readyz(
    axum::extract::State(readiness): axum::extract::State<Readiness>,
) -> (StatusCode, Json<ProbeStatus>) {
    if readiness.is_ready() {
        (StatusCode::OK, Json(ProbeStatus { status: "ready" }))
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ProbeStatus {
                status: "not_ready",
            }),
        )
    }
}

#[derive(Serialize)]
struct ProbeStatus {
    status: &'static str,
}
