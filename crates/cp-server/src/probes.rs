//! Aggregate liveness and readiness probe endpoints.

use std::sync::{
    Arc,
    atomic::{AtomicU8, Ordering},
};

use axum::{Json, Router, http::StatusCode, routing::get};
use serde::Serialize;

/// Aggregate dependency readiness updated by background checks.
#[derive(Clone, Default)]
pub struct Readiness {
    snapshot: Arc<AtomicU8>,
}

impl Readiness {
    /// Publish one complete dependency readiness snapshot.
    pub fn publish(&self, postgres_ready: bool, transit_ready: bool) {
        self.snapshot
            .store(snapshot(postgres_ready, transit_ready), Ordering::Release);
    }

    /// Record the latest aggregate PostgreSQL readiness result.
    pub fn set_postgres_ready(&self, ready: bool) {
        self.update(|_postgres_ready, transit_ready| (ready, transit_ready));
    }

    /// Record the latest aggregate Transit readiness result.
    pub fn set_transit_ready(&self, ready: bool) {
        self.update(|postgres_ready, _transit_ready| (postgres_ready, ready));
    }

    pub(crate) fn is_ready(&self) -> bool {
        self.snapshot.load(Ordering::Acquire) == snapshot(true, true)
    }

    fn update(&self, update: impl Fn(bool, bool) -> (bool, bool)) {
        let mut current = self.snapshot.load(Ordering::Acquire);
        loop {
            let (postgres_ready, transit_ready) =
                update(current & POSTGRES_READY != 0, current & TRANSIT_READY != 0);
            let next = snapshot(postgres_ready, transit_ready);
            match self.snapshot.compare_exchange_weak(
                current,
                next,
                Ordering::Release,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(observed) => current = observed,
            }
        }
    }
}

const POSTGRES_READY: u8 = 1;
const TRANSIT_READY: u8 = 2;

const fn snapshot(postgres_ready: bool, transit_ready: bool) -> u8 {
    (if postgres_ready { POSTGRES_READY } else { 0 })
        + (if transit_ready { TRANSIT_READY } else { 0 })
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
