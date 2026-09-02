//! Aggregate liveness and readiness probe endpoints.

use std::sync::{
    Arc,
    atomic::{AtomicU8, Ordering},
};

use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::get};
use serde::Serialize;

use crate::FleetMetrics;

/// Aggregate dependency readiness updated by background checks.
#[derive(Clone, Default)]
pub struct Readiness {
    snapshot: Arc<AtomicU8>,
}

/// A dependency component represented in the cached readiness snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Component {
    /// PostgreSQL connectivity and ping state.
    Postgres,
    /// Validated listener TLS configuration.
    Tls,
    /// Current fleet schema verification state.
    FleetSchema,
    /// Transit remote readiness.
    Transit,
    /// Attestation-service composition state.
    Attestation,
}

/// One complete component-readiness observation encoded as a fixed bit set.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ComponentReadiness(u8);

impl ComponentReadiness {
    /// Return all static components ready.
    #[must_use]
    pub const fn all() -> Self {
        Self(POSTGRES_READY | TLS_READY | FLEET_SCHEMA_READY | TRANSIT_READY | ATTESTATION_READY)
    }

    /// Set one component state in this complete observation.
    #[must_use]
    pub const fn with(self, component: Component, ready: bool) -> Self {
        let bit = component_bit(component);
        Self((self.0 & !bit) | if ready { bit } else { 0 })
    }
}

impl Readiness {
    /// Publish one complete dependency readiness snapshot.
    pub fn publish(&self, postgres_ready: bool, transit_ready: bool) {
        self.publish_components(
            ComponentReadiness::all()
                .with(Component::Postgres, postgres_ready)
                .with(Component::Transit, transit_ready),
        );
    }

    /// Publish the complete component-readiness snapshot.
    pub fn publish_components(&self, components: ComponentReadiness) {
        self.snapshot.store(snapshot(components), Ordering::Release);
    }

    /// Record the latest aggregate PostgreSQL readiness result.
    pub fn set_postgres_ready(&self, ready: bool) {
        self.set_component(POSTGRES_READY, ready);
    }

    /// Record the latest aggregate Transit readiness result.
    pub fn set_transit_ready(&self, ready: bool) {
        self.set_component(TRANSIT_READY, ready);
    }

    /// Record the current TLS configuration readiness.
    pub fn set_tls_ready(&self, ready: bool) {
        self.set_component(TLS_READY, ready);
    }

    /// Record the current fleet-schema readiness.
    pub fn set_fleet_schema_ready(&self, ready: bool) {
        self.set_component(FLEET_SCHEMA_READY, ready);
    }

    /// Record the current attestation-composition readiness.
    pub fn set_attestation_ready(&self, ready: bool) {
        self.set_component(ATTESTATION_READY, ready);
    }

    pub(crate) fn is_ready(&self) -> bool {
        self.key_release_ready()
    }

    pub(crate) fn fleet_ready(&self) -> bool {
        self.has_all(POSTGRES_READY | TLS_READY | FLEET_SCHEMA_READY)
    }

    pub(crate) fn key_release_ready(&self) -> bool {
        self.has_all(POSTGRES_READY | ATTESTATION_READY | TRANSIT_READY)
    }

    fn has_all(&self, required: u8) -> bool {
        self.snapshot.load(Ordering::Acquire) & required == required
    }

    fn set_component(&self, component: u8, ready: bool) {
        let mut current = self.snapshot.load(Ordering::Acquire);
        loop {
            let next = (current & !component) | if ready { component } else { 0 };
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
const TLS_READY: u8 = 4;
const FLEET_SCHEMA_READY: u8 = 8;
const ATTESTATION_READY: u8 = 16;

const fn component_bit(component: Component) -> u8 {
    match component {
        Component::Postgres => POSTGRES_READY,
        Component::Tls => TLS_READY,
        Component::FleetSchema => FLEET_SCHEMA_READY,
        Component::Transit => TRANSIT_READY,
        Component::Attestation => ATTESTATION_READY,
    }
}

const fn snapshot(components: ComponentReadiness) -> u8 {
    components.0
}

/// Build the probe-only router.
///
/// The handlers only inspect cached aggregate state. They never call
/// PostgreSQL, Transit, or any other dependency directly.
pub fn probe_router(readiness: Readiness) -> Router {
    probe_router_with_metrics(readiness, Arc::new(FleetMetrics::default()))
}

/// Build the probe-only router with process-local fleet metrics.
pub fn probe_router_with_metrics(readiness: Readiness, fleet_metrics: Arc<FleetMetrics>) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/livez", get(healthz))
        .route("/readyz", get(readyz))
        .route("/readyz/fleet", get(fleet_readyz))
        .route("/readyz/key-release", get(readyz))
        .route("/metrics", get(metrics))
        .with_state(ProbeState {
            readiness,
            metrics: fleet_metrics,
        })
}

#[derive(Clone)]
struct ProbeState {
    readiness: Readiness,
    metrics: Arc<FleetMetrics>,
}

async fn fleet_readyz(
    axum::extract::State(state): axum::extract::State<ProbeState>,
) -> (StatusCode, Json<ProbeStatus>) {
    if state.readiness.fleet_ready() {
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

async fn healthz() -> (StatusCode, Json<ProbeStatus>) {
    (StatusCode::OK, Json(ProbeStatus { status: "alive" }))
}

async fn readyz(
    axum::extract::State(state): axum::extract::State<ProbeState>,
) -> (StatusCode, Json<ProbeStatus>) {
    if state.readiness.is_ready() {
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

async fn metrics(
    axum::extract::State(state): axum::extract::State<ProbeState>,
) -> impl IntoResponse {
    (
        [("content-type", "text/plain; version=0.0.4; charset=utf-8")],
        state.metrics.render(),
    )
}

#[derive(Serialize)]
struct ProbeStatus {
    status: &'static str,
}
