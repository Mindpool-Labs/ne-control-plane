//! Control plane server process foundation.

pub mod admin;
pub mod config;
pub mod metrics;
pub mod probes;
pub mod serve;
pub mod tls;

pub use config::{Cli, Command, FleetSettings, MigrateConfig, ServeConfig, TransitMode};
pub use metrics::FleetMetrics;
pub use probes::{
    Component, ComponentReadiness, Readiness, probe_router, probe_router_with_metrics,
};
pub use serve::{serve, serve_mtls, serve_probes, serve_probes_with_metrics};
pub use tls::{build_server_tls, certificate_principal, install_ring_provider};
