//! Control plane server process foundation.

pub mod admin;
pub mod config;
pub mod probes;
pub mod serve;
pub mod tls;

pub use config::{Cli, Command, MigrateConfig, ServeConfig, TransitMode};
pub use probes::{Readiness, probe_router};
pub use serve::{serve, serve_mtls, serve_probes};
pub use tls::{build_server_tls, certificate_principal, install_ring_provider};
