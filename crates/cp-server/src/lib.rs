//! Control plane server process foundation.

pub mod config;
pub mod probes;

pub use config::{Cli, Command, MigrateConfig, ServeConfig, TransitMode};
pub use probes::{Readiness, probe_router};
