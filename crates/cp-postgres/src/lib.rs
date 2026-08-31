//! PostgreSQL storage adapters for the control plane.

mod authorization;
mod nonce;

pub use authorization::{BindAttestationError, PostgresAuthorizationStore};
pub use nonce::PostgresNonceStore;
