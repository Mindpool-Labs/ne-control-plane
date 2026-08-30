use std::collections::BTreeMap;

use cp_api::replay::{NonceStore, NonceStoreError};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};

const PRUNE_LIMIT: i64 = 10_000;
static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// Durable PostgreSQL-backed single-use attestation nonce store.
#[derive(Clone, Debug)]
pub struct PostgresNonceStore {
    pool: PgPool,
}

impl PostgresNonceStore {
    /// Construct a store from an existing PostgreSQL connection pool.
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Connect to PostgreSQL without applying migrations.
    ///
    /// Serving code must call [`Self::schema_is_current`] instead of applying
    /// migrations automatically.
    pub async fn connect(database_url: &str) -> Result<Self, NonceStoreError> {
        PgPool::connect(database_url)
            .await
            .map(Self::new)
            .map_err(|_| unavailable("connect"))
    }

    /// Apply the embedded PostgreSQL migrations.
    pub async fn migrate(&self) -> Result<(), NonceStoreError> {
        MIGRATOR
            .run(&self.pool)
            .await
            .map_err(|_| unavailable("migration"))
    }

    /// Verify that every embedded migration was applied, unchanged, and clean.
    ///
    /// This does not create migration metadata or apply a migration.
    pub async fn schema_is_current(&self) -> Result<(), NonceStoreError> {
        let applied_rows = sqlx::query("SELECT version, checksum, success FROM _sqlx_migrations")
            .fetch_all(&self.pool)
            .await
            .map_err(|_| unavailable("schema validation"))?;
        let applied = applied_rows
            .into_iter()
            .map(|row| {
                (
                    row.get::<i64, _>("version"),
                    (
                        row.get::<Vec<u8>, _>("checksum"),
                        row.get::<bool, _>("success"),
                    ),
                )
            })
            .collect::<BTreeMap<_, _>>();

        if applied.len() != MIGRATOR.iter().count() {
            return Err(unavailable("schema migration count"));
        }

        for migration in MIGRATOR.iter() {
            let Some((checksum, success)) = applied.get(&migration.version) else {
                return Err(unavailable("schema migration missing"));
            };
            if !success {
                return Err(unavailable("schema migration dirty"));
            }
            if checksum.as_slice() != migration.checksum.as_ref() {
                return Err(unavailable("schema migration changed"));
            }
        }

        Ok(())
    }

    /// Run a minimal PostgreSQL health query.
    pub async fn ping(&self) -> Result<(), NonceStoreError> {
        let _: i32 = sqlx::query_scalar("SELECT 1")
            .fetch_one(&self.pool)
            .await
            .map_err(|_| unavailable("ping"))?;
        Ok(())
    }

    /// Delete no more than 10,000 expired nonce digests.
    pub async fn prune_expired(&self, now: i64) -> Result<u64, NonceStoreError> {
        sqlx::query(
            "WITH candidates AS ( \
                 SELECT nonce_sha256 FROM spent_attestation_nonces \
                 WHERE expires_at < $1 ORDER BY expires_at LIMIT $2 \
                 FOR UPDATE SKIP LOCKED \
             ) \
             DELETE FROM spent_attestation_nonces AS target USING candidates \
             WHERE target.nonce_sha256 = candidates.nonce_sha256 \
             AND target.expires_at < $1",
        )
        .bind(now)
        .bind(PRUNE_LIMIT)
        .execute(&self.pool)
        .await
        .map(|result| result.rows_affected())
        .map_err(|_| unavailable("expired nonce cleanup"))
    }
}

#[async_trait::async_trait]
impl NonceStore for PostgresNonceStore {
    async fn claim(
        &self,
        nonce: &[u8],
        expires_at: i64,
        now: i64,
    ) -> Result<bool, NonceStoreError> {
        let digest: [u8; 32] = Sha256::digest(nonce).into();
        sqlx::query_scalar(
            "INSERT INTO spent_attestation_nonces (nonce_sha256, expires_at, claimed_at) \
             VALUES ($1, $2, $3) \
             ON CONFLICT (nonce_sha256) DO UPDATE \
             SET expires_at = EXCLUDED.expires_at, claimed_at = EXCLUDED.claimed_at \
             WHERE spent_attestation_nonces.expires_at < EXCLUDED.claimed_at \
             RETURNING nonce_sha256",
        )
        .bind(digest.to_vec())
        .bind(expires_at)
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map(|claimed: Option<Vec<u8>>| claimed.is_some())
        .map_err(|_| unavailable("atomic nonce claim"))
    }
}

fn unavailable(operation: &str) -> NonceStoreError {
    NonceStoreError::Unavailable(format!("PostgreSQL nonce store {operation} failed"))
}
