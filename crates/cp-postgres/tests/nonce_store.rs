//! Live PostgreSQL integration tests for durable nonce replay protection.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::env;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use cp_api::replay::NonceStore;
use cp_postgres::PostgresNonceStore;
use sha2::{Digest, Sha256};
use sqlx::{Connection, PgConnection, PgPool};
use tokio::sync::Barrier;
use tokio::time::{Duration, timeout};

const NOW: i64 = 1_700_000_000;
static NEXT_VALUE: AtomicU64 = AtomicU64::new(0);

struct TestDatabase {
    store: PostgresNonceStore,
    url: String,
}

fn test_database_url() -> String {
    env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must point to the loopback PostgreSQL test database")
}

async fn migrated_store() -> TestDatabase {
    let database_url = test_database_url();
    let unique = NEXT_VALUE.fetch_add(1, Ordering::Relaxed);
    let started_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is after the Unix epoch")
        .as_nanos();
    let schema = format!("cp_postgres_test_{started_at}_{unique}");
    let admin_pool = PgPool::connect(&database_url)
        .await
        .expect("connect to the PostgreSQL test database");
    // `schema` contains only a fixed identifier prefix, decimal nanoseconds,
    // and a decimal counter; no user-controlled value reaches this SQL.
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA \"{schema}\"")))
        .execute(&admin_pool)
        .await
        .expect("create unique test schema");
    let separator = if database_url.contains('?') { '&' } else { '?' };
    let scoped_url = format!("{database_url}{separator}options%5Bsearch_path%5D={schema}");
    let store = PostgresNonceStore::connect(&scoped_url)
        .await
        .expect("connect to the PostgreSQL test database");
    store.migrate().await.expect("apply embedded migrations");
    TestDatabase {
        store,
        url: scoped_url,
    }
}

fn next_nonce(label: &str) -> Vec<u8> {
    let number = NEXT_VALUE.fetch_add(1, Ordering::Relaxed);
    format!("{label}-{number}").into_bytes()
}

fn application_url(database: &TestDatabase, application_name: &str) -> String {
    format!("{}&application_name={application_name}", database.url)
}

async fn wait_until_waiting_on_lock(pool: &PgPool, application_name: &str) {
    timeout(Duration::from_secs(2), async {
        loop {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS ( \
                 SELECT 1 FROM pg_stat_activity \
                 WHERE application_name = $1 AND wait_event_type = 'Lock' \
                 )",
            )
            .bind(application_name)
            .fetch_one(pool)
            .await
            .expect("query PostgreSQL lock wait state");
            if waiting {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("claim or legacy prune waits on the controlled row lock");
}

/// Detects a non-atomic insert-or-replay decision under concurrent use.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sixty_four_concurrent_claims_have_one_winner() {
    let database = migrated_store().await;
    let store = Arc::new(database.store);
    let barrier = Arc::new(Barrier::new(64));
    let nonce = Arc::new(next_nonce("concurrent"));
    let mut claims = tokio::task::JoinSet::new();

    for _ in 0..64 {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        let nonce = Arc::clone(&nonce);
        claims.spawn(async move {
            barrier.wait().await;
            store.claim(&nonce, NOW + 60, NOW).await
        });
    }

    let mut winners = 0;
    while let Some(result) = claims.join_next().await {
        if result
            .expect("claim task completes")
            .expect("database claim")
        {
            winners += 1;
        }
    }
    assert_eq!(winners, 1);
}

/// Detects an in-process-only replay record that vanishes with its pool.
#[tokio::test]
async fn claim_survives_pool_recreation() {
    let database = migrated_store().await;
    let store = database.store;
    let nonce = next_nonce("recreated-pool");
    assert!(store.claim(&nonce, NOW + 60, NOW).await.unwrap());
    drop(store);

    let recreated = PostgresNonceStore::connect(&database.url).await.unwrap();
    assert!(!recreated.claim(&nonce, NOW + 60, NOW).await.unwrap());
}

/// Detects a `<=` expiry comparison that permits a replay at the expiry instant.
#[tokio::test]
async fn exact_expiry_blocks_and_next_second_reclaims() {
    let database = migrated_store().await;
    let store = database.store;
    let expires_at = NOW + 60;
    let nonce = next_nonce("exact-expiry");

    assert!(store.claim(&nonce, expires_at, NOW).await.unwrap());
    assert!(!store.claim(&nonce, expires_at, expires_at).await.unwrap());
    assert!(
        store
            .claim(&nonce, expires_at + 60, expires_at + 1)
            .await
            .unwrap()
    );
}

/// Detects missing embedded migrations or a database connection that cannot answer a simple query.
#[tokio::test]
async fn migration_schema_validation_and_ping_succeed() {
    let database = migrated_store().await;
    let store = database.store;
    store.schema_is_current().await.unwrap();
    store.ping().await.unwrap();

    let nonce = next_nonce("hashed-storage");
    assert!(store.claim(&nonce, NOW + 60, NOW).await.unwrap());
    let digest: [u8; 32] = Sha256::digest(nonce).into();
    let pool = PgPool::connect(&database.url).await.unwrap();
    let stored_digest: Vec<u8> = sqlx::query_scalar(
        "SELECT nonce_sha256 FROM spent_attestation_nonces WHERE nonce_sha256 = $1",
    )
    .bind(digest.to_vec())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stored_digest, digest);
}

/// Detects cleanup that removes more than its fixed maintenance batch.
#[tokio::test]
async fn cleanup_deletes_at_most_ten_thousand_expired_rows() {
    let database = migrated_store().await;
    let store = database.store;
    let pool = PgPool::connect(&database.url).await.unwrap();
    let claimed_at = NOW - 10;
    sqlx::query(
        "INSERT INTO spent_attestation_nonces (nonce_sha256, expires_at, claimed_at) \
         SELECT decode(lpad(to_hex(value), 64, '0'), 'hex'), $1, $2 \
         FROM generate_series(1, 10001) AS value",
    )
    .bind(NOW - 1)
    .bind(claimed_at)
    .execute(&pool)
    .await
    .unwrap();

    assert_eq!(store.prune_expired(NOW).await.unwrap(), 10_000);
    let remaining: i64 =
        sqlx::query_scalar("SELECT count(*) FROM spent_attestation_nonces WHERE claimed_at = $1")
            .bind(claimed_at)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(remaining, 1);
}

/// Detects cleanup that deletes a digest after its claim is renewed concurrently.
#[tokio::test]
async fn cleanup_preserves_a_claim_renewed_while_pruning() {
    let database = migrated_store().await;
    let pool = PgPool::connect(&database.url).await.unwrap();
    let nonce = next_nonce("renewed-during-prune");
    let digest: [u8; 32] = Sha256::digest(&nonce).into();

    assert!(
        database
            .store
            .claim(&nonce, NOW - 1, NOW - 2)
            .await
            .unwrap()
    );

    let claim_app = format!(
        "cp-postgres-claim-{}",
        NEXT_VALUE.fetch_add(1, Ordering::Relaxed)
    );
    let prune_app = format!(
        "cp-postgres-prune-{}",
        NEXT_VALUE.fetch_add(1, Ordering::Relaxed)
    );
    let claim_store = PostgresNonceStore::connect(&application_url(&database, &claim_app))
        .await
        .unwrap();
    let prune_store = PostgresNonceStore::connect(&application_url(&database, &prune_app))
        .await
        .unwrap();

    let mut blocker = PgConnection::connect(&database.url).await.unwrap();
    sqlx::query("BEGIN").execute(&mut blocker).await.unwrap();
    sqlx::query(
        "SELECT nonce_sha256 FROM spent_attestation_nonces \
         WHERE nonce_sha256 = $1 FOR UPDATE",
    )
    .bind(digest.to_vec())
    .execute(&mut blocker)
    .await
    .unwrap();

    let claim_nonce = nonce.clone();
    let claim = tokio::spawn(async move { claim_store.claim(&claim_nonce, NOW + 60, NOW).await });
    wait_until_waiting_on_lock(&pool, &claim_app).await;

    let mut prune = tokio::spawn(async move { prune_store.prune_expired(NOW).await });
    let prune_finished_while_locked = timeout(Duration::from_millis(250), &mut prune).await;
    let prune_waited_on_lock = prune_finished_while_locked.is_err();
    if prune_waited_on_lock {
        wait_until_waiting_on_lock(&pool, &prune_app).await;
    } else {
        assert_eq!(
            prune_finished_while_locked
                .expect("bounded prune completion")
                .expect("prune task completes")
                .expect("prune query succeeds"),
            0
        );
    }

    sqlx::query("COMMIT").execute(&mut blocker).await.unwrap();
    assert!(claim.await.unwrap().unwrap());
    if prune_waited_on_lock {
        assert_eq!(prune.await.unwrap().unwrap(), 1);
    }

    let expires_at: Option<i64> = sqlx::query_scalar(
        "SELECT expires_at FROM spent_attestation_nonces WHERE nonce_sha256 = $1",
    )
    .bind(digest.to_vec())
    .fetch_optional(&pool)
    .await
    .unwrap();
    assert_eq!(expires_at, Some(NOW + 60));
}
