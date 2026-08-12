//! Anti-replay for attestation challenge nonces.
//!
//! An attestation evidence blob is a bearer credential for exactly one key
//! release. Nothing inside it stops a party who observes it from presenting it
//! again while it is still inside its freshness window. The store below is
//! what makes a nonce single-use.
//!
//! # The atomicity requirement is the whole point
//!
//! The reference TypeScript implementation ran this as a `get` followed by a
//! `put` against an eventually-consistent key-value store, and documented the
//! resulting race as known. Two concurrent releases carrying the same evidence
//! both read "absent" and both proceed. [`NonceStore::claim`] is therefore
//! specified as a single atomic operation, not as a pair. A Postgres
//! implementation gets this for free from a unique constraint —
//! `INSERT ... ON CONFLICT DO NOTHING`, then test the affected row count. An
//! implementation that cannot make the claim atomic does not satisfy this
//! trait.
//!
//! # Expiry is an absolute instant, not a duration
//!
//! [`NonceStore::claim`] takes `expires_at`, not a TTL. That signature is
//! deliberate and it is load-bearing.
//!
//! The attestation gate accepts evidence while `|now - issued_at| <=
//! freshness` — a window anchored at `issued_at` and **symmetric**, so it is
//! `2 * freshness` wide. A retention computed as `claim_instant + freshness`
//! is anchored at the wrong point and is half the width it needs to be.
//! Whenever the first claim lands before `issued_at` — which is exactly the
//! negative clock skew the symmetric check exists to tolerate — the record
//! expires while the evidence is still acceptable, and the same blob releases
//! the DEK twice.
//!
//! Making the caller supply the absolute instant at which the evidence stops
//! being acceptable removes the chance to get that arithmetic wrong here. See
//! [`super::seal::replay_expires_at`].

use std::collections::HashMap;
use std::sync::Mutex;

/// Hard cap on retained records for [`InMemoryNonceStore`].
///
/// Every authenticated caller can write one record per request, and the claim
/// happens before the unwrap, so a caller holding no usable ciphertext can
/// still fill this map. Without a ceiling that is an unbounded memory lever
/// against the whole fleet. At the cap the store fails **closed**.
const MAX_ENTRIES: usize = 1_000_000;

/// Smallest map size that triggers a prune sweep.
const MIN_PRUNE_AT: usize = 1024;

/// A nonce store failed. Never carries the nonce itself.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum NonceStoreError {
    /// The backing store is unreachable, at capacity, or returned an error. A
    /// fault, not a denial — the caller must map this to 500 and must **not**
    /// treat it as "nonce is fresh". Failing open here would disable replay
    /// protection exactly when the store is under stress, which is when an
    /// attacker would choose to attack it.
    #[error("nonce store unavailable: {0}")]
    Unavailable(String),
}

/// Single-use enforcement for attestation challenge nonces.
#[async_trait::async_trait]
pub trait NonceStore: Send + Sync + std::fmt::Debug {
    /// Atomically record `nonce` as spent until `expires_at`.
    ///
    /// Returns `Ok(true)` if this call is the one that claimed it, and
    /// `Ok(false)` if it was already spent — that is, a replay.
    ///
    /// Implementations MUST perform the test and the insert as one atomic
    /// step. A read followed by a write is a race a concurrent replay wins.
    ///
    /// `expires_at` is the absolute unix timestamp at which the record may be
    /// dropped, and it must be the instant the evidence stops being
    /// acceptable to the gate — not `now + freshness`. See the module docs.
    /// A record must still block at exactly `expires_at`.
    ///
    /// # Errors
    ///
    /// Returns [`NonceStoreError`] if the backing store failed or is at
    /// capacity. A failure is never a successful claim.
    async fn claim(&self, nonce: &[u8], expires_at: i64, now: i64)
    -> Result<bool, NonceStoreError>;
}

/// Records held by [`InMemoryNonceStore`], plus the amortised prune cursor.
#[derive(Debug)]
struct Records {
    /// nonce bytes -> unix timestamp after which the record may be dropped.
    spent: HashMap<Vec<u8>, i64>,
    /// Map size at which the next prune sweep runs.
    prune_at: usize,
}

/// In-process [`NonceStore`] over a mutex-guarded map.
///
/// Correct for a single-replica deployment and for tests. It is **not**
/// correct across replicas: two control-plane processes hold independent maps,
/// so the same evidence can be spent once against each. The Postgres-backed
/// store that ARCH §18.7 calls for is what makes this safe horizontally, and
/// it is not written yet. Do not put this behind a load balancer.
#[derive(Debug)]
pub struct InMemoryNonceStore {
    records: Mutex<Records>,
}

impl Default for InMemoryNonceStore {
    fn default() -> Self {
        Self {
            records: Mutex::new(Records {
                spent: HashMap::new(),
                prune_at: MIN_PRUNE_AT,
            }),
        }
    }
}

impl InMemoryNonceStore {
    /// Construct an empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of retained records. Test helper.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.records.lock().map_or(0, |g| g.spent.len())
    }
}

#[async_trait::async_trait]
impl NonceStore for InMemoryNonceStore {
    async fn claim(
        &self,
        nonce: &[u8],
        expires_at: i64,
        now: i64,
    ) -> Result<bool, NonceStoreError> {
        let mut records = self
            .records
            .lock()
            .map_err(|_| NonceStoreError::Unavailable("nonce store mutex poisoned".to_owned()))?;

        // Prune on an amortised schedule rather than on every claim. A sweep
        // is O(n) under this lock, so running it per request makes throughput
        // collapse quadratically once the map is large — and the map size is
        // driven by a retention the caller influences.
        if records.spent.len() >= records.prune_at {
            records.spent.retain(|_, expires_at| *expires_at >= now);
            records.prune_at = records.spent.len().saturating_mul(2).max(MIN_PRUNE_AT);
        }

        // Fail closed at the ceiling. Returning an error rather than evicting
        // is deliberate: evicting a live record would silently permit the
        // replay this store exists to stop.
        if records.spent.len() >= MAX_ENTRIES {
            return Err(NonceStoreError::Unavailable(
                "nonce store at capacity".to_owned(),
            ));
        }

        // The test and the insert happen under one lock, with no await point
        // between them. This is the atomic step the trait contract demands.
        match records.spent.entry(nonce.to_vec()) {
            std::collections::hash_map::Entry::Occupied(existing) => {
                // A record whose expiry has passed but which the amortised
                // sweep has not yet removed must not block a fresh claim.
                if *existing.get() < now {
                    *existing.into_mut() = expires_at;
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
            std::collections::hash_map::Entry::Vacant(slot) => {
                slot.insert(expires_at);
                Ok(true)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::{InMemoryNonceStore, MIN_PRUNE_AT, NonceStore};

    const NOW: i64 = 1_700_000_000;

    #[tokio::test]
    async fn first_claim_succeeds_and_the_replay_fails() {
        let store = InMemoryNonceStore::new();

        assert!(store.claim(b"nonce-a", NOW + 300, NOW).await.unwrap());
        assert!(!store.claim(b"nonce-a", NOW + 300, NOW).await.unwrap());
        assert!(!store.claim(b"nonce-a", NOW + 300, NOW + 299).await.unwrap());
    }

    #[tokio::test]
    async fn distinct_nonces_do_not_collide() {
        let store = InMemoryNonceStore::new();

        assert!(store.claim(b"nonce-a", NOW + 300, NOW).await.unwrap());
        assert!(store.claim(b"nonce-b", NOW + 300, NOW).await.unwrap());
    }

    #[tokio::test]
    async fn a_record_is_reclaimable_only_after_its_expiry_instant() {
        let store = InMemoryNonceStore::new();
        let expires = NOW + 300;

        assert!(store.claim(b"nonce-a", expires, NOW).await.unwrap());
        // Still blocks at exactly the expiry instant.
        assert!(!store.claim(b"nonce-a", expires, expires).await.unwrap());
        // Reclaimable one second later.
        assert!(store.claim(b"nonce-a", expires, expires + 1).await.unwrap());
    }

    /// An expired record must not block a fresh claim even when the amortised
    /// sweep has not run. The sweep is a memory optimisation, never the thing
    /// that decides correctness.
    #[tokio::test]
    async fn an_expired_record_does_not_block_before_the_sweep_runs() {
        let store = InMemoryNonceStore::new();

        assert!(store.claim(b"nonce-a", NOW + 10, NOW).await.unwrap());
        // Well below MIN_PRUNE_AT, so no sweep has happened.
        assert!(store.len() < MIN_PRUNE_AT);
        assert!(store.claim(b"nonce-a", NOW + 310, NOW + 11).await.unwrap());
        // And the refreshed record blocks again.
        assert!(!store.claim(b"nonce-a", NOW + 310, NOW + 12).await.unwrap());
    }

    #[tokio::test]
    async fn expired_records_are_pruned_rather_than_accumulating() {
        let store = InMemoryNonceStore::new();

        for i in 0..MIN_PRUNE_AT {
            let nonce = i.to_le_bytes();
            assert!(store.claim(&nonce, NOW + 300, NOW).await.unwrap());
        }
        assert_eq!(store.len(), MIN_PRUNE_AT);

        // A claim past the retention triggers the sweep and drops the lot.
        assert!(
            store
                .claim(b"later", NOW + 10_000, NOW + 1_000)
                .await
                .unwrap()
        );
        assert_eq!(store.len(), 1);
    }

    /// Concurrent claims of one nonce produce exactly one winner.
    ///
    /// This is the property the reference implementation's get-then-put pair
    /// did not have.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_claims_of_one_nonce_yield_exactly_one_winner() {
        use std::sync::Arc;

        let store = Arc::new(InMemoryNonceStore::new());
        let mut tasks = Vec::new();

        for _ in 0..64 {
            let store = Arc::clone(&store);
            tasks.push(tokio::spawn(async move {
                store.claim(b"contended", NOW + 300, NOW).await.unwrap()
            }));
        }

        let mut winners = 0;
        for t in tasks {
            if t.await.unwrap() {
                winners += 1;
            }
        }

        assert_eq!(winners, 1, "exactly one claim must win");
    }
}
