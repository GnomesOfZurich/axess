//! A key/value store with a time to live per entry.
//!
//! [`Store<K, V>`](Store) is the get, put, delete and prune surface that the
//! session stores and `MemoryStore` implement. Serialisation belongs to
//! each backend, not to this trait.
//!
//! Stores that need more than a flat key/value put (`IdentityStore`,
//! `FactorStore`, `DeviceStore`, `SessionRegistry`) have their own traits:
//! they keep secondary indexes, set membership or revocation notices.

use std::future::Future;
use std::time::Duration;

#[cfg(any(test, feature = "memory"))]
pub mod memory;
#[cfg(any(test, feature = "memory"))]
pub use memory::MemoryStore;

/// A key/value store with a time to live per entry.
///
/// `MemoryStore` and the SQLite, PostgreSQL, MySQL and Valkey session
/// stores implement it. Operations beyond get, put, delete and prune
/// (`SessionStore::cycle`, `RefreshTokenStore::revoke_family`) live on the
/// domain traits.
pub trait Store<K, V>: Send + Sync + Clone + 'static
where
    K: Send + Sync + ?Sized,
    V: Send + Sync,
{
    /// The backend's error: [`StoreError`], or the backend's own type
    /// (`SqlStoreError`, `ValkeyStoreError`, `Infallible` for memory).
    type Error: std::error::Error + Send + Sync + 'static;

    /// Fetch the value for `key`. `Ok(None)` when the key is absent
    /// (including TTL-expired); `Err` only on backend failure.
    fn get(&self, key: &K) -> impl Future<Output = Result<Option<V>, Self::Error>> + Send;

    /// Insert or replace the value at `key` with the given TTL.
    fn put(
        &self,
        key: &K,
        value: &V,
        ttl: Duration,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Remove the entry at `key`. Idempotent; does not error if absent.
    fn delete(&self, key: &K) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Bulk-evict every TTL-expired entry. Returns the number reclaimed.
    /// Backends with native TTL eviction (Valkey/Redis) may implement
    /// this as a no-op returning `Ok(0)`; backends owning their own
    /// row table (SQLite, Postgres, in-memory) actually delete.
    fn prune_expired(&self) -> impl Future<Output = Result<u64, Self::Error>> + Send;
}

/// A store error that wraps the backend's native error `B`
/// (`sqlx::Error`, `fred::error::Error`).
///
/// For an adopter's own [`Store`]; the shipped stores use their own error
/// types.
#[derive(Debug, thiserror::Error)]
pub enum StoreError<B>
where
    B: std::error::Error + Send + Sync + 'static,
{
    /// Underlying backend reported an error (network, protocol,
    /// schema, …).
    #[error("backend: {0}")]
    Backend(#[source] B),
}
