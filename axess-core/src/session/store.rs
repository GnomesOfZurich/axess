//! Session storage and registry traits, plus in-memory implementations.

#[cfg(any(test, feature = "memory"))]
use crate::health::{HealthCheck, HealthStatus};
#[cfg(test)]
use crate::locked::lock;
use crate::session::{data::SessionData, id::SessionKey};
#[cfg(any(test, feature = "memory"))]
use crate::store::{MemoryStore, Store};
#[cfg(any(test, feature = "memory"))]
use std::future::Future;
#[cfg(any(test, feature = "memory"))]
use std::pin::Pin;
#[cfg(any(test, feature = "memory"))]
use std::sync::Arc;
#[cfg(any(test, feature = "memory"))]
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

// ── SessionStore ──────────────────────────────────────────────────────────────

/// What [`SessionStore::cycle`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum CycleOutcome {
    /// The data is stored under the new key and the old row is gone.
    Rotated,
    /// The old row was required but was not live (deleted or expired since
    /// the caller loaded it). Nothing was written.
    SessionGone,
    /// Only [`SessionStore::cycle_if_revision`] answers this: the old row
    /// holds another revision than the caller read, because a concurrent
    /// request wrote it. Nothing was written; read the row again and retry.
    Conflict,
}

/// What [`SessionStore::update_if_revision`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum ConditionalUpdate {
    /// The stored data carried the expected revision and was replaced.
    Written,
    /// A live row exists but holds another revision: a concurrent request
    /// wrote it since the caller loaded. Nothing was written.
    Conflict,
    /// No live row: the session was deleted or expired. Nothing was written.
    Gone,
}

/// Typed, async session storage backend.
///
/// Implementors:
#[cfg_attr(feature = "memory", doc = "[`MemorySessionStore`],")]
#[cfg_attr(not(feature = "memory"), doc = "`MemorySessionStore`,")]
/// `SqliteSessionStore`,
/// `PostgresSessionStore`, `MysqlSessionStore`, `ValkeySessionStore`.
///
/// All methods accept `&self`; implementations are expected to use
/// interior mutability (`Arc<RwLock<HashMap<...>>>` for memory, connection
/// pool for SQL/Valkey).
///
/// # A session is named by its key
///
/// Every method names a session by its [`SessionKey`], the SHA-256 of a
/// fixed tag and the session id, and no method receives the id: the id is
/// what a cookie carries, and a store that never sees it cannot hold a
/// value that would open a session. Store the key as its 64 characters
/// (`key.to_string()`) or its 32 bytes (`key.as_bytes()`), whole: a column
/// narrower than 64 characters, or a comparison that folds case or cuts
/// the text, can make two sessions one. The session layer computes the key
/// once from the verified cookie.
/// `testing::store_contract::assert_key_addressing_contract` holds a store
/// to this.
///
/// # Zero TTL
///
/// A zero `ttl` means the data is already expired, and no shipped store
/// keeps anything for it: [`save`](Self::save) removes the row under the key,
/// [`update`](Self::update) removes it and reports `false`,
/// [`update_if_revision`](Self::update_if_revision) removes the row whose
/// revision matched and reports [`ConditionalUpdate::Gone`] (another
/// revision is still a [`ConditionalUpdate::Conflict`], and removes
/// nothing), and [`cycle`](Self::cycle) removes both rows and reports
/// [`CycleOutcome::SessionGone`], whether or not the old row was required.
/// An adopter's store should do the same: a session the layer meant to end
/// at once must not stay loadable until an older, longer expiry runs out.
pub trait SessionStore: Send + Sync + Clone + 'static {
    /// The error type returned by storage operations.
    type Error: std::error::Error + Send + Sync + 'static;

    /// Load the session data stored under `key`. Returns `None` if the
    /// session does not exist or has expired.
    fn load(
        &self,
        key: &SessionKey,
    ) -> impl std::future::Future<Output = Result<Option<SessionData>, Self::Error>> + Send;

    /// Whether `error`, answered by [`load`](Self::load), says that the one
    /// row asked for cannot be read (it does not open or decode), by a store
    /// that answers otherwise.
    ///
    /// Such a session is lost: the request runs as a guest's and its user
    /// signs in again. An error of the store itself says nothing of the
    /// session: the request runs as a guest's too, and a gate answers it 503
    /// and not as signed out. A store whose rows always read answers `false`.
    /// Required, so that a store wrapped around another cannot answer for it
    /// without asking it.
    fn is_unreadable_row(error: &Self::Error) -> bool;

    /// Persist session data with a time-to-live.
    fn save(
        &self,
        key: &SessionKey,
        data: &SessionData,
        ttl: Duration,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send;

    /// Delete the session. Idempotent; does not error if the session is absent.
    fn delete(
        &self,
        key: &SessionKey,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send;

    /// Replace the data of a session that is still stored.
    ///
    /// Returns `Ok(true)` when a live (stored, unexpired) row under `key` was
    /// replaced, and `Ok(false)` when there is none: the session was deleted
    /// (logout, administrator revocation, front-channel logout) or expired
    /// since the caller loaded it. In the `false` case nothing is written, so
    /// a request that was in flight while its session was ended cannot bring
    /// the session back. [`save`](Self::save) stays the way to create a row.
    ///
    /// The check and the write are one atomic step in every shipped backend
    /// (an `UPDATE ... WHERE`, a `SET ... XX`, a guarded map entry).
    fn update(
        &self,
        key: &SessionKey,
        data: &SessionData,
        ttl: Duration,
    ) -> impl std::future::Future<Output = Result<bool, Self::Error>> + Send;

    /// Replace the data of a live session only while the stored data still
    /// carries `expected_revision` ([`SessionData::revision`]).
    ///
    /// The compare-and-swap behind single-use session state: two requests
    /// that loaded the same revision cannot both write, so only one of them
    /// consumes a one-shot value. The loser gets
    /// [`ConditionalUpdate::Conflict`] and nothing is written; a row that no
    /// longer exists is [`ConditionalUpdate::Gone`].
    ///
    /// The comparison and the write are one atomic step in every shipped
    /// backend: the SQL stores replace the row only while it still holds the
    /// bytes that were compared, Valkey runs a script (so a deployment
    /// without scripting gets an error, never a weaker compare), and the
    /// memory store holds the entry's lock. The revision is what decides: a
    /// concurrent load's re-seal of the row changes its bytes and keeps its
    /// revision, so a write that found other bytes reads the row again and
    /// is retried while the revision still matches.
    fn update_if_revision(
        &self,
        key: &SessionKey,
        expected_revision: u64,
        data: &SessionData,
        ttl: Duration,
    ) -> impl std::future::Future<Output = Result<ConditionalUpdate, Self::Error>> + Send;

    /// Atomically delete the old session row and store the data under the
    /// caller-supplied new key.
    ///
    /// Used for session fixation prevention. The new key is supplied by the
    /// caller (rather than minted by the store) so that handler-side code
    /// can register the *post-rotation* session with `SessionRegistry` *before*
    /// the layer persists the rotation; without this ordering, every
    /// authenticated request fails its next `is_valid` check because the
    /// registry holds the pre-cycle session while the cookie carries the
    /// post-cycle one. See the internal `SessionInner::rotate_id` helper.
    ///
    /// `require_old` says whether the old row must still be live. The layer
    /// passes `true` when the request ran under a stored session, so a
    /// rotation that races a logout does not carry the authenticated data
    /// over to the new key: the delete of the old row decides, and when it
    /// removed nothing the call returns [`CycleOutcome::SessionGone`] and
    /// writes nothing. With `require_old == false` (a login on a fresh
    /// guest whose session was never stored) the old row may be absent and the
    /// new row is always written.
    ///
    /// A failed write MUST leave the caller able to fail closed: after any
    /// error the layer deletes the rows under both keys (it leaves the old
    /// one only when the audit row of the ending could not be written), so
    /// a backend that cannot keep the old row on failure (the Valkey
    /// fallback) does not weaken the guarantee, and neither does one that
    /// wrote the new row before it failed. Transactional backends (SQL) do
    /// the delete and the write in one transaction; Valkey runs one script
    /// where scripting is on and the two keys share a cluster slot, and
    /// otherwise deletes the old key and then writes the new one. Writing
    /// the new key must be idempotent: a retry of the same rotation succeeds.
    ///
    /// When the store does not answer, and nothing says whether this call or
    /// another request removed the old row, the layer records the ending of
    /// the session and ends it: the person signs in again, and nobody goes on
    /// with a session whose row is in doubt.
    ///
    /// # Orphan window
    ///
    /// There is a narrow race where `cycle` commits successfully but the
    /// task is cancelled (or the connection drops) before the new cookie is
    /// returned to the client. The new row exists but no client knows
    /// about it. The row is bounded by the session TTL (it dies on its
    /// own); applications that want to reclaim the storage faster
    /// should call [`prune_expired`](Self::prune_expired) on startup
    /// and on a schedule.
    fn cycle(
        &self,
        old: &SessionKey,
        new: &SessionKey,
        data: &SessionData,
        ttl: Duration,
        require_old: bool,
    ) -> impl std::future::Future<Output = Result<CycleOutcome, Self::Error>> + Send;

    /// [`cycle`](Self::cycle), but only while the old row still holds
    /// `expected_revision`: a concurrent write between the caller's read and
    /// the rotation answers [`CycleOutcome::Conflict`] and writes nothing, so
    /// the caller can merge what was written and try again instead of
    /// carrying a copy that lost it to the new key. An old row that is not
    /// live is [`CycleOutcome::SessionGone`] when `require_old` says it must
    /// be, as for `cycle`.
    ///
    /// The shipped stores make the check part of the removal of the old row,
    /// so no write can land between them. The default reads the row and then
    /// calls `cycle`, which leaves that window open: a store that can compare
    /// the revision as part of its own delete should override it.
    fn cycle_if_revision(
        &self,
        old: &SessionKey,
        new: &SessionKey,
        data: &SessionData,
        ttl: Duration,
        require_old: bool,
        expected_revision: u64,
    ) -> impl std::future::Future<Output = Result<CycleOutcome, Self::Error>> + Send {
        async move {
            if let Some(row) = self.load(old).await?
                && row.revision != expected_revision
            {
                return Ok(CycleOutcome::Conflict);
            }
            self.cycle(old, new, data, ttl, require_old).await
        }
    }

    /// The most bytes a session row may take in this store, sealed as it is
    /// written; `None`, the default, for a store that states no limit.
    ///
    /// The session layer reads it once, when an assembly takes the sessions.
    /// A custom-data cap
    /// ([`with_max_custom_bytes`](crate::session::Sessions::with_max_custom_bytes))
    /// that does not fit in such a row beside the most the library itself
    /// puts there is refused then, and afterwards every edit of a session's
    /// custom data is measured against what the row has left, so that an
    /// edit the session accepts is one the store takes.
    ///
    /// The layer measures a row as the shipped stores write it, in
    /// MessagePack; a build with none of them takes the most that encoding
    /// can need, two and a half times the length as JSON. A store that
    /// refuses large rows and writes another
    /// encoding answers with what its limit holds of that measure. A store
    /// wrapped around another hands the inner store's answer on. Its error
    /// names the inner store's as its
    /// [`source`](std::error::Error::source) (`#[source]` or `#[from]` with a
    /// message of its own, not `#[error(transparent)]`), so that a refusal for
    /// the size is logged and counted as one.
    fn max_row_bytes(&self) -> Option<usize> {
        None
    }

    /// Bulk-delete every session row whose TTL has elapsed.
    /// Returns the number of rows reclaimed.
    ///
    /// Provides a cheap recovery path for orphans created by a cancelled
    /// [`cycle`](Self::cycle) (the row exists in the store but no client
    /// holds its cookie); those rows naturally die at TTL, and this method
    /// is what an operator runs to evict them sooner. Recommended cadence:
    /// once on application startup, then every TTL window.
    ///
    /// # Required
    ///
    /// Every `SessionStore` MUST implement this; there is no safe
    /// default. A silent `Ok(0)` would let a misconfigured deployment
    /// believe eviction is running while sessions accumulate forever.
    /// Backends that rely on the underlying datastore for TTL eviction
    /// (Valkey/Redis) implement this as a documented no-op returning
    /// `Ok(0)`. Backends with their own row table (SQLite, Postgres,
    /// in-memory) actually delete.
    fn prune_expired(&self) -> impl std::future::Future<Output = Result<u64, Self::Error>> + Send;

    /// Return active (non-expired) sessions for the given user, newest
    /// first, each with the key it is stored under.
    ///
    /// `limit` caps how many entries are returned; pass a small value
    /// (e.g. 100) for admin "view active devices" pages, since a malicious
    /// or curious caller could otherwise scan every session for a
    /// high-cardinality user.
    ///
    /// # Required
    ///
    /// A backend that can answer the query efficiently (typically by
    /// indexing a denormalised `user_id` column extracted from
    /// [`SessionData::auth_state`] at write time, or by holding the data
    /// in memory) lists the sessions. A backend that cannot returns its own
    /// error saying so: the SQL stores return
    /// `SqlStoreError::Unsupported`, never an empty list, because "does not
    /// enumerate" and "the user has no sessions" must not look alike.
    ///
    /// # Use cases
    ///
    /// - **"Devices" UI**: on a backend that lists, let a user see their own
    ///   active sessions (mobile / desktop / tablet) and selectively log out.
    ///
    /// # Not for revocation or limits
    ///
    /// **Do not build breach response or the concurrent-session cap on
    /// this.** Most in-tree backends cannot list (their sessions are
    /// encrypted blobs named by a [`SessionKey`], with the `user_id` inside the
    /// ciphertext, and a scan would decrypt every row). To end a user's
    /// sessions use [`SessionRegistry::invalidate_user`] (or
    /// [`invalidate_session`](SessionRegistry::invalidate_session)); to list
    /// them use [`SessionRegistry::active_sessions`], which every registry
    /// must implement and which drives concurrent-session-limit enforcement.
    fn find_sessions_for_user(
        &self,
        user_id: &crate::authn::ids::UserId,
        limit: usize,
    ) -> impl std::future::Future<Output = Result<Vec<(SessionKey, SessionData)>, Self::Error>> + Send;
}

#[cfg(any(
    test,
    feature = "memory",
    feature = "sqlite",
    feature = "sqlite-unbundled",
    feature = "postgres",
    feature = "mysql",
    feature = "valkey"
))]
pub(crate) mod cas;
mod handles;
mod registry;
pub(crate) use handles::note_revocation;
pub use handles::{
    OtherSessionsEnded, RevocationError, SessionLiveness, SessionRegistryAdapter,
    SessionRegistryHandle, SessionRevoker,
};
pub use registry::{
    Admission, CutOff, MAX_MOVE_RECORDS_PER_USER, MissedNotice, MoveOutcome, RegisterOutcome,
    SessionRegistry, StandOutcome,
};
#[cfg(any(test, feature = "memory", feature = "valkey"))]
pub(crate) use registry::{entry_lifetime, stamp_due_after};

// ── MemorySessionStore ────────────────────────────────────────────────────────
//
// The in-memory store + registry below are gated behind
// `#[cfg(any(test, feature = "memory"))]` so production builds that don't
// opt in cannot accidentally ship `MemorySessionStore` / `MemorySessionRegistry`
//; both are dev/test-only (data lost on restart, no cross-node coordination).
// `cfg(test)` keeps them available for the in-crate test suite without
// requiring `--features memory` on every `cargo test` invocation.

/// In-memory session store backed by one `RwLock<HashMap>`.
///
/// # Lock granularity
///
/// One lock covers the whole table: reads (`load`, `snapshot`) share it,
/// every write takes it alone, and the purge that runs every 1024 writes
/// holds it for a full scan. That is the right trade at test and
/// single-node sizes and the wrong one for a contended server, which is
/// not what this store is for.
///
/// **For testing and single-node development only.** Not suitable for production:
/// - Data is lost on process restart.
/// - No encryption at rest.
///
/// Expired sessions are automatically purged every 1024 write operations.
/// Call [`MemorySessionStore::purge_expired`] for on-demand cleanup.
///
/// # Time injection
///
/// Stores each entry's expiry as `Timestamp` read from the injected
/// [`Clock`](axess_clock::Clock) (default
/// [`SystemClock`](axess_clock::SystemClock)). DST tests can
/// drive expiry deterministically by constructing the store with
/// [`with_clock`](Self::with_clock) and a `MockClock`.
/// In-memory session store. Suitable for tests and single-process
/// examples; not durable across restarts and not shared across nodes.
///
/// Thin newtype around [`MemoryStore<SessionKey, SessionData>`] (the
/// shared [`Store<K, V>`] backend from
/// [`axess_core::store`](crate::store)). The session-domain
/// `SessionStore::cycle` lives on this wrapper because `Store<K, V>`
/// has no equivalent (cycle is a session-domain rename primitive, not
/// a kv primitive); everything else delegates to the inner backend.
#[cfg(any(test, feature = "memory"))]
#[derive(Clone)]
pub struct MemorySessionStore {
    inner: MemoryStore<SessionKey, SessionData>,
    /// Write counter for lazy auto-purge scheduling. Sits outside the
    /// shared backend because auto-purge is a session-specific
    /// ergonomic; backends like `MemoryStore` leave eviction to the
    /// caller.
    write_count: Arc<AtomicU64>,
}

#[cfg(any(test, feature = "memory"))]
impl Default for MemorySessionStore {
    fn default() -> Self {
        Self {
            inner: MemoryStore::new(),
            write_count: Arc::new(AtomicU64::new(0)),
        }
    }
}

#[cfg(any(test, feature = "memory"))]
impl MemorySessionStore {
    /// Create an empty in-memory session store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Inject a [`Clock`](axess_clock::Clock) for deterministic
    /// simulation testing. In production, leave at the default
    /// [`SystemClock`](axess_clock::SystemClock). Flows through to
    /// the underlying [`MemoryStore`] so TTL bookkeeping uses the
    /// same time source.
    pub fn with_clock(mut self, clock: Arc<dyn axess_clock::Clock>) -> Self {
        self.inner = self.inner.with_clock(clock);
        self
    }

    /// Remove all expired sessions. Call from a background task or let
    /// the auto-purge handle it (runs every 1024 writes).
    pub fn purge_expired(&self) {
        self.inner.prune_expired_sync();
    }

    /// Conditionally run auto-purge every 1024 writes.
    fn maybe_auto_purge(&self) {
        let count = self.write_count.fetch_add(1, Ordering::Relaxed);
        if count.is_multiple_of(1024) && !self.inner.is_empty() {
            self.purge_expired();
        }
    }
}

/// Infallible error for the in-memory store: `MemoryStore<K, V>` holds
/// values by clone and never serialises, so none of its operations can
/// fail.
#[cfg(any(test, feature = "memory"))]
pub type MemoryStoreError = std::convert::Infallible;

#[cfg(any(test, feature = "memory"))]
impl SessionStore for MemorySessionStore {
    type Error = MemoryStoreError;

    fn is_unreadable_row(_: &Self::Error) -> bool {
        false
    }

    async fn load(&self, key: &SessionKey) -> Result<Option<SessionData>, Self::Error> {
        self.inner.get(key).await
    }

    async fn save(
        &self,
        key: &SessionKey,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<(), Self::Error> {
        if ttl.is_zero() {
            // Already expired: nothing may be stored, and a previous entry
            // under this key must not outlive the expiry it was just given.
            return self.inner.delete(key).await;
        }
        self.inner.put(key, data, ttl).await?;
        self.maybe_auto_purge();
        Ok(())
    }

    async fn delete(&self, key: &SessionKey) -> Result<(), Self::Error> {
        self.inner.delete(key).await
    }

    async fn find_sessions_for_user(
        &self,
        user_id: &crate::authn::ids::UserId,
        limit: usize,
    ) -> Result<Vec<(SessionKey, SessionData)>, Self::Error> {
        let mut found: Vec<(SessionKey, SessionData)> = self
            .inner
            .snapshot()
            .into_iter()
            .filter(|(_, data)| data.auth_state.pending_user_id() == Some(user_id))
            .collect();
        found.sort_by_key(|found| std::cmp::Reverse(found.1.touched_at));
        found.truncate(limit);
        Ok(found)
    }

    async fn update(
        &self,
        key: &SessionKey,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<bool, Self::Error> {
        if ttl.is_zero() {
            // Already expired: nothing may stay stored under this key.
            self.inner.remove_live(key);
            return Ok(false);
        }
        let replaced = self.inner.replace_live(key, data, ttl);
        if replaced {
            self.maybe_auto_purge();
        }
        Ok(replaced)
    }

    async fn update_if_revision(
        &self,
        key: &SessionKey,
        expected_revision: u64,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<ConditionalUpdate, Self::Error> {
        cas::cas_by_revision(self, key, expected_revision, data, ttl).await
    }

    async fn cycle(
        &self,
        old: &SessionKey,
        new: &SessionKey,
        data: &SessionData,
        ttl: Duration,
        require_old: bool,
    ) -> Result<CycleOutcome, Self::Error> {
        if ttl.is_zero() {
            // Already expired: the rotated session is stored nowhere, so both
            // entries go and the session is reported gone, never as rotated.
            self.inner.remove_live(old);
            self.inner.remove_live(new);
            return Ok(CycleOutcome::SessionGone);
        }
        // The removal of the old row decides: `remove_live` takes the entry
        // out of the map in one step, so of two racing rotations (or a
        // rotation and a logout) exactly one sees a live row. Same key: the
        // row is replaced in place, never removed.
        if old == new {
            if require_old {
                return Ok(if self.inner.replace_live(new, data, ttl) {
                    CycleOutcome::Rotated
                } else {
                    CycleOutcome::SessionGone
                });
            }
        } else {
            let was_live = self.inner.remove_live(old);
            if require_old && !was_live {
                return Ok(CycleOutcome::SessionGone);
            }
        }
        self.inner.put(new, data, ttl).await?;
        self.maybe_auto_purge();
        Ok(CycleOutcome::Rotated)
    }

    async fn cycle_if_revision(
        &self,
        old: &SessionKey,
        new: &SessionKey,
        data: &SessionData,
        ttl: Duration,
        require_old: bool,
        expected_revision: u64,
    ) -> Result<CycleOutcome, Self::Error> {
        cas::cycle_by_revision(self, old, new, data, ttl, require_old, expected_revision).await
    }

    async fn prune_expired(&self) -> Result<u64, Self::Error> {
        self.inner.prune_expired().await
    }
}

/// The in-memory store compares the stored revision: its entries are values,
/// replaced in one step under the map's lock.
#[cfg(any(test, feature = "memory"))]
impl cas::CasRow for MemorySessionStore {
    type Seen = u64;
    type Error = MemoryStoreError;

    async fn read(&self, key: &SessionKey) -> Result<Option<(u64, u64)>, Self::Error> {
        Ok(self.inner.get(key).await?.map(|d| (d.revision, d.revision)))
    }

    async fn delete_if(&self, key: &SessionKey, seen: &u64) -> Result<cas::CasWrite, Self::Error> {
        Ok(cas_outcome(
            self.inner.remove_live_if(key, |d| d.revision == *seen),
        ))
    }

    async fn replace_if(
        &self,
        key: &SessionKey,
        seen: &u64,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<cas::CasWrite, Self::Error> {
        let written = cas_outcome(
            self.inner
                .replace_live_if(key, data, ttl, |d| d.revision == *seen),
        );
        if matches!(written, cas::CasWrite::Done) {
            self.maybe_auto_purge();
        }
        Ok(written)
    }

    async fn move_if(
        &self,
        old: &SessionKey,
        seen: &u64,
        new: &SessionKey,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<cas::CasWrite, Self::Error> {
        let removed = self.delete_if(old, seen).await?;
        if matches!(removed, cas::CasWrite::Done) {
            self.save(new, data, ttl).await?;
        }
        Ok(removed)
    }
}

/// A conditional step of the in-memory store: `None` for no live entry,
/// otherwise whether the entry matched and the step ran.
#[cfg(any(test, feature = "memory"))]
fn cas_outcome(step: Option<bool>) -> cas::CasWrite {
    match step {
        None => cas::CasWrite::Gone,
        Some(true) => cas::CasWrite::Done,
        Some(false) => cas::CasWrite::Missed,
    }
}

#[cfg(any(test, feature = "memory"))]
impl HealthCheck for MemorySessionStore {
    fn check(&self) -> Pin<Box<dyn Future<Output = HealthStatus> + Send + '_>> {
        Box::pin(async { HealthStatus::Healthy })
    }
}

#[cfg(any(test, feature = "memory"))]
mod memory_registry;
#[cfg(any(test, feature = "memory"))]
pub use memory_registry::{MemoryRegistryError, MemorySessionRegistry};

#[cfg(test)]
mod memory_store_clock_tests;

#[cfg(test)]
mod memory_registry_tests;

#[cfg(test)]
pub(crate) mod revival_tests;
