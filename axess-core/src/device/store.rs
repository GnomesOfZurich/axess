//! [`DeviceStore`] trait + [`MemoryDeviceStore`] in-memory backend.
//!
//! Mirrors the shape of [`SessionStore`](crate::session::SessionStore): an
//! associated `Error` type, async methods using return-position `impl Future`,
//! and an in-memory implementation suitable for tests and single-node examples.
//!
//! The retention sweep ([`DeviceStore::sweep`]) implements the full
//! three-stage demotion ladder.

use crate::authn::ids::{DeviceId, TenantId, UserId};
use crate::device::types::{Device, DeviceBinding, DeviceTrustLevel, FingerprintHash};
use axess_clock::Timestamp;
use std::future::Future;
use std::time::Duration;

mod memory;

pub use memory::{MemoryDeviceStore, MemoryDeviceStoreError};

/// How many of a user's devices the default
/// [`DeviceStore::find_by_fingerprint_for_user`] asks for first; it asks for
/// twice as many again until it finds the device or the user has no more.
pub const OWN_DEVICE_SCAN_LIMIT: usize = 100;

// ── DeviceStore trait ─────────────────────────────────────────────────────────

/// Typed, async device-identity backend.
///
/// Implementors: [`MemoryDeviceStore`], `SqliteDeviceStore`,
/// `PostgresDeviceStore`, `MysqlDeviceStore`, `ValkeyDeviceStore`.
///
/// All methods accept `&self`; implementations use interior mutability
/// (`Arc<Mutex<HashMap<…>>>` for memory, connection pool for SQL/Valkey).
///
/// Every timestamp a store writes is a whole second, and every comparison a
/// store makes on one (the newest sighting, whether a sighting moves
/// `last_seen_at`, the sweep windows) is on whole seconds, so the same rows
/// give the same answers on every backend whatever the sub-second part of
/// the instants a caller passes.
pub trait DeviceStore: Send + Sync + Clone + 'static {
    /// The error type returned by storage operations.
    type Error: std::error::Error + Send + Sync + 'static;

    /// Load the device by id. Returns `None` if absent.
    fn load(
        &self,
        tenant_id: &TenantId,
        id: &DeviceId,
    ) -> impl Future<Output = Result<Option<Device>, Self::Error>> + Send;

    /// Load the device by id from the authoritative store, never from a
    /// cache.
    ///
    /// What a decision that a stale row would get wrong reads: the refresh
    /// device check, where a revocation another instance made must stop the
    /// next refresh and not the one after the cache expires. A store with no
    /// cache of its own forwards to [`load`](Self::load);
    /// [`CachedDeviceStore`](crate::device::CachedDeviceStore) reads through
    /// to its backing store, and a store wrapped around it forwards to the
    /// cache's `load_fresh`. The method has no default, so a wrapper cannot
    /// fall back to a cached read without saying so.
    fn load_fresh(
        &self,
        tenant_id: &TenantId,
        id: &DeviceId,
    ) -> impl Future<Output = Result<Option<Device>, Self::Error>> + Send;

    /// Look up a device by its keyed fingerprint within a tenant. Read by
    /// a lookup by fingerprint (`DeviceLifecycleService::ensure_device`)
    /// only: a resolution by the device token loads the row by its id and
    /// never calls this. Collisions must be vanishingly rare given a
    /// per-tenant HMAC key, but implementations MUST scope the query by
    /// `tenant_id` to prevent cross-tenant correlation.
    fn find_by_fingerprint(
        &self,
        tenant_id: &TenantId,
        hash: &FingerprintHash,
    ) -> impl Future<Output = Result<Option<Device>, Self::Error>> + Send;

    /// Look up the device `user_id` owns that carries `hash`, newest-sighted
    /// first when several do. Unlike [`find_by_fingerprint`](Self::find_by_fingerprint),
    /// which returns one row for the whole tenant (possibly another user's),
    /// this finds the caller's own device however many devices the user has.
    ///
    /// The default implementation asks `find_for_user` for the user's
    /// [`OWN_DEVICE_SCAN_LIMIT`] most recently seen devices and, when the
    /// device is not among them, for twice as many, until it is found or the
    /// user has no more devices, so it never misses an older match. Backends
    /// SHOULD override it with an indexed query on
    /// `(tenant, user, fingerprint)`.
    fn find_by_fingerprint_for_user(
        &self,
        tenant_id: &TenantId,
        user_id: &UserId,
        hash: &FingerprintHash,
    ) -> impl Future<Output = Result<Option<Device>, Self::Error>> + Send {
        async move {
            let mut fetch = OWN_DEVICE_SCAN_LIMIT;
            loop {
                let rows = self.find_for_user(tenant_id, user_id, fetch).await?;
                let exhausted = rows.len() < fetch;
                if let Some(found) = rows.into_iter().find(|d| d.fingerprint_hash == *hash) {
                    return Ok(Some(found));
                }
                if exhausted {
                    return Ok(None);
                }
                fetch = fetch.saturating_mul(2);
            }
        }
    }

    /// List active devices for a user, newest-sighted first. `limit` caps
    /// the result so a high-cardinality user doesn't blow up
    /// device-management UIs.
    ///
    /// Returns every device regardless of trust level. Callers driving a
    /// device-management UI should filter to `trust_level != Revoked`, or
    /// use [`find_active_for_user`](Self::find_active_for_user) which
    /// applies that filter at the store layer.
    fn find_for_user(
        &self,
        tenant_id: &TenantId,
        user_id: &UserId,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<Device>, Self::Error>> + Send;

    /// Same as [`find_for_user`](Self::find_for_user) but excludes
    /// `Revoked` rows, and returns up to `limit` of the remaining ones.
    /// The default implementation asks `find_for_user` for more rows
    /// until `limit` active ones are found or the user has no more
    /// devices, so revoked devices never use up the limit. SQL backends
    /// SHOULD override with a `WHERE trust_level != 'Revoked'` clause
    /// that the optimiser can use against the trust-level index.
    fn find_active_for_user(
        &self,
        tenant_id: &TenantId,
        user_id: &UserId,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<Device>, Self::Error>> + Send {
        async move {
            if limit == 0 {
                return Ok(Vec::new());
            }
            let mut fetch = limit;
            loop {
                let mut rows = self.find_for_user(tenant_id, user_id, fetch).await?;
                let exhausted = rows.len() < fetch;
                rows.retain(|d| d.trust_level != DeviceTrustLevel::Revoked);
                if rows.len() >= limit || exhausted {
                    rows.truncate(limit);
                    return Ok(rows);
                }
                fetch = fetch.saturating_mul(2);
            }
        }
    }

    /// Find every device in `tenant` carrying a
    /// [`DeviceBinding::Refresh { family_id }`](crate::device::types::DeviceBinding::Refresh)
    /// matching the supplied `family_id`. Used by the refresh-cascade
    /// path to convert "this refresh-token family was compromised"
    /// into the list of [`Device`]s to revoke.
    ///
    /// Implementations MUST scope by `tenant_id` to prevent cross-
    /// tenant leakage and SHOULD scan or index on the `Refresh`
    /// binding variant only.
    fn find_by_refresh_family(
        &self,
        tenant_id: &TenantId,
        family_id: &str,
    ) -> impl Future<Output = Result<Vec<Device>, Self::Error>> + Send;

    /// Persist a new device row, or overwrite an existing one. Idempotent.
    ///
    /// `now` is the time of the write. A backend that expires rows by
    /// age derives the row's lifetime from it, so the store never reads the
    /// wall clock itself, and it is also the `revoked_at` a
    /// [`DeviceTrustLevel::Revoked`] row gets when the caller left it
    /// `None`, so a revoked row always has a grace clock and the sweep can
    /// purge it.
    ///
    /// A save never changes a stored [`DeviceTrustLevel::Revoked`] row: a
    /// `Device` loaded before a revocation and saved after it leaves the
    /// revoked row as it is, and a save of a revoked copy does not rewrite
    /// the row's `revoked_at` or bindings either. Reinstating a revoked
    /// device is an explicit [`set_trust_level`](Self::set_trust_level).
    fn save(
        &self,
        device: &Device,
        now: Timestamp,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Insert `device` as a new row unless a live device of its tenant,
    /// fingerprint and owner already exists, and return the device that
    /// exists after the call: `device` itself when it was inserted, or the
    /// existing one (newest-sighted first, then the smaller id) when it was
    /// not.
    ///
    /// Live is every level but [`DeviceTrustLevel::Revoked`]. The owner is
    /// compared exactly, so an unowned device (made during a guest request)
    /// and one owned by a user are different keys. `now` is the time of the
    /// write, as for [`save`](Self::save).
    ///
    /// This is the create step of the lifecycle's `ensure_device`: two
    /// requests that both missed the lookup and both create must end on one
    /// device. An implementation makes the check and the insert one step per
    /// `(tenant, fingerprint, owner)` (a per-key lock, a serialised
    /// transaction, a conditional script), so that of two concurrent calls
    /// exactly one inserts and the other returns the inserted row. There is
    /// no provided implementation: a save followed by a re-read cannot give
    /// that guarantee, and a store that inherited one would leave two
    /// devices behind without a compile error.
    fn create_or_find(
        &self,
        device: &Device,
        now: Timestamp,
    ) -> impl Future<Output = Result<Device, Self::Error>> + Send;

    /// Touch the `last_seen_at` timestamp for the given device.
    /// Implementations SHOULD perform this as a single UPDATE rather than
    /// a load-modify-save round trip.
    ///
    /// The write is monotonic: `last_seen_at` becomes the later of its
    /// stored value and `now`, so a late or out-of-order request never moves
    /// it backwards. A [`DeviceTrustLevel::Revoked`] row is not touched (a
    /// sighting cannot extend a revoked device) and the call still succeeds.
    /// A missing device is an error.
    ///
    /// Returns the trust level the row had when the sighting was applied (or
    /// skipped): [`DeviceTrustLevel::Revoked`] means the row is revoked and
    /// was not touched, including when it was revoked after the caller last
    /// loaded it. A caller that reports a device's level after a sighting
    /// reports this value, not the level it read earlier.
    fn record_sighting(
        &self,
        tenant_id: &TenantId,
        id: &DeviceId,
        now: Timestamp,
    ) -> impl Future<Output = Result<DeviceTrustLevel, Self::Error>> + Send;

    /// Set the trust level. Drives transitions across the
    /// [`DeviceTrustLevel`] ladder. Setting to
    /// [`DeviceTrustLevel::Revoked`] also stamps `revoked_at = now`, except
    /// on a row that is already revoked, which keeps its original
    /// `revoked_at` so repeating a revocation does not restart the purge
    /// grace clock. A missing device is an error, as it is for
    /// [`record_sighting`](Self::record_sighting), and no row is written.
    fn set_trust_level(
        &self,
        tenant_id: &TenantId,
        id: &DeviceId,
        level: DeviceTrustLevel,
        now: Timestamp,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Set the trust level to `level` only if the row is currently at
    /// `expected`; a compare-and-set, so a transition decided from an
    /// earlier read cannot overwrite a change made in between (most
    /// importantly a revocation).
    ///
    /// Returns [`TrustTransition::Applied`] when the row was at `expected`
    /// and is now at `level` (with `revoked_at` stamped or cleared exactly
    /// as [`set_trust_level`](Self::set_trust_level) does),
    /// [`TrustTransition::Refused`] carrying the level actually found when
    /// it was not, and [`TrustTransition::Missing`] when no such device
    /// exists.
    ///
    /// Required, with no provided body. The body the trait could offer is a
    /// load followed by an unconditional
    /// [`set_trust_level`](Self::set_trust_level): two steps, so a
    /// revocation that lands between them is written over (the login-time
    /// promotion of a device relies on this method for exactly that), and
    /// two transitions decided from one read both report `Applied`.
    /// Implement it as one conditional write in the storage engine (`UPDATE
    /// ... SET trust_level = ? WHERE trust_level = ?`, a script, or a write
    /// under the lock the comparison was made under). A store wrapped around
    /// another forwards it.
    fn set_trust_level_if(
        &self,
        tenant_id: &TenantId,
        id: &DeviceId,
        expected: DeviceTrustLevel,
        level: DeviceTrustLevel,
        now: Timestamp,
    ) -> impl Future<Output = Result<TrustTransition, Self::Error>> + Send;

    /// Replace the device's bindings with `bindings`, only if they are
    /// still exactly `expected`, and nothing else; never on a
    /// [`DeviceTrustLevel::Revoked`] device. A compare-and-swap on the
    /// bindings: two editors that each read the row, changed it and wrote it
    /// back cannot both succeed, so neither loses the other's change, and
    /// unlike [`save`](Self::save) it never writes the trust level,
    /// `revoked_at` or any other column, so a revocation that lands while
    /// the caller is working cannot be undone by it and a revoked device
    /// never gains a binding.
    ///
    /// Returns [`BindingsUpdate::Written`], [`BindingsUpdate::Conflict`]
    /// (the stored bindings differ from `expected`; nothing written, reload
    /// and decide again), [`BindingsUpdate::Revoked`] (nothing written) or
    /// [`BindingsUpdate::Missing`].
    ///
    /// **Required, and one conditional write.** There is no provided body.
    /// The body the trait could offer is a load followed by a
    /// [`save`](Self::save): two steps, so two editors that both read before
    /// either wrote would both be answered `Written` and one change would be
    /// lost, and the save would write every column of a row that may have
    /// been revoked in between. Device keys rest on this write being atomic:
    /// it is what makes a key challenge single-use (two refreshes with one
    /// proof cannot both replace it), lets a device take exactly one key, and
    /// keeps a revoked row from gaining anything. Implement it as one
    /// conditional write in the storage engine (`UPDATE ... SET bindings = ?
    /// WHERE bindings = ? AND trust_level <> 'revoked'`, a script, or a
    /// write under the lock the comparison was made under). A store wrapped
    /// around another forwards it.
    fn replace_bindings(
        &self,
        tenant_id: &TenantId,
        id: &DeviceId,
        expected: &[DeviceBinding],
        bindings: &[DeviceBinding],
        now: Timestamp,
    ) -> impl Future<Output = Result<BindingsUpdate, Self::Error>> + Send;

    /// Make `user` the owner of the device if it has none (`user_id IS
    /// NULL`), as one conditional write.
    ///
    /// A device created during a guest request has no owner, and without a
    /// claim any later user could resolve it. Returns
    /// [`OwnerClaim::Claimed`] when the device is now owned by `user`
    /// (including when it already was), [`OwnerClaim::OwnedByOther`] when
    /// another user owns it or the device is revoked and has no owner
    /// (nothing written), and [`OwnerClaim::Missing`]
    /// when no such device exists. Two users racing for one unowned device:
    /// exactly one is `Claimed`.
    ///
    /// Required, with no provided body. The body the trait could offer is a
    /// load followed by a [`save`](Self::save): two steps, so two users who
    /// both read the device unowned would both be answered `Claimed`.
    /// Implement it as one conditional write in the storage engine (`UPDATE
    /// ... SET user_id = ? WHERE user_id IS NULL AND trust_level <>
    /// 'revoked'`, a script, or a write under the lock the comparison was
    /// made under). A store wrapped around another forwards it.
    fn claim_owner(
        &self,
        tenant_id: &TenantId,
        id: &DeviceId,
        user: &UserId,
        now: Timestamp,
    ) -> impl Future<Output = Result<OwnerClaim, Self::Error>> + Send;

    /// Hard-delete the row. Idempotent: deleting a device that does not
    /// exist, or no longer does, succeeds. Used by the retention sweep once a
    /// `Revoked` device has aged out of the configured grace window, and
    /// by Art 17 erasure cascades.
    fn delete(
        &self,
        tenant_id: &TenantId,
        id: &DeviceId,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Drive the three-stage retention ladder: Trusted → Seen (after the
    /// configured Trusted-idle window), Seen → Revoked (after the
    /// configured Seen-idle window), Revoked → purged (after the
    /// configured grace window). Returns the count of rows changed at
    /// each stage.
    ///
    /// One call moves a row one level at most, each window is counted from
    /// the stamp the step before wrote ([`SweepConfig::level_after`],
    /// [`SweepConfig::purge_due`]), only rows of `tenant_id` are read, an
    /// `Unknown` row is never moved, and the counts are the rows this call
    /// wrote, with [`SweepCounts::skipped`] the rows it met and left
    /// (unreadable, or due and contended): `Ok(SweepCounts::default())`,
    /// every count zero, says that nothing was due.
    ///
    /// Required, not defaulted: a default of `Ok(SweepCounts::default())`
    /// would be a silent no-op: a backend that forgot to override would
    /// fail to demote anything, and the caller would have no way to tell
    /// "no rows aged out this tick" from "sweep is unimplemented." Every
    /// backend implements the sweep; an `Err` is a store failure, never a
    /// stand-in for a sweep that was not written.
    fn sweep(
        &self,
        tenant_id: &TenantId,
        now: Timestamp,
    ) -> impl Future<Output = Result<SweepCounts, Self::Error>> + Send;
}

/// Result of [`DeviceStore::set_trust_level_if`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "a refused transition means the device was not changed"]
pub enum TrustTransition {
    /// The row was at the expected level and now carries the new one.
    Applied,
    /// The row was not at the expected level and was left untouched.
    /// `current` is the level found; [`DeviceTrustLevel::Revoked`] means a
    /// revocation won the race.
    Refused {
        /// The trust level the row actually had.
        current: DeviceTrustLevel,
    },
    /// No device with that id exists in the tenant.
    Missing,
}

/// Result of [`DeviceStore::replace_bindings`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "a revoked or missing device was not changed"]
pub enum BindingsUpdate {
    /// The bindings were replaced.
    Written,
    /// The stored bindings are not the ones the caller read (another
    /// writer changed them first); nothing was written.
    Conflict,
    /// The device is revoked; nothing was written.
    Revoked,
    /// No device with that id exists in the tenant.
    Missing,
}

/// Result of [`DeviceStore::claim_owner`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "a claim owned by another user means the device must not be used"]
pub enum OwnerClaim {
    /// The device is now owned by the claiming user (newly, or already).
    Claimed,
    /// Another user owns the device; nothing was written.
    OwnedByOther,
    /// No device with that id exists in the tenant.
    Missing,
}

/// Per-stage counts returned by [`DeviceStore::sweep`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SweepCounts {
    /// `Trusted` rows demoted to `Seen` because last-seen exceeded the
    /// trusted-idle window.
    pub trusted_to_seen: u64,
    /// `Seen` rows demoted to `Revoked` because last-seen exceeded the
    /// seen-idle window.
    pub seen_to_revoked: u64,
    /// `Revoked` rows hard-deleted because they aged past the grace window.
    pub revoked_purged: u64,
    /// Rows this call met and could neither decide nor move: a row that
    /// does not decode, or a row that was due and whose write another
    /// writer kept winning. They stay as they were, and the next sweep
    /// meets them again. Zero from a store that decides every row inside
    /// one statement; a store that reads rows and then swaps them one by
    /// one (the Valkey store) counts here what it left behind.
    pub skipped: u64,
}

// ── SweepConfig ───────────────────────────────────────────────────────────────

/// Retention thresholds driving [`DeviceStore::sweep`].
///
/// The sweep moves each row at most one step per call. A `Trusted` device
/// un-sighted for more than `trusted_idle` is demoted to `Seen` (never
/// revoked in the same sweep) and the demotion is stamped on the row
/// ([`Device::demoted_at`]). A `Seen` device is revoked once `seen_idle` has
/// passed since the later of its last sighting and its demotion: a `Seen`
/// device that was never `Trusted` is therefore revoked `seen_idle` after
/// its last sighting, and one that was demoted gets its full `seen_idle`
/// window from the demotion (120 days from the last sighting in total with
/// the defaults, when it was not sighted again). A further sweep after
/// `revoked_grace` has elapsed since the just-stamped `revoked_at`
/// finalises the row purge. `Unknown`
/// devices are NOT demoted by sweep; they can only graduate via an
/// explicit promotion step; retention of stale `Unknown` rows is the
/// application's call.
///
/// Defaults reflect a fintech-style retention posture suitable for
/// PSD2 / DORA / MiFID II contexts: 90-day trusted idle, 30-day
/// seen idle, 7-day revoked grace. Tighten or loosen via
/// [`SweepConfig::builder`], the one way to make any other, and read the
/// windows through the methods of their names:
///
/// ```
/// use axess_core::SweepConfig;
/// let config = SweepConfig::builder()
///     .trusted_idle(std::time::Duration::from_hours(30 * 24))
///     .build()
///     .expect("a whole number of seconds");
/// assert_eq!(config.trusted_idle(), std::time::Duration::from_hours(30 * 24));
/// ```
///
/// A value is not assembled field by field, which would skip the builder's
/// check of the windows:
///
/// ```compile_fail,E0451
/// use axess_core::SweepConfig;
/// let _ = SweepConfig {
///     trusted_idle: std::time::Duration::from_millis(1_500),
///     ..SweepConfig::default()
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SweepConfig {
    /// How long a `Trusted` device may go un-sighted before sweep
    /// demotes it to `Seen`. NIST SP 800-63B-4 §5.2.6 informs the
    /// 90-day default: a device that hasn't authenticated for a
    /// quarter shouldn't keep its possession-factor status without a
    /// fresh ceremony.
    pub(crate) trusted_idle: Duration,
    /// How long a `Seen` device may go un-sighted before sweep revokes
    /// it, counted from the later of its last sighting and its demotion
    /// from `Trusted` ([`Device::demoted_at`]).
    pub(crate) seen_idle: Duration,
    /// How long a `Revoked` device row sticks around before hard
    /// deletion. Provides an audit-trail window for forensics on
    /// recently-compromised devices.
    pub(crate) revoked_grace: Duration,
}

impl Default for SweepConfig {
    fn default() -> Self {
        Self {
            trusted_idle: Duration::from_hours(90 * 24),
            seen_idle: Duration::from_hours(30 * 24),
            revoked_grace: Duration::from_hours(7 * 24),
        }
    }
}

impl SweepConfig {
    /// The level a device settles at after ONE step of the sweep's two
    /// demotion stages (the `Revoked` purge is separate: it counts from
    /// `revoked_at`). A row never moves two levels in one call, so a
    /// `Trusted` device is demoted to `Seen` and gets its `seen_idle` window
    /// from `now`. `Unknown` and `Revoked` are never moved by these stages.
    ///
    /// The `Seen` window runs from the later of `last_seen_at` and
    /// `demoted_at`, so a device that was never trusted (`demoted_at` is
    /// `None`) is revoked `seen_idle` after its last sighting, and a demoted
    /// one `seen_idle` after the demotion unless it is sighted again, which
    /// restarts the window.
    ///
    /// Every comparison is made on whole seconds (the instants are floored
    /// to the second, the windows are whole seconds), which is how the SQL
    /// backends store and compare timestamps. All backends therefore take
    /// the same decision for the same row, whatever the sub-second part of
    /// the instants.
    pub fn level_after(
        &self,
        level: DeviceTrustLevel,
        last_seen_at: Timestamp,
        demoted_at: Option<Timestamp>,
        now: Timestamp,
    ) -> DeviceTrustLevel {
        let idle_secs = |since: Timestamp| now.unix_seconds() - since.unix_seconds();
        match level {
            DeviceTrustLevel::Trusted
                if idle_secs(last_seen_at) > window_seconds(self.trusted_idle) =>
            {
                DeviceTrustLevel::Seen
            }
            DeviceTrustLevel::Seen
                if idle_secs(demoted_at.map_or(last_seen_at, |d| d.max(last_seen_at)))
                    > window_seconds(self.seen_idle) =>
            {
                DeviceTrustLevel::Revoked
            }
            other => other,
        }
    }

    /// `true` when a `Revoked` row revoked at `revoked_at` has outlived the
    /// grace window at `now` and may be purged. Whole seconds, like
    /// [`level_after`](Self::level_after).
    pub fn purge_due(&self, revoked_at: Timestamp, now: Timestamp) -> bool {
        now.unix_seconds() - revoked_at.unix_seconds() > window_seconds(self.revoked_grace)
    }

    /// How long a `Trusted` device may go un-sighted before a sweep demotes
    /// it to `Seen`.
    #[must_use]
    pub const fn trusted_idle(&self) -> Duration {
        self.trusted_idle
    }

    /// How long a `Seen` device may go un-sighted, or stay demoted, before a
    /// sweep revokes it.
    #[must_use]
    pub const fn seen_idle(&self) -> Duration {
        self.seen_idle
    }

    /// How long a `Revoked` device row is kept before a sweep deletes it.
    #[must_use]
    pub const fn revoked_grace(&self) -> Duration {
        self.revoked_grace
    }

    /// Construct via the builder.
    pub fn builder() -> SweepConfigBuilder {
        SweepConfigBuilder::default()
    }
}

/// The whole seconds of a retention window, as the count the sweep compares
/// an idle time with. A window past an `i64` of seconds reads as the largest
/// count: no two readings are that far apart, so nothing is ever older than
/// such a window, which is what a window that long means.
pub(crate) fn window_seconds(window: Duration) -> i64 {
    i64::try_from(window.as_secs()).unwrap_or(i64::MAX)
}

/// Builder for [`SweepConfig`]. Each setter overrides the default
/// for one window; unset fields keep their default value.
#[derive(Debug, Default, Clone, Copy)]
pub struct SweepConfigBuilder {
    trusted_idle: Option<Duration>,
    seen_idle: Option<Duration>,
    revoked_grace: Option<Duration>,
}

impl SweepConfigBuilder {
    /// Set the Trusted-idle window.
    pub fn trusted_idle(mut self, d: Duration) -> Self {
        self.trusted_idle = Some(d);
        self
    }
    /// Set the Seen-idle window.
    pub fn seen_idle(mut self, d: Duration) -> Self {
        self.seen_idle = Some(d);
        self
    }
    /// Set the Revoked-grace window.
    pub fn revoked_grace(mut self, d: Duration) -> Self {
        self.revoked_grace = Some(d);
        self
    }
    /// Finalise the [`SweepConfig`].
    ///
    /// # Errors
    ///
    /// [`SweepConfigError::SubSecondWindow`] when a window is not a whole
    /// number of seconds: every backend compares whole seconds, so a
    /// fraction would be silently dropped.
    pub fn build(self) -> Result<SweepConfig, SweepConfigError> {
        let d = SweepConfig::default();
        let cfg = SweepConfig {
            trusted_idle: self.trusted_idle.unwrap_or(d.trusted_idle),
            seen_idle: self.seen_idle.unwrap_or(d.seen_idle),
            revoked_grace: self.revoked_grace.unwrap_or(d.revoked_grace),
        };
        for (window, value) in [
            ("trusted_idle", cfg.trusted_idle),
            ("seen_idle", cfg.seen_idle),
            ("revoked_grace", cfg.revoked_grace),
        ] {
            if value.subsec_nanos() != 0 {
                return Err(SweepConfigError::SubSecondWindow { window });
            }
        }
        Ok(cfg)
    }
}

/// Why [`SweepConfigBuilder::build`] refused a configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SweepConfigError {
    /// A retention window has a fractional-second part.
    #[error("sweep window `{window}` must be a whole number of seconds")]
    SubSecondWindow {
        /// The field that carried the fraction.
        window: &'static str,
    },
}

/// `true` when `other` is a live row of the key
/// [`DeviceStore::create_or_find`] creates under: `device`'s tenant,
/// fingerprint and exact owner, and not revoked.
pub(crate) fn shares_create_key(other: &Device, device: &Device) -> bool {
    other.trust_level != DeviceTrustLevel::Revoked
        && other.tenant_id == device.tenant_id
        && other.fingerprint_hash == device.fingerprint_hash
        && other.user_id == device.user_id
}

/// Newest-sighted first, ties broken by the smaller device id, so every
/// backend returns the same device for equal `last_seen_at` whatever its
/// iteration order. Sightings are compared as whole seconds, the precision
/// every backend stores (see [`whole_second`]), so two instants within one
/// second tie on every backend alike.
pub(crate) fn order_newest_first(a: &Device, b: &Device) -> std::cmp::Ordering {
    b.last_seen_at
        .unix_seconds()
        .cmp(&a.last_seen_at.unix_seconds())
        .then_with(|| a.id.cmp(&b.id))
}

/// `dt` floored to the second: the precision every backend stores and
/// compares timestamps at. The SQL stores keep Unix seconds, so the memory
/// and Valkey stores floor on write too, and a decision taken on a row (the
/// newest sighting, whether a sighting moves the clock, a sweep window) comes
/// out the same whatever the backend.
pub(crate) fn whole_second(dt: Timestamp) -> Timestamp {
    Timestamp::from_unix_seconds(dt.unix_seconds()).unwrap_or(dt)
}

/// The row a [`DeviceStore::save`] stores for `device`: a revoked row with no
/// `revoked_at` gets `now`, so it has a grace clock and can be purged, and
/// every timestamp is a [`whole_second`].
pub(crate) fn for_save(device: &Device, now: Timestamp) -> Device {
    let mut row = device.clone();
    if row.trust_level == DeviceTrustLevel::Revoked && row.revoked_at.is_none() {
        row.revoked_at = Some(now);
    }
    row.first_seen_at = whole_second(row.first_seen_at);
    row.last_seen_at = whole_second(row.last_seen_at);
    row.revoked_at = row.revoked_at.map(whole_second);
    row.demoted_at = row.demoted_at.map(whole_second);
    row
}

/// `true` when a save must leave a stored row at `stored` alone: a save never un-revokes, and it never rewrites a revoked row
/// either, so a stale copy of a revoked device (an older `revoked_at`, older
/// bindings) cannot restart its purge grace clock or bring old state back.
pub(crate) fn blocks_save(stored: DeviceTrustLevel) -> bool {
    stored == DeviceTrustLevel::Revoked
}

/// The `demoted_at` a row carries after its trust level moves from `from`
/// to `to` at `now`, given the value it carried before.
///
/// Moving `Trusted` to `Seen` stamps `now`; staying `Seen` (or moving to
/// `Seen` from a level that was never trusted) keeps what the row had; every
/// other target clears it, so a promotion to `Trusted` starts a fresh ladder.
/// Every backend applies exactly this rule.
pub(crate) fn demotion_stamp(
    from: DeviceTrustLevel,
    to: DeviceTrustLevel,
    current: Option<Timestamp>,
    now: Timestamp,
) -> Option<Timestamp> {
    match (from, to) {
        (DeviceTrustLevel::Trusted, DeviceTrustLevel::Seen) => Some(now),
        (_, DeviceTrustLevel::Seen) => current,
        _ => None,
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) mod ladder;

#[cfg(test)]
mod claims;

#[cfg(test)]
pub(crate) mod consistency;

#[cfg(test)]
pub(crate) mod interleaving;

#[cfg(test)]
pub(crate) mod key_contract;

#[cfg(all(test, any(feature = "postgres", feature = "mysql")))]
pub(crate) mod sql_contract;
