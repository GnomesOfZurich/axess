//! Valkey-backed [`DeviceStore`].
//!
//! Mirrors the shape of `SqliteDeviceStore` over a
//! Redis-compatible KV store. Uses native key TTLs to back the
//! retention ladder so revoked devices can age out without an
//! application-side cron.
//!
//! # Key layout
//!
//! All keys live under a configurable prefix (default `axess`).
//!
//! | Pattern | Type | Purpose |
//! |---------|------|---------|
//! | `{prefix}:dev:{tenant}:{id}` | string (msgpack, optionally encrypted) | the device row |
//! | `{prefix}:dev:fpz:{tenant}:{hex_hash}` | sorted set of device_ids scored by `last_seen_at` | `find_by_fingerprint` index |
//! | `{prefix}:dev:fps:{tenant}:{hex_hash}` | set of device_ids | the fingerprint index of the release before the sorted set; read only with `with_legacy_fingerprint_keys`, emptied by the next write of each device it lists, never added to |
//! | `{prefix}:dev:fp:{tenant}:{hex_hash}` | string (device_id) | the single-id fingerprint index of earlier releases; read only with `with_legacy_fingerprint_keys`, removed by the next write of the device it names, never created |
//! | `{prefix}:dev:user:{tenant}:{user}` | set of device_ids | `find_for_user` index |
//! | `{prefix}:dev:fpu:{tenant}:{hex_hash}:{user}` | set of device_ids | `find_by_fingerprint_for_user` index: one user's devices with one fingerprint; a miss falls back to the user's index only with `with_legacy_fingerprint_keys` |
//! | `{prefix}:dev:fam:{tenant}:{family}` | set of device_ids | `find_by_refresh_family` index |
//! | `{prefix}:dev:tenant:{tenant}` | set of device_ids | sweep walker (avoids `SCAN *`) |
//! | `{prefix}:dev:new:{tenant}:{hex_hash}:{user or -}` | string (`generation:device_id`), 60 s expiry | `create_or_find` guard: the device the last create of the key inserted, under a generation each insert raises |
//!
//! # TTL policy
//!
//! The per-device key carries a native TTL that is a backstop covering the
//! whole retention ladder (see `policy::ttl_seconds`):
//!
//! | Trust level | Native TTL |
//! |-------------|-----------|
//! | `Unknown` | none: never removed by retention |
//! | `Trusted` | `last_seen_at + trusted_idle + seen_idle + revoked_grace` |
//! | `Seen` | `max(last_seen_at, demoted_at) + seen_idle + revoked_grace` |
//! | `Revoked` | `revoked_at + revoked_grace` |
//!
//! `record_sighting` and `set_trust_level` re-set the TTL accordingly.
//! Native expiry handles Stage 3 of the retention ladder
//! (Revoked → purged); the explicit `sweep` walks for Stages 1 and 2 (the
//! demotion transitions Valkey can't infer on its own), and counts Stage 3
//! deletions it physically performs.
//!
//! # Reads
//!
//! `find_for_user`, `find_by_fingerprint_for_user`, `find_by_refresh_family`
//! and the sweep read the rows an index lists with one `MGET` per 512
//! members, not one `GET` per member. An index is a hint, never proof: each
//! reader keeps only the rows that still match what it asked for (the user
//! owns the device, the device is still bound to the family), so a stale
//! entry can neither return another user's device nor make a refresh-family
//! cascade revoke a device that has left the family. `find_by_fingerprint`
//! reads the `FINGERPRINT_READ_LIMIT` newest entries of its fingerprint
//! index (a sorted set scored by each device's `last_seen_at` as of its last
//! write, read with `ZREVRANGE`), so a fingerprint shared by a thousand
//! devices costs one bounded `MGET`, and returns only those whose row still
//! carries the fingerprint, the newest sighting first and the smaller id on
//! a tie, as every other backend does. The bound is what it reads, not what
//! exists: when more devices than the limit were sighted after the newest
//! live one (revoked twins awaiting their purge, entries whose row changed
//! fingerprint), the lookup answers from those it read, and pruning the
//! stale ones lets the next read see further; among more devices than the
//! limit sighted in one second the tie is broken among those read.
//!
//! Stale entries are tidied by scripts that re-check before they remove: a
//! member whose row is gone is removed only if the row is still absent, so a
//! device saved again in the meantime keeps its entry; a member whose row
//! does not match is removed only while the row still holds the bytes that
//! were judged (the fingerprint index is pruned the same way as the others,
//! and a single-id key of an earlier release only while it points at that
//! device and its row is unchanged). `find_for_user` still reads the user's whole set
//! and sorts it in process (newest first, ties by device id); a per-user
//! sorted set scored by `last_seen_at` would bound that read but changes the
//! index layout.
//!
//! # Atomicity
//!
//! The row is an opaque (optionally encrypted) blob, so field-level edits
//! happen in Rust and are applied with an optimistic compare-and-swap Lua
//! script: the write lands only if the stored bytes are still the bytes that
//! were read, otherwise the operation re-reads and decides again (at most
//! `MAX_ATTEMPTS` times, then fails with
//! [`ValkeyDeviceStoreError::Contended`]).
//!
//! The same script that writes (or deletes) the row also moves the row in
//! and out of the tenant, user and refresh-family indexes and re-points the
//! fingerprint index. Two writers therefore cannot apply their index
//! changes in the opposite order to their row writes: the one whose script
//! runs second sees the first one's row and conflicts instead.
//!
//! | Operation | Guarantee |
//! |-----------|-----------|
//! | `record_sighting` | Atomic CAS. `last_seen_at` only moves forward. Never writes to a `Revoked` row (a sighting cannot undo a revocation) and still succeeds. Missing row: `NotFound`. |
//! | `set_trust_level` | Atomic CAS against every other writer; the explicit level wins over the row it read. Missing row: `NotFound`. |
//! | `set_trust_level_if` | The expected level is checked against the bytes the CAS then replaces; a row at another level (a revocation that won) is refused, never overwritten. |
//! | `replace_bindings` | Atomic CAS on the row, and only while the bindings are still the ones the caller read (`Conflict` otherwise); a `Revoked` row is refused and never gains a binding. The refresh-family indexes change in the same script. |
//! | `claim_owner` | Atomic CAS; sets the owner only on a row that has none, and adds the device to the owner's index in the same script. |
//! | `sweep` | Per row, atomic CAS demotion or CAS purge. Only ever demotes, so it cannot resurrect a `Revoked` row; a row changed under it is re-planned from its new state. A row that cannot be decoded is logged and skipped. A revoked row with no `revoked_at` is stamped. |
//! | `delete` | One script removes the row, its fingerprint entry (only while it points at this device) and its index entries, conditional on the row as read; a writer that changed it meanwhile makes the delete run again on the fresh row. |
//! | `create_or_find` | One script inserts the row with its indexes only while the key's create guard still holds what the caller read before finding no live device of the key, and sets the guard to the new id; of two concurrent creates of one key, one inserts and the other conflicts and returns the first one's device. |
//! | `save` | A CAS against the row as read (or its absence), retried on a conflict, so the last writer wins without two saves interleaving their index changes. A stored `Revoked` row is left as it is by every save, a revoked one included; a revoked row saved for the first time without `revoked_at` gets the write time. |
//!
//! The scripts address several keys (row, fingerprint index, membership
//! indexes); on a Valkey cluster give them one hash slot with a prefix such
//! as `{axess}`. A prefix without a hash tag is refused there by name.
//!
//! The fingerprint index is a sorted set of the ids of every device that
//! carries the fingerprint, scored by the sighting each write carried, so
//! deleting or purging one of several devices that share it leaves the
//! others findable, owned or not. Only an operation on a device adds or
//! removes that device's id, in the script that writes its row.
//!
//! # Upgrading the fingerprint index
//!
//! Earlier releases kept the index as a plain set (`{prefix}:dev:fps:...`),
//! and before that as one device id under a string key
//! (`{prefix}:dev:fp:...`). The sorted set lives under its own key
//! (`{prefix}:dev:fpz:...`), so the layouts never meet in one key and a read
//! cannot fail on a key of the wrong type. The next write of a device (a
//! sighting, a trust change, a save) lists it in the sorted set, removes it
//! from the set and deletes the old key if that points at it; a delete does
//! the same. There is no migration step to run.
//!
//! By default `find_by_fingerprint` reads the sorted set alone, which is
//! what bounds the read. A deployment upgrading from the set or the
//! single-id layout turns on
//! [`with_legacy_fingerprint_keys`](ValkeyDeviceStore::with_legacy_fingerprint_keys)
//! for the transition: the lookup then also reads the whole set and the old
//! key as further candidates (unbounded, as before), so a device not written
//! since the upgrade is still found by fingerprint, and
//! `find_by_fingerprint_for_user` answers a miss on the per-user set by
//! reading the user's whole index, where a device written before that set
//! existed is listed (and adds what it finds to the set). Turn it off once
//! every device that matters has been written once; a device that was
//! dormant throughout is then found by its id and its cookie as before, and
//! gets a new row from a fingerprint lookup.
//!
//! The sorted set has no expiry of its own (a key's expiry cannot cover some
//! of its members). A member whose row has expired is dropped by the first
//! read that finds the row gone, like the other membership indexes.

use std::sync::Arc;

use axess_clock::Timestamp;
use fred::prelude::*;

use crate::authn::ids::{DeviceId, TenantId, UserId};
use crate::device::store::{
    BindingsUpdate, DeviceStore, OwnerClaim, SweepConfig, SweepCounts, TrustTransition,
    demotion_stamp, order_newest_first, whole_second,
};
use crate::device::types::{Device, DeviceBinding, DeviceTrustLevel, FingerprintHash};
use crate::session::crypto::SessionCrypto;
use std::future::Future;

mod apply;
#[cfg(test)]
mod cluster_tests;
mod create;
mod fingerprint;
mod health;
mod index;
mod owner_lookup;
mod policy;
mod read;
mod renew;
mod row;
mod scripts;
mod slots;
mod sweep;
#[cfg(test)]
mod tests;

use apply::{Applied, Step};
use row::{device_key, tenant_index_key};

/// Bound on re-read/retry rounds when a concurrent writer keeps changing a
/// row between our read and our compare-and-swap.
const MAX_ATTEMPTS: usize = 8;

/// Most rows read by one batched `MGET`; a longer index is read in several.
const MGET_CHUNK: usize = 512;

/// How many of the devices sharing a fingerprint `find_by_fingerprint`
/// reads, newest sighting first.
const FINGERPRINT_READ_LIMIT: usize = 16;

const DEFAULT_PREFIX: &str = "axess";

/// Errors from [`ValkeyDeviceStore`].
///
/// Distinct type from
/// [`session::storage::valkey::ValkeyStoreError`](crate::session::storage::valkey::ValkeyStoreError)
/// so the device-store error surface doesn't widen when the
/// session-store one does (and vice versa).
#[derive(Debug, thiserror::Error)]
pub enum ValkeyDeviceStoreError {
    /// Network or protocol error talking to Valkey.
    #[error("connection error: {0}")]
    Connection(#[source] fred::error::Error),

    /// MessagePack encoding of the row failed.
    #[error("device row MessagePack encoding failed: {0}")]
    Encode(#[source] rmp_serde::encode::Error),

    /// MessagePack decoding of a stored row failed.
    #[error("device row MessagePack decoding failed: {0}")]
    Decode(#[source] rmp_serde::decode::Error),

    /// AES-256-GCM encryption or decryption of a row failed.
    #[error("encryption/decryption error: {0}")]
    Crypto(#[source] crate::session::crypto::CryptoError),

    /// The targeted device id was not present in the store.
    #[error("device not found: tenant={tenant_id} id={device_id}")]
    NotFound {
        /// Tenant scope of the missed lookup.
        tenant_id: String,
        /// Opaque device id whose lookup missed.
        device_id: String,
    },

    /// Concurrent writers changed the row on every attempt; nothing was
    /// written. Safe to retry.
    #[error("device row kept changing under concurrent writers: tenant={tenant_id} id={device_id}")]
    Contended {
        /// Tenant scope of the row.
        tenant_id: String,
        /// Opaque device id of the row.
        device_id: String,
    },

    /// A revocation found a row that opens in no form under the configured
    /// keys, so nothing was written and the device is not revoked. The row
    /// is one value that holds the trust level with the rest: save a revoked
    /// copy of the device, which replaces it, or delete the device.
    #[error(
        "the device is NOT revoked, since its row cannot be read; save a revoked copy of it or \
         delete it: tenant={tenant_id} id={device_id}: {reason}"
    )]
    NotRevoked {
        /// Tenant scope of the row.
        tenant_id: String,
        /// Opaque device id of the row.
        device_id: String,
        /// Why the row cannot be read.
        #[source]
        reason: Box<ValkeyDeviceStoreError>,
    },

    /// A store script answered with a reply this version does not know.
    #[error("unexpected device script reply: {0}")]
    UnexpectedScriptReply(String),

    /// The store's client is a cluster's and its key prefix has no hash
    /// tag. Every write of a device is one script over several keys, which
    /// a cluster runs only when they share a slot, so such a store could
    /// write nothing. Returned by
    /// [`try_with_prefix`](ValkeyDeviceStore::try_with_prefix) for the
    /// prefix it is given, and by every write of a store that was left on
    /// the default prefix.
    #[error(
        "the key prefix `{prefix}` has no hash tag, and on a Valkey cluster the keys of one \
         device write must share a slot: give the store a prefix with a hash tag, such as \
         `{{axess}}`"
    )]
    PrefixWithoutHashTag {
        /// The prefix that was refused.
        prefix: String,
    },
}

impl From<fred::error::Error> for ValkeyDeviceStoreError {
    fn from(e: fred::error::Error) -> Self {
        Self::Connection(e)
    }
}

impl From<rmp_serde::encode::Error> for ValkeyDeviceStoreError {
    fn from(e: rmp_serde::encode::Error) -> Self {
        Self::Encode(e)
    }
}

impl From<rmp_serde::decode::Error> for ValkeyDeviceStoreError {
    fn from(e: rmp_serde::decode::Error) -> Self {
        Self::Decode(e)
    }
}

impl From<crate::session::crypto::CryptoError> for ValkeyDeviceStoreError {
    fn from(e: crate::session::crypto::CryptoError) -> Self {
        Self::Crypto(e)
    }
}

/// Valkey-backed [`DeviceStore`].
///
/// Cheap to clone (the inner `fred::Client` is `Arc`-based); construct
/// once at startup and share across handlers / tasks.
#[derive(Clone)]
pub struct ValkeyDeviceStore {
    client: Client,
    prefix: Arc<str>,
    /// Optional whole-row AES-256-GCM envelope. The Valkey row is an
    /// opaque blob from the store's perspective, so encrypting the
    /// whole serialised row gives defence-in-depth on user_id and
    /// fingerprint_hash without losing any query primitive (Valkey
    /// reads / writes the whole blob in one shot regardless).
    crypto: Option<SessionCrypto>,
    sweep_config: SweepConfig,
    /// Whether the fingerprint lookups also read the index layouts of
    /// earlier releases: the plain set and the single-id key in
    /// `find_by_fingerprint`, the user's whole index on a miss in
    /// `find_by_fingerprint_for_user`.
    legacy_fingerprint_keys: bool,
    /// The client is a cluster's and the prefix has no hash tag, so the
    /// keys of one write would hash to different slots. True only of a
    /// store left on the default prefix: a prefix that is given is refused
    /// where it is given. Such a store refuses every write by name.
    keys_apart: bool,
    /// Set once this store, its clones included, has said that it refuses
    /// every write.
    refusal_said: Arc<std::sync::atomic::AtomicBool>,
}

impl ValkeyDeviceStore {
    /// The store every constructor starts from: the default prefix, sweep
    /// configuration and fingerprint layout, with `crypto` as the row
    /// envelope (`None` for plaintext).
    fn with_parts(client: Client, crypto: Option<SessionCrypto>) -> Self {
        let keys_apart = slots::keys_apart(&client, DEFAULT_PREFIX);
        Self {
            client,
            prefix: DEFAULT_PREFIX.into(),
            crypto,
            sweep_config: SweepConfig::default(),
            legacy_fingerprint_keys: false,
            keys_apart,
            refusal_said: Arc::default(),
        }
    }

    /// Create an encrypted store (recommended for production).
    ///
    /// The key is copied into a buffer that is zeroed on drop, and the copy
    /// handed to this call is zeroed before it returns. The caller's own
    /// copy is the caller's to wipe.
    pub fn new(client: Client, mut key: [u8; 32]) -> Self {
        let store = Self::with_parts(client, Some(SessionCrypto::from_key(&key)));
        zeroize::Zeroize::zeroize(&mut key);
        store
    }

    /// Create an encrypted store from a [`SessionCrypto`] you configured,
    /// for the settings [`new`](Self::new) leaves at their defaults: a
    /// previous key for rotation
    /// ([`SessionCrypto::with_previous_key`]) and the policy for blobs sealed
    /// before row binding ([`SessionCrypto::with_legacy_blobs`]).
    ///
    /// A row sealed under the previous key is read, and the read writes it
    /// back under the current key (a conditional write of the exact bytes it
    /// read), so the previous key can be dropped once every row has been
    /// read or written; a sweep reads every row of a tenant.
    pub fn with_crypto(client: Client, crypto: SessionCrypto) -> Self {
        Self::with_parts(client, Some(crypto))
    }

    /// Accept rows sealed with `previous` as well as the current key, for key
    /// rotation. Has no effect on a plaintext store. See
    /// [`with_crypto`](Self::with_crypto) for how rows move to the new key.
    pub fn with_previous_key(mut self, mut previous: [u8; 32]) -> Self {
        self.crypto = self.crypto.map(|c| c.with_previous_key_from(&previous));
        zeroize::Zeroize::zeroize(&mut previous);
        self
    }

    /// Create a plaintext store (development/testing only). Logs a
    /// warning so production builds don't accidentally pick this path.
    pub fn plaintext_insecure(client: Client) -> Self {
        tracing::warn!(
            "ValkeyDeviceStore created without encryption; \
             do not use in production"
        );
        Self::with_parts(client, None)
    }

    /// Override the key prefix (default `axess`).
    ///
    /// On a Valkey cluster the prefix must hold a hash tag, such as
    /// `{axess}`: every write of a device is one script over several keys,
    /// and a cluster runs it only when the keys share a slot. The default
    /// prefix has none, so a store on a cluster is given one here.
    ///
    /// # Panics
    ///
    /// When the client is a cluster's and `prefix` has no hash tag, with
    /// the text of [`ValkeyDeviceStoreError::PrefixWithoutHashTag`]. Use
    /// [`try_with_prefix`](Self::try_with_prefix) to handle the refusal.
    #[track_caller]
    pub fn with_prefix(self, prefix: impl Into<Arc<str>>) -> Self {
        match self.try_with_prefix(prefix) {
            Ok(store) => store,
            Err(refused) => panic!("{refused}"),
        }
    }

    /// [`with_prefix`](Self::with_prefix), refusing instead of panicking.
    ///
    /// # Errors
    ///
    /// [`ValkeyDeviceStoreError::PrefixWithoutHashTag`] when the client is a
    /// cluster's and `prefix` has no hash tag. Whether the client is a
    /// cluster's is read from its configuration, so the refusal needs no
    /// connection.
    pub fn try_with_prefix(
        mut self,
        prefix: impl Into<Arc<str>>,
    ) -> Result<Self, ValkeyDeviceStoreError> {
        let prefix = prefix.into();
        if slots::keys_apart(&self.client, &prefix) {
            return Err(ValkeyDeviceStoreError::PrefixWithoutHashTag {
                prefix: prefix.to_string(),
            });
        }
        self.prefix = prefix;
        self.keys_apart = false;
        Ok(self)
    }

    /// Override the [`SweepConfig`] driving the retention ladder.
    pub fn with_sweep_config(mut self, config: SweepConfig) -> Self {
        self.sweep_config = config;
        self
    }

    /// Also read the fingerprint index layouts of earlier releases: in
    /// `find_by_fingerprint` the plain set of the release before the sorted
    /// set and the single-id key before that, and in
    /// `find_by_fingerprint_for_user` the user's whole index when the
    /// per-user set lists nothing. For the transition after an upgrade, so a
    /// device not written since is still found by fingerprint; it makes the
    /// first lookup read every device sharing the fingerprint again, and the
    /// second read every device the user owns on each first sighting. Off by
    /// default. See the module documentation.
    pub fn with_legacy_fingerprint_keys(mut self) -> Self {
        self.legacy_fingerprint_keys = true;
        self
    }
}

impl ValkeyDeviceStore {
    fn not_found(tenant: &str, id: &str) -> ValkeyDeviceStoreError {
        ValkeyDeviceStoreError::NotFound {
            tenant_id: tenant.to_string(),
            device_id: id.to_string(),
        }
    }
}

impl DeviceStore for ValkeyDeviceStore {
    fn load_fresh(
        &self,
        tenant_id: &TenantId,
        id: &DeviceId,
    ) -> impl Future<Output = Result<Option<Device>, Self::Error>> + Send {
        // No cache of its own: the database is the authoritative store.
        self.load(tenant_id, id)
    }
    type Error = ValkeyDeviceStoreError;

    fn is_unreadable_row(error: &Self::Error) -> bool {
        error.is_of_one_row()
    }

    fn load(
        &self,
        tenant_id: &TenantId,
        id: &DeviceId,
    ) -> impl Future<Output = Result<Option<Device>, Self::Error>> + Send {
        let store = self.clone();
        let tenant = tenant_id.to_string();
        let device_id = id.to_string();
        async move { store.get_device(&tenant, &device_id).await }
    }

    fn find_by_fingerprint(
        &self,
        tenant_id: &TenantId,
        hash: &FingerprintHash,
    ) -> impl Future<Output = Result<Option<Device>, Self::Error>> + Send {
        let store = self.clone();
        let tenant = tenant_id.to_string();
        let hash = *hash;
        async move {
            let found = store.devices_with_fingerprint(&tenant, &hash).await?;
            // The same device every other backend returns: newest sighting,
            // then the smaller id.
            Ok(found.into_iter().min_by(order_newest_first))
        }
    }

    fn find_for_user(
        &self,
        tenant_id: &TenantId,
        user_id: &UserId,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<Device>, Self::Error>> + Send {
        let store = self.clone();
        let tenant = tenant_id.to_string();
        let user = *user_id;
        async move {
            let mut out = store.user_devices(&tenant, &user).await?;
            // Newest-sighted first; matches Memory + SQL impls.
            out.sort_by(order_newest_first);
            out.truncate(limit);
            Ok(out)
        }
    }

    fn find_by_fingerprint_for_user(
        &self,
        tenant_id: &TenantId,
        user_id: &UserId,
        hash: &FingerprintHash,
    ) -> impl Future<Output = Result<Option<Device>, Self::Error>> + Send {
        let store = self.clone();
        let tenant = tenant_id.to_string();
        let user = *user_id;
        let hash = *hash;
        async move {
            // The per-user fingerprint set names the devices that can match,
            // so a user with many devices does not read them all.
            let owned = store
                .owned_with_fingerprint(&tenant, &user, &hash, |_| true)
                .await?;
            Ok(owned.into_iter().min_by(order_newest_first))
        }
    }

    fn find_by_refresh_family(
        &self,
        tenant_id: &TenantId,
        family_id: &str,
    ) -> impl Future<Output = Result<Vec<Device>, Self::Error>> + Send {
        let store = self.clone();
        let tenant = tenant_id.to_string();
        let family = family_id.to_string();
        async move {
            let mut out = store.family_devices(&tenant, &family).await?;
            out.sort_by(order_newest_first);
            Ok(out)
        }
    }

    fn find_ids_by_refresh_family(
        &self,
        tenant_id: &TenantId,
        family_id: &str,
    ) -> impl Future<Output = Result<Vec<DeviceId>, Self::Error>> + Send {
        let store = self.clone();
        let (tenant, family) = (tenant_id.to_string(), family_id.to_string());
        async move { store.family_ids(&tenant, &family).await }
    }

    fn save(
        &self,
        device: &Device,
        now: Timestamp,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        let store = self.clone();
        let device = device.clone();
        async move { store.save_row(&device, now).await }
    }

    fn create_or_find(
        &self,
        device: &Device,
        now: Timestamp,
    ) -> impl Future<Output = Result<Device, Self::Error>> + Send {
        let store = self.clone();
        let device = device.clone();
        async move { store.create_or_find_row(&device, now).await }
    }

    fn record_sighting(
        &self,
        tenant_id: &TenantId,
        id: &DeviceId,
        now: Timestamp,
    ) -> impl Future<Output = Result<DeviceTrustLevel, Self::Error>> + Send {
        let store = self.clone();
        let tenant = tenant_id.to_string();
        let device_id = id.to_string();
        // Whole seconds, the precision every backend stores and compares.
        let now = whole_second(now);
        async move {
            // Atomic compare-and-swap: only last_seen_at (and with it the
            // TTL) changes, a Revoked row is never written, and the time
            // never moves backwards.
            let applied = store
                .apply(&tenant, &device_id, now, |d| {
                    if d.trust_level == DeviceTrustLevel::Revoked || now <= d.last_seen_at {
                        return Step::Skip;
                    }
                    let mut next = d.clone();
                    next.last_seen_at = now;
                    Step::Write(next)
                })
                .await?;
            // The level of the row the decision was taken on, which the swap
            // then confirmed unchanged: a Revoked row was not written.
            match applied {
                Applied::Missing => Err(Self::not_found(&tenant, &device_id)),
                Applied::Skipped(found) => Ok(found.trust_level),
                Applied::Written { before } => Ok(before.trust_level),
                Applied::Removed => Err(Self::not_found(&tenant, &device_id)),
            }
        }
    }

    fn set_trust_level(
        &self,
        tenant_id: &TenantId,
        id: &DeviceId,
        level: DeviceTrustLevel,
        now: Timestamp,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        let store = self.clone();
        let tenant = tenant_id.to_string();
        let device_id = id.to_string();
        let now = whole_second(now);
        async move {
            let applied = store
                .apply_level(&tenant, &device_id, now, level, |d| {
                    let mut next = d.clone();
                    next.demoted_at = demotion_stamp(d.trust_level, level, d.demoted_at, now);
                    next.trust_level = level;
                    next.revoked_at = policy::revocation_stamp(d, level, now);
                    Step::Write(next)
                })
                .await?;
            match applied {
                Applied::Missing => Err(Self::not_found(&tenant, &device_id)),
                _ => Ok(()),
            }
        }
    }

    fn set_trust_level_if(
        &self,
        tenant_id: &TenantId,
        id: &DeviceId,
        expected: DeviceTrustLevel,
        level: DeviceTrustLevel,
        now: Timestamp,
    ) -> impl Future<Output = Result<TrustTransition, Self::Error>> + Send {
        let store = self.clone();
        let tenant = tenant_id.to_string();
        let device_id = id.to_string();
        let now = whole_second(now);
        async move {
            // The level is checked against the very bytes the compare-and-swap
            // then replaces, so a revocation that lands between the read and
            // the write makes the swap conflict and the check run again on
            // the revoked row; it is refused, never overwritten.
            let applied = store
                .apply_level(&tenant, &device_id, now, level, |d| {
                    if d.trust_level != expected {
                        return Step::Skip;
                    }
                    let mut next = d.clone();
                    next.demoted_at = demotion_stamp(d.trust_level, level, d.demoted_at, now);
                    next.trust_level = level;
                    next.revoked_at = policy::revocation_stamp(d, level, now);
                    Step::Write(next)
                })
                .await?;
            Ok(match applied {
                Applied::Missing => TrustTransition::Missing,
                Applied::Skipped(found) => TrustTransition::Refused {
                    current: found.trust_level,
                },
                Applied::Written { .. } | Applied::Removed => TrustTransition::Applied,
            })
        }
    }

    fn replace_bindings(
        &self,
        tenant_id: &TenantId,
        id: &DeviceId,
        expected: &[DeviceBinding],
        bindings: &[DeviceBinding],
        now: Timestamp,
    ) -> impl Future<Output = Result<BindingsUpdate, Self::Error>> + Send {
        let store = self.clone();
        let tenant = tenant_id.to_string();
        let device_id = id.to_string();
        let expected = expected.to_vec();
        let bindings = bindings.to_vec();
        async move {
            // Only the bindings change, never on a Revoked row, and only if
            // they are still `expected`. The swap is conditional on the
            // bytes that were read, so a revocation or another bindings
            // edit that lands first conflicts the swap; the decision is
            // then taken again on the fresh row and refused.
            let applied = store
                .apply(&tenant, &device_id, now, |d| {
                    if d.trust_level == DeviceTrustLevel::Revoked || d.bindings != expected {
                        return Step::Skip;
                    }
                    let mut next = d.clone();
                    next.bindings = bindings.clone();
                    Step::Write(next)
                })
                .await?;
            match applied {
                Applied::Missing => Ok(BindingsUpdate::Missing),
                Applied::Skipped(found) if found.trust_level == DeviceTrustLevel::Revoked => {
                    Ok(BindingsUpdate::Revoked)
                }
                Applied::Skipped(_) => Ok(BindingsUpdate::Conflict),
                Applied::Written { .. } | Applied::Removed => Ok(BindingsUpdate::Written),
            }
        }
    }

    fn claim_owner(
        &self,
        tenant_id: &TenantId,
        id: &DeviceId,
        user: &UserId,
        now: Timestamp,
    ) -> impl Future<Output = Result<OwnerClaim, Self::Error>> + Send {
        let store = self.clone();
        let tenant = tenant_id.to_string();
        let device_id = id.to_string();
        let user = *user;
        async move {
            // The owner is set only on a row that still has none: the swap
            // is conditional on the bytes that were read, so of two users
            // racing for one device the loser re-reads, sees the winner and
            // is refused.
            let applied = store
                .apply(&tenant, &device_id, now, |d| {
                    if d.user_id.is_some() || d.trust_level == DeviceTrustLevel::Revoked {
                        return Step::Skip;
                    }
                    let mut next = d.clone();
                    next.user_id = Some(user);
                    Step::Write(next)
                })
                .await?;
            match applied {
                Applied::Missing => Ok(OwnerClaim::Missing),
                Applied::Skipped(found) if found.user_id == Some(user) => Ok(OwnerClaim::Claimed),
                Applied::Skipped(_) => Ok(OwnerClaim::OwnedByOther),
                Applied::Written { .. } | Applied::Removed => Ok(OwnerClaim::Claimed),
            }
        }
    }

    fn delete(
        &self,
        tenant_id: &TenantId,
        id: &DeviceId,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        let store = self.clone();
        let tenant = tenant_id.to_string();
        let device_id = id.to_string();
        async move {
            // The row, its fingerprint entry (only while it points at this
            // device) and its index entries go in one script.
            let applied = store.remove_row(&tenant, &device_id).await?;
            if matches!(applied, Applied::Missing) {
                let tenant_idx = tenant_index_key(&store.prefix, &tenant);
                let _: () = store.client.srem(&tenant_idx, &device_id).await?;
            }
            Ok(())
        }
    }

    fn sweep(
        &self,
        tenant_id: &TenantId,
        now: Timestamp,
    ) -> impl Future<Output = Result<SweepCounts, Self::Error>> + Send {
        let store = self.clone();
        let tenant = tenant_id.to_string();
        let now = whole_second(now);
        async move { store.sweep_tenant(&tenant, now).await }
    }
}

// Integration tests live in `axess-core/tests/valkey_device_store.rs`
//; they require a running Valkey/Redis at `redis://localhost:6379`
// and run with `cargo test -- --ignored`.
