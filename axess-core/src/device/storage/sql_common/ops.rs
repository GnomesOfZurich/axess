//! The device store operations that take more than one statement, written
//! once over the statements each SQL engine supplies.
//!
//! A backend implements [`DeviceSql`]: one method per statement, holding
//! only that engine's SQL, placeholders and bind order, plus the hooks that
//! serialise a create (an immediate transaction, an advisory lock, a named
//! lock). The order of the statements, the transactions around them and the
//! decisions taken between them live here, so the three stores cannot drift
//! apart in what an operation does.
//!
//! A transaction runs again from its start, up to
//! [`DeviceSql::SERIALIZATION_ATTEMPTS`] times in all, when the engine
//! refuses it as a serialization failure (SQLSTATE 40001): it has then
//! written nothing. A lone statement is run as its dialect runs one.

use std::future::Future;

use sqlx::{Database, Pool, Transaction};

use crate::session::storage::sql_helpers::serialization::{
    SerializationFailure, retry_serialization_failures,
};

use super::renew::StoredBindings;
use super::{
    BindingsCodec, BindingsSwap, DeviceRow, DeviceWrite, GuardedTrustWrite, Reseal,
    SqlDeviceStoreError, SwapPlan, SweepCutoffs, TRANSITION_ATTEMPTS, bindings_update_after_miss,
    claim_after_miss, decode_optional, decode_readable, note_reseal, parse_stored_trust,
    plan_bindings_swap, sighting_level, transition_after_miss,
};
use crate::authn::ids::DeviceId;
use crate::device::storage::sweep_batches::{SWEEP_BATCH, in_batches};
use crate::device::store::{BindingsUpdate, OwnerClaim, SweepCounts, TrustTransition};
use crate::device::types::{Device, DeviceBinding, DeviceTrustLevel};

/// The statements of one SQL engine that the multi-statement device
/// operations are built from. Each method runs exactly one statement (or,
/// for the create hooks, takes or releases one lock).
pub(crate) trait DeviceSql: Send + Sync + 'static {
    /// The engine.
    type Db: Database;

    /// How many times, in all, a transaction of an operation runs while the
    /// engine refuses it as a serialization failure (SQLSTATE 40001).
    const SERIALIZATION_ATTEMPTS: u32;

    /// Begin the transaction a write of more than one statement runs in: a
    /// save, and a bindings swap with its family index.
    fn begin_write(
        pool: &Pool<Self::Db>,
    ) -> impl Future<Output = Result<Transaction<'static, Self::Db>, sqlx::Error>> + Send;

    /// Begin, on `conn`, the transaction a create of `device` runs in,
    /// serialised against every other create of its
    /// `(tenant, fingerprint, owner)`. A read in the transaction sees every
    /// create of that key that committed before this one was let through,
    /// whatever isolation the server defaults to, or the engine refuses the
    /// transaction as a serialization failure and the create runs again.
    fn begin_create<'c>(
        conn: &'c mut <Self::Db as Database>::Connection,
        device: &Device,
    ) -> impl Future<Output = Result<Transaction<'c, Self::Db>, SqlDeviceStoreError>> + Send;

    /// Release what [`begin_create`](Self::begin_create) took beyond the
    /// transaction itself. It runs on the same connection after the
    /// transaction has been committed or rolled back, so what it releases
    /// is never given up before the insert is visible to the next create.
    fn end_create(
        conn: &mut <Self::Db as Database>::Connection,
        device: &Device,
    ) -> impl Future<Output = Result<(), sqlx::Error>> + Send;

    /// The live row of `w`'s create key, newest sighting first, then the
    /// smaller id.
    fn live_of_key(
        tx: &mut Transaction<'_, Self::Db>,
        w: &DeviceWrite,
    ) -> impl Future<Output = Result<Option<DeviceRow>, sqlx::Error>> + Send;

    /// Insert `w` as a new row.
    fn insert(
        tx: &mut Transaction<'_, Self::Db>,
        w: &DeviceWrite,
    ) -> impl Future<Output = Result<(), sqlx::Error>> + Send;

    /// Insert `w`, or replace the stored row unless it is revoked, in one
    /// statement; `true` when the row now holds this write.
    fn upsert(
        tx: &mut Transaction<'_, Self::Db>,
        w: &DeviceWrite,
    ) -> impl Future<Output = Result<bool, sqlx::Error>> + Send;

    /// Replace a device's refresh-family index rows with `family_ids`
    /// (distinct already; the insert is idempotent as well).
    fn rewrite_family_index(
        tx: &mut Transaction<'_, Self::Db>,
        tenant: &str,
        device_id: &str,
        family_ids: &[String],
    ) -> impl Future<Output = Result<(), sqlx::Error>> + Send;

    /// The `(trust_level, bindings)` of a row.
    fn trust_and_bindings(
        pool: &Pool<Self::Db>,
        tenant: &str,
        device_id: &str,
    ) -> impl Future<Output = Result<Option<(String, String)>, sqlx::Error>> + Send;

    /// Write `swap.blob` where the row is not revoked and its bindings are
    /// still `swap.stored`; the number of rows written.
    fn swap_bindings(
        tx: &mut Transaction<'_, Self::Db>,
        tenant: &str,
        device_id: &str,
        swap: &BindingsSwap,
    ) -> impl Future<Output = Result<u64, sqlx::Error>> + Send;

    /// At most `limit` of a user's rows that `listed` names, newest sighting
    /// first, then the smaller id.
    fn rows_of_user(
        pool: &Pool<Self::Db>,
        tenant: &str,
        user: &str,
        listed: Listed,
        limit: i64,
    ) -> impl Future<Output = Result<Vec<DeviceRow>, sqlx::Error>> + Send;

    /// The ids of the devices bound to a refresh family, newest sighting
    /// first, from the family index.
    fn family_ids(
        pool: &Pool<Self::Db>,
        tenant: &str,
        family: &str,
    ) -> impl Future<Output = Result<Vec<String>, sqlx::Error>> + Send;

    /// The stored `trust_level` of a row.
    fn trust_level(
        pool: &Pool<Self::Db>,
        tenant: &str,
        device_id: &str,
    ) -> impl Future<Output = Result<Option<String>, sqlx::Error>> + Send;

    /// Move `last_seen_at` forward to `ts` on a row that is not revoked.
    fn touch(
        pool: &Pool<Self::Db>,
        tenant: &str,
        device_id: &str,
        ts: i64,
    ) -> impl Future<Output = Result<(), sqlx::Error>> + Send;

    /// Apply `w` where the row is at `w.expected`; the number of rows
    /// written.
    fn guarded_trust(
        pool: &Pool<Self::Db>,
        tenant: &str,
        device_id: &str,
        w: &GuardedTrustWrite,
    ) -> impl Future<Output = Result<u64, sqlx::Error>> + Send;

    /// Set the owner to `user` where the row has none; the number of rows
    /// written.
    fn claim(
        pool: &Pool<Self::Db>,
        tenant: &str,
        device_id: &str,
        user: &str,
    ) -> impl Future<Output = Result<u64, sqlx::Error>> + Send;

    /// The owner of a row (`None` when the row is absent).
    fn owner(
        pool: &Pool<Self::Db>,
        tenant: &str,
        device_id: &str,
    ) -> impl Future<Output = Result<Option<Option<String>>, sqlx::Error>> + Send;

    /// Replace a stale bindings blob where the row still holds the bytes
    /// that were read; the number of rows written.
    fn reseal(
        pool: &Pool<Self::Db>,
        reseal: &Reseal,
    ) -> impl Future<Output = Result<u64, sqlx::Error>> + Send;

    /// At most [`PAGE`](super::renew::PAGE) rows of any tenant, in the order
    /// of `(tenant_id, id)`, from the first after `(tenant, device_id)`.
    fn bindings_page(
        pool: &Pool<Self::Db>,
        tenant: &str,
        device_id: &str,
    ) -> impl Future<Output = Result<Vec<StoredBindings>, sqlx::Error>> + Send;

    /// Apply one retention stage to at most `batch` of `tenant`'s rows; the
    /// number of rows changed.
    fn sweep_stage(
        pool: &Pool<Self::Db>,
        stage: SweepStage,
        tenant: &str,
        cutoffs: &SweepCutoffs,
        batch: i64,
    ) -> impl Future<Output = Result<u64, sqlx::Error>> + Send;
}

/// Which of a user's devices a listing names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Listed {
    /// Every one.
    All,
    /// Those that are not revoked. The statement leaves the revoked rows out
    /// before it applies its limit, so they never use the limit up.
    Active,
}

/// The stages of the retention sweep, in the order a sweep runs them. Every
/// stage moves the rows it touches out of its own predicate, so a stage run
/// in batches ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SweepStage {
    /// A revoked row saved without a revocation time (by an older version)
    /// starts its grace at `now`, so the purge can age it out. Not counted:
    /// no level changes.
    StampRevoked,
    /// `Trusted` to `Seen` once `trusted_idle` has passed since the last
    /// sighting, stamped with the demotion, so a demoted row gets its whole
    /// `Seen` window from `now`.
    DemoteTrusted,
    /// `Seen` to `Revoked` once `seen_idle` has passed since the later of
    /// the last sighting and the demotion. A row demoted by this sweep has
    /// `demoted_at = now`, which is not before the cutoff.
    RevokeSeen,
    /// Delete revoked rows whose grace has passed since `revoked_at` (not
    /// `last_seen_at`, so a row revoked by this sweep is kept for its
    /// grace). The family index rows go with them by `ON DELETE CASCADE`.
    Purge,
}

/// Replace each stale bindings blob read by a lookup with its current-format
/// form. Every write is conditional on the exact bytes that were read, so a
/// save that landed since is never overwritten, and a failure is logged
/// without failing the read.
pub(crate) async fn reseal_rows<D: DeviceSql>(
    pool: &Pool<D::Db>,
    reseals: impl IntoIterator<Item = Reseal>,
) {
    for r in reseals {
        note_reseal(D::reseal(pool, &r).await, &r);
    }
}

/// `find_for_user` and `find_active_for_user`: the user's devices that
/// `listed` names, newest sighting first, `limit` at most. A row that does
/// not decode is named in a warning and left out, and takes none of the
/// limit: while too few of the rows read, twice as many are asked for.
pub(crate) async fn find_for_user<D: DeviceSql>(
    pool: Pool<D::Db>,
    codec: BindingsCodec,
    tenant: String,
    user: String,
    listed: Listed,
    limit: usize,
) -> Result<Vec<Device>, SqlDeviceStoreError> {
    let mut fetch = limit;
    loop {
        let most = i64::try_from(fetch).unwrap_or(i64::MAX);
        let rows = D::rows_of_user(&pool, &tenant, &user, listed, most).await?;
        let exhausted = rows.len() < fetch;
        let mut read = decode_readable(&codec, rows);
        if read.devices.len() < limit && !exhausted {
            fetch = fetch.saturating_mul(2);
            continue;
        }
        for (device, error) in &read.unreadable {
            tracing::warn!(tenant_id = %tenant, device_id = %device, %error, "a device of a user cannot be read and is left out of the user's devices");
        }
        reseal_rows::<D>(&pool, read.reseals).await;
        read.devices.truncate(limit);
        return Ok(read.devices);
    }
}

/// `find_ids_by_refresh_family`: the ids the family index names. No bindings
/// are read, so a row that does not decode is named with the rest.
pub(crate) async fn find_ids_by_refresh_family<D: DeviceSql>(
    pool: Pool<D::Db>,
    tenant: String,
    family: String,
) -> Result<Vec<DeviceId>, SqlDeviceStoreError> {
    let mut ids = Vec::new();
    for id in D::family_ids(&pool, &tenant, &family).await? {
        match DeviceId::try_new(&id) {
            Ok(id) => ids.push(id),
            // No call names such a row, so none can revoke it; the others
            // still are.
            Err(error) => {
                tracing::warn!(tenant_id = %tenant, %error, "a device of a refresh family has an id that is none; it is left out");
            }
        }
    }
    Ok(ids)
}

/// Current trust level of a device row, `None` when the row is absent.
pub(crate) async fn fetch_trust_level<D: DeviceSql>(
    pool: &Pool<D::Db>,
    tenant: &str,
    device_id: &str,
) -> Result<Option<DeviceTrustLevel>, SqlDeviceStoreError> {
    parse_stored_trust(D::trust_level(pool, tenant, device_id).await?)
}

/// A device store error is a serialization failure only when the engine
/// refused the statement with SQLSTATE 40001; none of the store's own
/// errors is one.
impl SerializationFailure for SqlDeviceStoreError {
    fn is_serialization_failure(&self) -> bool {
        matches!(self, Self::Db(e) if e.is_serialization_failure())
    }
}

/// `save`: upsert `device` (already passed through `for_save`) and rewrite
/// its refresh-family index in one transaction, so a concurrent
/// `find_by_refresh_family` sees the index before or after, never half of
/// it. A stored revoked row is left as it is: the upsert itself refuses it,
/// in the same statement as the write.
pub(crate) async fn save<D: DeviceSql>(
    pool: Pool<D::Db>,
    codec: BindingsCodec,
    device: Device,
) -> Result<(), SqlDeviceStoreError> {
    let w = DeviceWrite::new(&codec, &device)?;
    let (pool, w) = (&pool, &w);
    retry_serialization_failures(D::SERIALIZATION_ATTEMPTS, move || save_once::<D>(pool, w))
        .await?;
    Ok(())
}

/// One run of [`save`]'s transaction.
async fn save_once<D: DeviceSql>(pool: &Pool<D::Db>, w: &DeviceWrite) -> Result<(), sqlx::Error> {
    let mut tx = D::begin_write(pool).await?;
    if !D::upsert(&mut tx, w).await? {
        return tx.rollback().await;
    }
    D::rewrite_family_index(&mut tx, &w.tenant, &w.id, &w.family_ids).await?;
    tx.commit().await
}

/// The connection a create runs on. It goes back to the pool only once the
/// create has released what it took (see [`DeviceSql::end_create`]); on any
/// other exit, including the future being dropped part-way, it is closed
/// instead, which ends its session and frees a session lock it may still
/// hold. A pooled connection that kept such a lock would block every later
/// create of the key until the process ended.
struct CreateConn<DB: Database> {
    conn: sqlx::pool::PoolConnection<DB>,
    released: bool,
}

impl<DB: Database> CreateConn<DB> {
    async fn acquire(pool: &Pool<DB>) -> Result<Self, sqlx::Error> {
        Ok(Self {
            conn: pool.acquire().await?,
            released: false,
        })
    }
}

impl<DB: Database> Drop for CreateConn<DB> {
    fn drop(&mut self) {
        if !self.released {
            self.conn.close_on_drop();
        }
    }
}

/// `create_or_find`: the live device of `device`'s create key when there is
/// one, or `device` (already passed through `for_save`) inserted with its
/// family index, serialised against every other create of that key.
pub(crate) async fn create_or_find<D: DeviceSql>(
    pool: Pool<D::Db>,
    codec: BindingsCodec,
    device: Device,
) -> Result<Device, SqlDeviceStoreError> {
    let w = DeviceWrite::new(&codec, &device)?;
    let (on, by, of, write) = (&pool, &codec, &device, &w);
    // A run the engine refused has rolled back and released its lock, and
    // its connection has gone back to the pool or been closed.
    let (existing, reseal) = retry_serialization_failures(D::SERIALIZATION_ATTEMPTS, move || {
        create_once::<D>(on, by, of, write)
    })
    .await?;
    match existing {
        Some(existing) => {
            // The connection went back before the re-seal asks the pool for
            // one.
            reseal_rows::<D>(&pool, reseal).await;
            Ok(existing)
        }
        None => Ok(device),
    }
}

/// One run of [`create_or_find`]: take the create lock on a connection of
/// its own, read and insert under it, end the transaction and release the
/// lock, and give the connection back.
async fn create_once<D: DeviceSql>(
    pool: &Pool<D::Db>,
    codec: &BindingsCodec,
    device: &Device,
    w: &DeviceWrite,
) -> Result<(Option<Device>, Option<Reseal>), SqlDeviceStoreError> {
    // One connection for the lock and the transaction: a session lock
    // belongs to the connection, and is released on it only after the
    // transaction has ended.
    let mut held = CreateConn::acquire(pool).await?;
    let mut tx = D::begin_create(&mut held.conn, device).await?;
    let outcome = create_locked::<D>(codec, &mut tx, w).await;
    let ended = match &outcome {
        Ok((None, _)) => tx.commit().await,
        _ => tx.rollback().await,
    };
    ended?;
    D::end_create(&mut held.conn, device).await?;
    held.released = true;
    outcome
}

/// The body of `create_or_find` under the create lock: the existing live row
/// of the key when there is one (nothing is written), or the insert of `w`
/// and its family index.
async fn create_locked<D: DeviceSql>(
    codec: &BindingsCodec,
    tx: &mut Transaction<'_, D::Db>,
    w: &DeviceWrite,
) -> Result<(Option<Device>, Option<Reseal>), SqlDeviceStoreError> {
    if let (Some(existing), reseal) = decode_optional(codec, D::live_of_key(tx, w).await?)? {
        return Ok((Some(existing), reseal));
    }
    D::insert(tx, w).await?;
    D::rewrite_family_index(tx, &w.tenant, &w.id, &w.family_ids).await?;
    Ok((None, None))
}

/// `replace_bindings`: swap a device's bindings from `expected` to
/// `bindings` while the row still holds what was read, and rewrite its
/// refresh-family index in the same transaction.
pub(crate) async fn replace_bindings<D: DeviceSql>(
    pool: Pool<D::Db>,
    codec: BindingsCodec,
    tenant: String,
    device_id: String,
    expected: Vec<DeviceBinding>,
    bindings: Vec<DeviceBinding>,
) -> Result<BindingsUpdate, SqlDeviceStoreError> {
    let row = D::trust_and_bindings(&pool, &tenant, &device_id).await?;
    let swap = match plan_bindings_swap(&codec, &tenant, &device_id, row, &expected, &bindings)? {
        SwapPlan::Settled(outcome) => return Ok(outcome),
        SwapPlan::Write(swap) => swap,
    };
    let (on, t, id, sw) = (&pool, tenant.as_str(), device_id.as_str(), &swap);
    let written = retry_serialization_failures(D::SERIALIZATION_ATTEMPTS, move || {
        swap_once::<D>(on, t, id, sw)
    })
    .await?;
    if !written {
        // Nothing written. The transaction has ended before the re-read,
        // which needs a pooled connection of its own: with a one-connection
        // pool it would otherwise wait for the connection the transaction
        // held.
        let current = fetch_trust_level::<D>(&pool, &tenant, &device_id).await?;
        return Ok(bindings_update_after_miss(current));
    }
    Ok(BindingsUpdate::Written)
}

/// One run of [`replace_bindings`]'s transaction: `true` when the swap was
/// written with its family index, `false` when it matched no row.
async fn swap_once<D: DeviceSql>(
    pool: &Pool<D::Db>,
    tenant: &str,
    device_id: &str,
    swap: &BindingsSwap,
) -> Result<bool, sqlx::Error> {
    let mut tx = D::begin_write(pool).await?;
    // Only the bindings column is written, only on a row that is not
    // Revoked, and only while it still holds the bytes that were read: the
    // engine evaluates the conditions and the write together, so a
    // revocation cannot be undone, a revoked device cannot gain a binding,
    // and a concurrent bindings edit makes this match no row instead of
    // being overwritten.
    if D::swap_bindings(&mut tx, tenant, device_id, swap).await? == 0 {
        tx.rollback().await?;
        return Ok(false);
    }
    D::rewrite_family_index(&mut tx, tenant, device_id, &swap.family_ids).await?;
    tx.commit().await?;
    Ok(true)
}

/// `record_sighting`: move `last_seen_at` forward, then report the level the
/// row has now. Revoked means the sighting did not touch it; a missing row
/// is a missing device.
pub(crate) async fn record_sighting<D: DeviceSql>(
    pool: Pool<D::Db>,
    tenant: String,
    device_id: String,
    ts: i64,
) -> Result<DeviceTrustLevel, SqlDeviceStoreError> {
    D::touch(&pool, &tenant, &device_id, ts).await?;
    let level = fetch_trust_level::<D>(&pool, &tenant, &device_id).await?;
    sighting_level(level, tenant, device_id)
}

/// `set_trust_level_if`: one conditional `UPDATE` per attempt. The engine
/// checks the current level and writes in a single statement, so a
/// revocation that lands first makes this match no row instead of being
/// overwritten.
pub(crate) async fn set_trust_level_if<D: DeviceSql>(
    pool: Pool<D::Db>,
    tenant: String,
    device_id: String,
    expected: DeviceTrustLevel,
    w: GuardedTrustWrite,
) -> Result<TrustTransition, SqlDeviceStoreError> {
    for _ in 0..TRANSITION_ATTEMPTS {
        if D::guarded_trust(&pool, &tenant, &device_id, &w).await? > 0 {
            return Ok(TrustTransition::Applied);
        }
        let current = fetch_trust_level::<D>(&pool, &tenant, &device_id).await?;
        if let Some(outcome) = transition_after_miss(current, expected) {
            return Ok(outcome);
        }
        // The row is at `expected` again: the write lost a race with a
        // change that has since been undone. Try it again.
    }
    // Every attempt lost a race: the row was never found at another level,
    // so the change is neither applied nor refused.
    Err(SqlDeviceStoreError::Contended {
        tenant_id: tenant,
        device_id,
    })
}

/// `claim_owner`: one conditional `UPDATE` sets the owner only while there
/// is none, so of two users racing for an unowned device exactly one matches
/// a row; the other reads who won.
pub(crate) async fn claim_owner<D: DeviceSql>(
    pool: Pool<D::Db>,
    tenant: String,
    device_id: String,
    user: String,
) -> Result<OwnerClaim, SqlDeviceStoreError> {
    if D::claim(&pool, &tenant, &device_id, &user).await? > 0 {
        return Ok(OwnerClaim::Claimed);
    }
    let owner = D::owner(&pool, &tenant, &device_id).await?;
    Ok(claim_after_miss(owner, &user))
}

/// `sweep`: the retention stages against `tenant`'s rows, each in batches of
/// [`SWEEP_BATCH`] rows, so no statement holds the locks of a whole tenant's
/// table.
pub(crate) async fn sweep<D: DeviceSql>(
    pool: Pool<D::Db>,
    tenant: String,
    cutoffs: SweepCutoffs,
) -> Result<SweepCounts, SqlDeviceStoreError> {
    sweep_in_batches::<D>(&pool, &tenant, &cutoffs, SWEEP_BATCH)
        .await
        .map(|(counts, _)| counts)
}

/// [`sweep`] with the batch size chosen, also returning how many statements
/// ran.
pub(crate) async fn sweep_in_batches<D: DeviceSql>(
    pool: &Pool<D::Db>,
    tenant: &str,
    cutoffs: &SweepCutoffs,
    batch: i64,
) -> Result<(SweepCounts, u32), SqlDeviceStoreError> {
    let stage = |stage| {
        in_batches(batch, move || {
            D::sweep_stage(pool, stage, tenant, cutoffs, batch)
        })
    };
    let (_, s0) = stage(SweepStage::StampRevoked).await?;
    let (trusted_to_seen, s1) = stage(SweepStage::DemoteTrusted).await?;
    let (seen_to_revoked, s2) = stage(SweepStage::RevokeSeen).await?;
    let (revoked_purged, s3) = stage(SweepStage::Purge).await?;
    Ok((
        SweepCounts {
            trusted_to_seen,
            seen_to_revoked,
            revoked_purged,
            // Each stage decides and moves its rows in one statement: a row
            // is moved or it was not due.
            skipped: 0,
        },
        s0 + s1 + s2 + s3,
    ))
}
