//! PostgreSQL-backed [`DeviceStore`] using sqlx.
//!
//! # Cross-dialect parity contract
//!
//! The `sqlite` sibling describes the cross-dialect contract: this file
//! MUST stay column-for-column in sync with it and with the `mysql` one.
//!
//! # Schema
//!
//! ```sql
//! CREATE TABLE IF NOT EXISTS devices (
//!     tenant_id        TEXT   NOT NULL,
//!     id               TEXT   NOT NULL,
//!     user_id          TEXT,
//!     trust_level      TEXT   NOT NULL,
//!     fingerprint_hash BYTEA  NOT NULL,
//!     first_seen_at    BIGINT NOT NULL,
//!     last_seen_at     BIGINT NOT NULL,
//!     revoked_at       BIGINT,
//!     demoted_at       BIGINT,
//!     bindings         TEXT   NOT NULL,
//!     PRIMARY KEY (tenant_id, id)
//! );
//!
//! CREATE INDEX IF NOT EXISTS idx_devices_fingerprint_seen
//!     ON devices (tenant_id, fingerprint_hash, last_seen_at DESC, id);
//! CREATE INDEX IF NOT EXISTS idx_devices_sweep
//!     ON devices (tenant_id, trust_level, last_seen_at);
//! CREATE INDEX IF NOT EXISTS idx_devices_revoked_at
//!     ON devices (tenant_id, revoked_at) WHERE trust_level = 'Revoked';
//! CREATE INDEX IF NOT EXISTS idx_devices_user_seen
//!     ON devices (tenant_id, user_id, last_seen_at DESC, id);
//! CREATE INDEX IF NOT EXISTS idx_devices_user_fingerprint_seen
//!     ON devices (tenant_id, user_id, fingerprint_hash, last_seen_at DESC, id);
//!
//! CREATE TABLE IF NOT EXISTS device_bindings_refresh (
//!     tenant_id TEXT NOT NULL,
//!     device_id TEXT NOT NULL,
//!     family_id TEXT NOT NULL,
//!     PRIMARY KEY (tenant_id, device_id, family_id),
//!     FOREIGN KEY (tenant_id, device_id)
//!         REFERENCES devices (tenant_id, id) ON DELETE CASCADE
//! );
//!
//! CREATE INDEX IF NOT EXISTS idx_device_bindings_refresh_family
//!     ON device_bindings_refresh (tenant_id, family_id);
//! ```
//!
//! Mirrors `SqliteDeviceStore` with the SQL-dialect
//! changes Postgres requires (`$1` binds, `BIGINT`, `BYTEA`).
//!
//! `demoted_at` is the instant a `Trusted` row was moved down to `Seen`
//! (`NULL` for a device that was never trusted); the sweep gives a demoted
//! device its full `seen_idle` window from it.
//!
//! # Upgrading an existing deployment
//!
//! `CREATE TABLE IF NOT EXISTS` leaves an existing table as it is, so a
//! deployment created before `demoted_at` existed must run, once:
//!
//! ```sql
//! ALTER TABLE devices ADD COLUMN IF NOT EXISTS demoted_at BIGINT;
//! ```
//!
//! Rows that were already `Seen` carry `NULL` and so read as never trusted:
//! the first sweep after the upgrade revokes those idle for more than
//! `seen_idle` (30 days by default), including ones demoted earlier.
//!
//! `find_for_user` is served by `idx_devices_user_seen`, and
//! `find_by_fingerprint_for_user` by `idx_devices_user_fingerprint_seen`,
//! each in the order the lookup returns, `id` included. `init_schema`
//! creates them on startup (`IF NOT EXISTS`) and then drops
//! `idx_devices_user` and `idx_devices_user_fingerprint`, the indexes of
//! earlier releases they replace, which lack `id`. To do the same without
//! running `init_schema`, run:
//!
//! ```sql
//! CREATE INDEX IF NOT EXISTS idx_devices_user_seen
//!     ON devices (tenant_id, user_id, last_seen_at DESC, id);
//! CREATE INDEX IF NOT EXISTS idx_devices_user_fingerprint_seen
//!     ON devices (tenant_id, user_id, fingerprint_hash, last_seen_at DESC, id);
//! DROP INDEX IF EXISTS idx_devices_user;
//! DROP INDEX IF EXISTS idx_devices_user_fingerprint;
//! ```
//!
//! # Isolation
//!
//! The store is correct whatever isolation the server, role or database
//! defaults to (`default_transaction_isolation`), and on CockroachDB. Its
//! writes are written for READ COMMITTED, where a write that waited on a
//! row a concurrent transaction changed checks its condition against the
//! committed row; at REPEATABLE READ and SERIALIZABLE PostgreSQL refuses
//! such a write as a serialization failure (SQLSTATE 40001) instead. So
//! every transaction (a save, a bindings swap with its index, a create)
//! begins at READ COMMITTED, and every other statement runs at the default,
//! in one round trip, and runs again when the server refuses it, a write in
//! a transaction begun at READ COMMITTED. CockroachDB runs a transaction at
//! SERIALIZABLE unless READ COMMITTED is asked for and enabled on the
//! cluster; a run it refuses runs again, up to ten times in all.

use std::future::Future;

use axess_clock::Timestamp;
use sqlx::PgPool;

use crate::authn::ids::{DeviceId, TenantId, UserId};
use crate::device::storage::sql_common::{
    BindingsCodec, DeviceRow, GuardedTrustWrite, SqlDeviceStoreError, SweepCutoffs, TrustWrite,
    decode_all, decode_optional, require_row, select_devices, utc_to_unix,
};
use crate::device::store::{
    BindingsUpdate, DeviceStore, OwnerClaim, SweepConfig, SweepCounts, TrustTransition, for_save,
};
use crate::device::types::{Device, DeviceBinding, DeviceTrustLevel, FingerprintHash};
use crate::session::crypto::SessionCrypto;
use crate::session::storage::row_reseal::RowResealReport;
use crate::session::storage::sql_helpers::serialization::{
    POSTGRES_ATTEMPTS, execute_postgres, retry_serialization_failures,
};

mod schema;
mod statements;

use crate::device::storage::sql_common::ops::{self, Listed};
use crate::device::storage::sql_common::renew::renew_all_rows;
use statements::PostgresSql as Sql;

/// PostgreSQL-backed [`DeviceStore`].
///
/// Wrap an existing [`PgPool`] and call
/// [`init_schema`](Self::init_schema) once at startup.
///
/// # Encryption
///
/// Same shape as
/// `SqliteDeviceStore`: the
/// optional [`SessionCrypto`] envelope is applied to the bindings
/// blob only.
#[derive(Clone)]
pub struct PostgresDeviceStore {
    pool: PgPool,
    codec: BindingsCodec,
    sweep_config: SweepConfig,
}

impl PostgresDeviceStore {
    /// Create an encrypted store (recommended for production).
    pub fn new(pool: PgPool, crypto: SessionCrypto) -> Self {
        Self {
            pool,
            codec: BindingsCodec::encrypted(crypto),
            sweep_config: SweepConfig::default(),
        }
    }

    /// Create a plaintext store (development/testing only).
    pub fn plaintext_insecure(pool: PgPool) -> Self {
        tracing::warn!(
            "PostgresDeviceStore created without encryption; \
             do not use in production"
        );
        Self {
            pool,
            codec: BindingsCodec::plaintext(),
            sweep_config: SweepConfig::default(),
        }
    }

    /// Write every device row back in the current form: sealed under the
    /// current key, and with the curve of its device key named. For an
    /// upgrade or a key rotation, where a read re-seals only the rows it
    /// meets.
    ///
    /// The rows of every tenant are read a page at a time and each is
    /// written on the condition that it still holds what was read, so the
    /// run can go on beside serving nodes and never overwrites a write. It
    /// can be stopped at any row and run again: a row already moved is left
    /// alone. A row read only under the
    /// [`LegacyBlobs`](crate::session::LegacyBlobs) policy that does not
    /// prove which device it belongs to is counted as
    /// [`legacy`](RowResealReport::legacy) and left as it is. A row that
    /// cannot be read is named in a warning, counted as
    /// [`refused`](RowResealReport::refused) and left as it is.
    ///
    /// # Errors
    ///
    /// [`SqlDeviceStoreError::Db`] when the database refuses a read or a write. What was moved before it stays moved.
    pub async fn reseal_earlier_rows(&self) -> Result<RowResealReport, SqlDeviceStoreError> {
        renew_all_rows::<Sql>(&self.pool, &self.codec).await
    }

    /// Override the [`SweepConfig`] driving the retention ladder.
    pub fn with_sweep_config(mut self, config: SweepConfig) -> Self {
        self.sweep_config = config;
        self
    }
}

impl DeviceStore for PostgresDeviceStore {
    fn load_fresh(
        &self,
        tenant_id: &TenantId,
        id: &DeviceId,
    ) -> impl Future<Output = Result<Option<Device>, Self::Error>> + Send {
        // No cache of its own: the database is the authoritative store.
        self.load(tenant_id, id)
    }
    type Error = SqlDeviceStoreError;

    fn is_unreadable_row(error: &Self::Error) -> bool {
        error.is_of_one_row()
    }

    fn load(
        &self,
        tenant_id: &TenantId,
        id: &DeviceId,
    ) -> impl Future<Output = Result<Option<Device>, Self::Error>> + Send {
        let pool = self.pool.clone();
        let codec = self.codec.clone();
        let tenant = tenant_id.to_string();
        let device_id = id.to_string();
        async move {
            let row = retry_serialization_failures(POSTGRES_ATTEMPTS, || {
                sqlx::query_as::<_, DeviceRow>(select_devices!("WHERE tenant_id = $1 AND id = $2"))
                    .bind(&tenant)
                    .bind(&device_id)
                    .fetch_optional(&pool)
            })
            .await?;
            let (device, reseal) = decode_optional(&codec, row)?;
            ops::reseal_rows::<Sql>(&pool, reseal).await;
            Ok(device)
        }
    }

    fn find_by_fingerprint(
        &self,
        tenant_id: &TenantId,
        hash: &FingerprintHash,
    ) -> impl Future<Output = Result<Option<Device>, Self::Error>> + Send {
        let pool = self.pool.clone();
        let codec = self.codec.clone();
        let tenant = tenant_id.to_string();
        let bytes = hash.as_bytes().to_vec();
        async move {
            let row = retry_serialization_failures(POSTGRES_ATTEMPTS, || {
                sqlx::query_as::<_, DeviceRow>(select_devices!(
                    "WHERE tenant_id = $1 AND fingerprint_hash = $2 \
                     ORDER BY last_seen_at DESC, id ASC LIMIT 1"
                ))
                .bind(&tenant)
                .bind(&bytes)
                .fetch_optional(&pool)
            })
            .await?;
            let (device, reseal) = decode_optional(&codec, row)?;
            ops::reseal_rows::<Sql>(&pool, reseal).await;
            Ok(device)
        }
    }

    fn find_by_fingerprint_for_user(
        &self,
        tenant_id: &TenantId,
        user_id: &UserId,
        hash: &FingerprintHash,
    ) -> impl Future<Output = Result<Option<Device>, Self::Error>> + Send {
        let pool = self.pool.clone();
        let codec = self.codec.clone();
        let tenant = tenant_id.to_string();
        let uid = user_id.to_string();
        let bytes = hash.as_bytes().to_vec();
        async move {
            let row = retry_serialization_failures(POSTGRES_ATTEMPTS, || {
                sqlx::query_as::<_, DeviceRow>(select_devices!(
                    "WHERE tenant_id = $1 AND user_id = $2 AND fingerprint_hash = $3 \
                     ORDER BY last_seen_at DESC, id ASC LIMIT 1"
                ))
                .bind(&tenant)
                .bind(&uid)
                .bind(&bytes)
                .fetch_optional(&pool)
            })
            .await?;
            let (device, reseal) = decode_optional(&codec, row)?;
            ops::reseal_rows::<Sql>(&pool, reseal).await;
            Ok(device)
        }
    }

    fn find_for_user(
        &self,
        tenant_id: &TenantId,
        user_id: &UserId,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<Device>, Self::Error>> + Send {
        ops::find_for_user::<Sql>(
            self.pool.clone(),
            self.codec.clone(),
            tenant_id.to_string(),
            user_id.to_string(),
            Listed::All,
            limit,
        )
    }

    fn find_by_refresh_family(
        &self,
        tenant_id: &TenantId,
        family_id: &str,
    ) -> impl Future<Output = Result<Vec<Device>, Self::Error>> + Send {
        let pool = self.pool.clone();
        let codec = self.codec.clone();
        let tenant = tenant_id.to_string();
        let family = family_id.to_string();
        async move {
            let rows = retry_serialization_failures(POSTGRES_ATTEMPTS, || {
                sqlx::query_as::<_, DeviceRow>(
                    "SELECT d.tenant_id, d.id, d.user_id, d.trust_level, d.fingerprint_hash, \
                            d.first_seen_at, d.last_seen_at, d.revoked_at, d.demoted_at, \
                            d.bindings \
                     FROM devices d \
                     INNER JOIN device_bindings_refresh r \
                       ON d.tenant_id = r.tenant_id AND d.id = r.device_id \
                     WHERE r.tenant_id = $1 AND r.family_id = $2 \
                     ORDER BY d.last_seen_at DESC, d.id ASC",
                )
                .bind(&tenant)
                .bind(&family)
                .fetch_all(&pool)
            })
            .await?;
            let (devices, reseals) = decode_all(&codec, rows)?;
            ops::reseal_rows::<Sql>(&pool, reseals).await;
            Ok(devices)
        }
    }

    fn find_ids_by_refresh_family(
        &self,
        tenant_id: &TenantId,
        family_id: &str,
    ) -> impl Future<Output = Result<Vec<DeviceId>, Self::Error>> + Send {
        ops::find_ids_by_refresh_family::<Sql>(
            self.pool.clone(),
            tenant_id.to_string(),
            family_id.to_string(),
        )
    }

    fn save(
        &self,
        device: &Device,
        now: Timestamp,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        let pool = self.pool.clone();
        let codec = self.codec.clone();
        let device = for_save(device, now);
        ops::save::<Sql>(pool, codec, device)
    }

    fn create_or_find(
        &self,
        device: &Device,
        now: Timestamp,
    ) -> impl Future<Output = Result<Device, Self::Error>> + Send {
        let pool = self.pool.clone();
        let codec = self.codec.clone();
        let device = for_save(device, now);
        ops::create_or_find::<Sql>(pool, codec, device)
    }

    fn record_sighting(
        &self,
        tenant_id: &TenantId,
        id: &DeviceId,
        now: Timestamp,
    ) -> impl Future<Output = Result<DeviceTrustLevel, Self::Error>> + Send {
        ops::record_sighting::<Sql>(
            self.pool.clone(),
            tenant_id.to_string(),
            id.to_string(),
            utc_to_unix(now),
        )
    }

    fn set_trust_level(
        &self,
        tenant_id: &TenantId,
        id: &DeviceId,
        level: DeviceTrustLevel,
        now: Timestamp,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        let pool = self.pool.clone();
        let tenant = tenant_id.to_string();
        let device_id = id.to_string();
        let w = TrustWrite::new(level, now);
        async move {
            // The CASE reads the row's level from before this statement's
            // assignments: at READ COMMITTED the row as committed, a change
            // that landed while the statement waited included.
            let updated = execute_postgres(&pool, || {
                sqlx::query(
                    "UPDATE devices SET trust_level = $3, \
                            revoked_at = CASE WHEN $3::text = 'Revoked' AND trust_level = 'Revoked' \
                                                   AND revoked_at IS NOT NULL THEN revoked_at \
                                              ELSE $4::bigint END, \
                            demoted_at = CASE WHEN $5::bigint = 0 THEN NULL \
                                              WHEN trust_level = 'Trusted' THEN $6::bigint \
                                              ELSE demoted_at END \
                     WHERE tenant_id = $1 AND id = $2",
                )
                .bind(&tenant)
                .bind(&device_id)
                .bind(w.trust)
                .bind(w.revoked_at)
                .bind(w.to_seen)
                .bind(w.now)
            })
            .await?
            .rows_affected();
            require_row(updated, tenant, device_id)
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
        ops::set_trust_level_if::<Sql>(
            self.pool.clone(),
            tenant_id.to_string(),
            id.to_string(),
            expected,
            GuardedTrustWrite::new(expected, level, now),
        )
    }

    fn replace_bindings(
        &self,
        tenant_id: &TenantId,
        id: &DeviceId,
        expected: &[DeviceBinding],
        bindings: &[DeviceBinding],
        _: Timestamp,
    ) -> impl Future<Output = Result<BindingsUpdate, Self::Error>> + Send {
        let pool = self.pool.clone();
        let codec = self.codec.clone();
        let expected = expected.to_vec();
        let bindings = bindings.to_vec();
        let tenant = tenant_id.to_string();
        let device_id = id.to_string();
        ops::replace_bindings::<Sql>(pool, codec, tenant, device_id, expected, bindings)
    }

    fn claim_owner(
        &self,
        tenant_id: &TenantId,
        id: &DeviceId,
        user: &UserId,
        _: Timestamp,
    ) -> impl Future<Output = Result<OwnerClaim, Self::Error>> + Send {
        ops::claim_owner::<Sql>(
            self.pool.clone(),
            tenant_id.to_string(),
            id.to_string(),
            user.to_string(),
        )
    }

    fn find_active_for_user(
        &self,
        tenant_id: &TenantId,
        user_id: &UserId,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<Device>, Self::Error>> + Send {
        ops::find_for_user::<Sql>(
            self.pool.clone(),
            self.codec.clone(),
            tenant_id.to_string(),
            user_id.to_string(),
            Listed::Active,
            limit,
        )
    }

    fn delete(
        &self,
        tenant_id: &TenantId,
        id: &DeviceId,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        let pool = self.pool.clone();
        let tenant = tenant_id.to_string();
        let device_id = id.to_string();
        async move {
            // By key: it removes what a concurrent write left, and finds
            // nothing behind a concurrent delete.
            execute_postgres(&pool, || {
                sqlx::query("DELETE FROM devices WHERE tenant_id = $1 AND id = $2")
                    .bind(&tenant)
                    .bind(&device_id)
            })
            .await?;
            Ok(())
        }
    }

    fn sweep(
        &self,
        tenant_id: &TenantId,
        now: Timestamp,
    ) -> impl Future<Output = Result<SweepCounts, Self::Error>> + Send {
        let pool = self.pool.clone();
        let cutoffs = SweepCutoffs::new(&self.sweep_config, now);
        let tenant = tenant_id.to_string();
        ops::sweep::<Sql>(pool, tenant, cutoffs)
    }
}

// ── HealthCheck ──────────────────────────────────────────────────────

use crate::health::{HealthCheck, HealthStatus};
use crate::session::storage::sql_helpers::sql_health_probe;

impl HealthCheck for PostgresDeviceStore {
    fn check(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = HealthStatus> + Send + '_>> {
        Box::pin(sql_health_probe(
            "postgres",
            sqlx::query("SELECT 1").execute(&self.pool),
        ))
    }
}

#[cfg(test)]
mod tests;
