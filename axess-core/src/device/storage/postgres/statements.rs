//! The PostgreSQL statements the multi-statement device operations
//! ([`ops`](crate::device::storage::sql_common::ops)) are built from.
//!
//! A statement run on the pool runs at the server's default isolation and,
//! when the server refuses it as a serialization failure (SQLSTATE 40001),
//! a write again in a transaction begun at READ COMMITTED and a read again
//! as it is: each write names its row by key and states its condition in
//! the statement, written for READ COMMITTED, where a write that waited on a
//! concurrent commit is checked again against the committed row.

use sqlx::{Connection as _, PgConnection, PgPool, Postgres, Transaction};

use crate::device::storage::sql_common::create_lock::create_lock_key;
use crate::device::storage::sql_common::ops::{DeviceSql, Listed, SweepStage};
use crate::device::storage::sql_common::renew::{PAGE, StoredBindings};
use crate::device::storage::sql_common::{
    BindingsSwap, DeviceRow, DeviceWrite, FAMILY_INSERT_CHUNK, GuardedTrustWrite, Reseal,
    SqlDeviceStoreError, SweepCutoffs, bind_device_write, push_family_rows, select_devices,
};
use crate::device::types::Device;
use crate::session::storage::sql_helpers::serialization::{
    POSTGRES_ATTEMPTS, READ_COMMITTED, execute_postgres, retry_serialization_failures,
};

/// One page of the rows of every tenant, after a tenant and a device id. The
/// two columns are compared as one value, which the primary key answers from
/// where the page begins; the same condition written with `OR` reads the
/// table from its first row again for every page.
pub(super) const BINDINGS_PAGE: &str = "SELECT tenant_id, id, bindings FROM devices \
     WHERE (tenant_id, id) > ($1, $2) \
     ORDER BY tenant_id, id LIMIT $3";

/// The PostgreSQL dialect of the device store.
pub(super) struct PostgresSql;

impl DeviceSql for PostgresSql {
    type Db = Postgres;

    /// A server defaulting to REPEATABLE READ or SERIALIZABLE, and
    /// CockroachDB with READ COMMITTED switched off, refuse a transaction a
    /// concurrent commit got in the way of; it then runs again.
    const SERIALIZATION_ATTEMPTS: u32 = POSTGRES_ATTEMPTS;

    async fn begin_write(pool: &PgPool) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
        // READ COMMITTED whatever the server, role or database defaults to,
        // the level the transactions' statements are written for: the first
        // one locks the device's row and decides against the row as
        // committed, and the family index rows the rest rewrite are only
        // written by a holder of that lock. At REPEATABLE READ or
        // SERIALIZABLE a write that waited on the row is refused instead.
        pool.begin_with(READ_COMMITTED).await
    }

    async fn begin_create<'c>(
        conn: &'c mut PgConnection,
        device: &Device,
    ) -> Result<Transaction<'c, Postgres>, SqlDeviceStoreError> {
        // A transaction-scoped advisory lock on the create key serialises
        // the read and the insert against every other create of that key;
        // it is released with the transaction on every path, after the
        // commit is visible. The transaction runs at READ COMMITTED whatever
        // the server, role or database defaults to: there each statement
        // reads what committed before it began, so the read after the lock
        // sees the row of a create that held the lock before. At REPEATABLE
        // READ or SERIALIZABLE the snapshot would be taken by the lock
        // statement itself, before it waited, and a creator that waited
        // would insert a second device or fail. CockroachDB runs the
        // transaction at SERIALIZABLE on a cluster that has READ COMMITTED
        // switched off, where serializability rules out a second device and
        // a creator it refuses as a serialization failure runs again. The
        // key is a digest computed here, since CockroachDB has no
        // `hashtext`.
        let mut tx = conn.begin_with(READ_COMMITTED).await?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(create_lock_key(device))
            .execute(&mut *tx)
            .await?;
        Ok(tx)
    }

    async fn end_create(_: &mut PgConnection, _: &Device) -> Result<(), sqlx::Error> {
        Ok(())
    }

    async fn live_of_key(
        tx: &mut Transaction<'_, Postgres>,
        w: &DeviceWrite,
    ) -> Result<Option<DeviceRow>, sqlx::Error> {
        sqlx::query_as(select_devices!(
            "WHERE tenant_id = $1 AND fingerprint_hash = $2 AND user_id IS NOT DISTINCT FROM $3 \
               AND trust_level <> 'Revoked' \
             ORDER BY last_seen_at DESC, id ASC LIMIT 1"
        ))
        .bind(&w.tenant)
        .bind(&w.fingerprint)
        .bind(w.user_id.as_deref())
        .fetch_optional(&mut **tx)
        .await
    }

    async fn insert(
        tx: &mut Transaction<'_, Postgres>,
        w: &DeviceWrite,
    ) -> Result<(), sqlx::Error> {
        bind_device_write!(
            sqlx::query(
                "INSERT INTO devices \
                     (tenant_id, id, user_id, trust_level, fingerprint_hash, \
                      first_seen_at, last_seen_at, revoked_at, demoted_at, bindings) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
            ),
            w
        )
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    async fn upsert(
        tx: &mut Transaction<'_, Postgres>,
        w: &DeviceWrite,
    ) -> Result<bool, sqlx::Error> {
        // The update half applies only to a row that is not revoked; the
        // conflicting row is locked and judged in the same statement as the
        // write.
        let written = bind_device_write!(
            sqlx::query(
                "INSERT INTO devices \
                     (tenant_id, id, user_id, trust_level, fingerprint_hash, \
                      first_seen_at, last_seen_at, revoked_at, demoted_at, bindings) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
                 ON CONFLICT (tenant_id, id) DO UPDATE SET \
                     user_id          = EXCLUDED.user_id, \
                     trust_level      = EXCLUDED.trust_level, \
                     fingerprint_hash = EXCLUDED.fingerprint_hash, \
                     first_seen_at    = EXCLUDED.first_seen_at, \
                     last_seen_at     = EXCLUDED.last_seen_at, \
                     revoked_at       = EXCLUDED.revoked_at, \
                     demoted_at       = EXCLUDED.demoted_at, \
                     bindings         = EXCLUDED.bindings \
                 WHERE devices.trust_level <> 'Revoked'",
            ),
            w
        )
        .execute(&mut **tx)
        .await?
        .rows_affected();
        Ok(written > 0)
    }

    async fn rewrite_family_index(
        tx: &mut Transaction<'_, Postgres>,
        tenant: &str,
        device_id: &str,
        family_ids: &[String],
    ) -> Result<(), sqlx::Error> {
        sqlx::query("DELETE FROM device_bindings_refresh WHERE tenant_id = $1 AND device_id = $2")
            .bind(tenant)
            .bind(device_id)
            .execute(&mut **tx)
            .await?;
        // One multi-row insert per chunk keeps a device with many families
        // to a handful of statements, under the bind-parameter cap.
        for chunk in family_ids.chunks(FAMILY_INSERT_CHUNK) {
            let mut insert = sqlx::QueryBuilder::<Postgres>::new(
                "INSERT INTO device_bindings_refresh (tenant_id, device_id, family_id) ",
            );
            push_family_rows(&mut insert, chunk, tenant, device_id);
            insert.push(" ON CONFLICT DO NOTHING");
            insert.build().execute(&mut **tx).await?;
        }
        Ok(())
    }

    async fn trust_and_bindings(
        pool: &PgPool,
        tenant: &str,
        device_id: &str,
    ) -> Result<Option<(String, String)>, sqlx::Error> {
        retry_serialization_failures(POSTGRES_ATTEMPTS, || {
            sqlx::query_as(
                "SELECT trust_level, bindings FROM devices WHERE tenant_id = $1 AND id = $2",
            )
            .bind(tenant)
            .bind(device_id)
            .fetch_optional(pool)
        })
        .await
    }

    async fn swap_bindings(
        tx: &mut Transaction<'_, Postgres>,
        tenant: &str,
        device_id: &str,
        swap: &BindingsSwap,
    ) -> Result<u64, sqlx::Error> {
        Ok(sqlx::query(
            "UPDATE devices SET bindings = $3 \
             WHERE tenant_id = $1 AND id = $2 AND trust_level <> 'Revoked' AND bindings = $4",
        )
        .bind(tenant)
        .bind(device_id)
        .bind(&swap.blob)
        .bind(&swap.stored)
        .execute(&mut **tx)
        .await?
        .rows_affected())
    }

    async fn rows_of_user(
        pool: &PgPool,
        tenant: &str,
        user: &str,
        listed: Listed,
        limit: i64,
    ) -> Result<Vec<DeviceRow>, sqlx::Error> {
        let query = match listed {
            Listed::All => select_devices!(
                "WHERE tenant_id = $1 AND user_id = $2 \
                 ORDER BY last_seen_at DESC, id ASC LIMIT $3"
            ),
            Listed::Active => select_devices!(
                "WHERE tenant_id = $1 AND user_id = $2 \
                   AND trust_level <> 'Revoked' \
                 ORDER BY last_seen_at DESC, id ASC LIMIT $3"
            ),
        };
        retry_serialization_failures(POSTGRES_ATTEMPTS, || {
            sqlx::query_as(query)
                .bind(tenant)
                .bind(user)
                .bind(limit)
                .fetch_all(pool)
        })
        .await
    }

    async fn family_ids(
        pool: &PgPool,
        tenant: &str,
        family: &str,
    ) -> Result<Vec<String>, sqlx::Error> {
        retry_serialization_failures(POSTGRES_ATTEMPTS, || {
            sqlx::query_scalar(
                "SELECT d.id FROM devices d \
                 INNER JOIN device_bindings_refresh r \
                   ON d.tenant_id = r.tenant_id AND d.id = r.device_id \
                 WHERE r.tenant_id = $1 AND r.family_id = $2 \
                 ORDER BY d.last_seen_at DESC, d.id ASC",
            )
            .bind(tenant)
            .bind(family)
            .fetch_all(pool)
        })
        .await
    }

    async fn trust_level(
        pool: &PgPool,
        tenant: &str,
        device_id: &str,
    ) -> Result<Option<String>, sqlx::Error> {
        retry_serialization_failures(POSTGRES_ATTEMPTS, || {
            sqlx::query_scalar("SELECT trust_level FROM devices WHERE tenant_id = $1 AND id = $2")
                .bind(tenant)
                .bind(device_id)
                .fetch_optional(pool)
        })
        .await
    }

    async fn touch(
        pool: &PgPool,
        tenant: &str,
        device_id: &str,
        ts: i64,
    ) -> Result<(), sqlx::Error> {
        // Forward only, against the row as committed: a later sighting or
        // a revocation that landed meanwhile is kept.
        execute_postgres(pool, || {
            sqlx::query(
                "UPDATE devices SET last_seen_at = CASE \
                     WHEN trust_level <> 'Revoked' AND last_seen_at < $3 THEN $3 \
                     ELSE last_seen_at END \
                 WHERE tenant_id = $1 AND id = $2",
            )
            .bind(tenant)
            .bind(device_id)
            .bind(ts)
        })
        .await?;
        Ok(())
    }

    async fn guarded_trust(
        pool: &PgPool,
        tenant: &str,
        device_id: &str,
        w: &GuardedTrustWrite,
    ) -> Result<u64, sqlx::Error> {
        // On the condition that the row holds the level read: at READ
        // COMMITTED a change that landed meanwhile makes it match no row,
        // and the caller reads the level again.
        Ok(execute_postgres(pool, || {
            sqlx::query(
                "UPDATE devices SET trust_level = $4, \
                        revoked_at = CASE WHEN $3::text = $4::text THEN revoked_at ELSE $5::bigint END, \
                        demoted_at = CASE WHEN $6::bigint = 1 THEN demoted_at ELSE $7::bigint END \
                 WHERE tenant_id = $1 AND id = $2 AND trust_level = $3",
            )
            .bind(tenant)
            .bind(device_id)
            .bind(w.expected)
            .bind(w.new)
            .bind(w.revoked_at)
            .bind(w.keep_demoted)
            .bind(w.demoted_at)
        })
        .await?
        .rows_affected())
    }

    async fn claim(
        pool: &PgPool,
        tenant: &str,
        device_id: &str,
        user: &str,
    ) -> Result<u64, sqlx::Error> {
        // An unowned row that is not revoked, checked against the row as
        // committed: a claim or revocation that landed meanwhile makes it
        // match no row, and the caller reads the owner.
        Ok(execute_postgres(pool, || {
            sqlx::query(
                "UPDATE devices SET user_id = $3 \
                 WHERE tenant_id = $1 AND id = $2 AND user_id IS NULL \
                   AND trust_level <> 'Revoked'",
            )
            .bind(tenant)
            .bind(device_id)
            .bind(user)
        })
        .await?
        .rows_affected())
    }

    async fn owner(
        pool: &PgPool,
        tenant: &str,
        device_id: &str,
    ) -> Result<Option<Option<String>>, sqlx::Error> {
        retry_serialization_failures(POSTGRES_ATTEMPTS, || {
            sqlx::query_scalar("SELECT user_id FROM devices WHERE tenant_id = $1 AND id = $2")
                .bind(tenant)
                .bind(device_id)
                .fetch_optional(pool)
        })
        .await
    }

    async fn reseal(pool: &PgPool, r: &Reseal) -> Result<u64, sqlx::Error> {
        // On the condition that the row holds the bytes read: a bindings
        // write that landed meanwhile makes it match no row.
        Ok(execute_postgres(pool, || {
            sqlx::query(
                "UPDATE devices SET bindings = $3 \
                 WHERE tenant_id = $1 AND id = $2 AND bindings = $4",
            )
            .bind(&r.tenant)
            .bind(&r.id)
            .bind(&r.blob)
            .bind(&r.stored)
        })
        .await?
        .rows_affected())
    }

    async fn bindings_page(
        pool: &PgPool,
        tenant: &str,
        device_id: &str,
    ) -> Result<Vec<StoredBindings>, sqlx::Error> {
        retry_serialization_failures(POSTGRES_ATTEMPTS, || {
            sqlx::query_as(BINDINGS_PAGE)
                .bind(tenant)
                .bind(device_id)
                .bind(PAGE)
                .fetch_all(pool)
        })
        .await
    }

    async fn sweep_stage(
        pool: &PgPool,
        stage: SweepStage,
        tenant: &str,
        cutoffs: &SweepCutoffs,
        batch: i64,
    ) -> Result<u64, sqlx::Error> {
        // Each statement repeats the subquery's conditions in the outer
        // WHERE: under READ COMMITTED a row changed by a concurrent commit is
        // re-checked against the outer conditions only, so a revocation that
        // lands meanwhile must fail them rather than be overwritten. The
        // condition of a stage is written once and placed in both positions.
        // A batch the server refuses as a serialization failure runs again by
        // itself: the batches before it have committed.
        macro_rules! stage_sql {
            ($set:literal, $cond:literal, $limit:literal) => {
                concat!(
                    $set,
                    " WHERE ",
                    $cond,
                    " AND id IN (SELECT id FROM devices WHERE ",
                    $cond,
                    " LIMIT ",
                    $limit,
                    ")"
                )
            };
        }
        let query = || {
            match stage {
                SweepStage::StampRevoked => sqlx::query(stage_sql!(
                    "UPDATE devices SET revoked_at = $2",
                    "tenant_id = $1 AND trust_level = 'Revoked' AND revoked_at IS NULL",
                    "$3"
                ))
                .bind(tenant)
                .bind(cutoffs.now)
                .bind(batch),
                SweepStage::DemoteTrusted => sqlx::query(stage_sql!(
                    "UPDATE devices SET trust_level = 'Seen', demoted_at = $3",
                    "tenant_id = $1 AND trust_level = 'Trusted' AND last_seen_at < $2",
                    "$4"
                ))
                .bind(tenant)
                .bind(cutoffs.trusted)
                .bind(cutoffs.now)
                .bind(batch),
                SweepStage::RevokeSeen => sqlx::query(stage_sql!(
                    "UPDATE devices SET trust_level = 'Revoked', revoked_at = $3, demoted_at = NULL",
                    "tenant_id = $1 AND trust_level = 'Seen' AND last_seen_at < $2 AND (demoted_at IS NULL OR demoted_at < $2)",
                    "$4"
                ))
                .bind(tenant)
                .bind(cutoffs.seen)
                .bind(cutoffs.now)
                .bind(batch),
                SweepStage::Purge => sqlx::query(stage_sql!(
                    "DELETE FROM devices",
                    "tenant_id = $1 AND trust_level = 'Revoked' AND revoked_at IS NOT NULL AND revoked_at < $2",
                    "$3"
                ))
                .bind(tenant)
                .bind(cutoffs.grace)
                .bind(batch),
            }
        };
        Ok(execute_postgres(pool, query).await?.rows_affected())
    }
}
