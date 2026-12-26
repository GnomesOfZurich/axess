//! The lock a create takes, against a real PostgreSQL or CockroachDB server,
//! ignored by default (`POSTGRES_URL`): concurrent creates of one key leave
//! one device whatever isolation the server defaults to, and a create that
//! is cancelled while it holds its lock gives the lock up.

use super::*;
use crate::device::storage::sql_common::create_lock::create_lock_key;
use crate::device::storage::sql_common::ops::{Listed, SweepStage};
use crate::device::storage::sql_common::renew::StoredBindings;
use crate::device::storage::sql_common::{
    BindingsSwap, DeviceRow, DeviceWrite, GuardedTrustWrite, Reseal, SweepCutoffs,
};
use crate::device::store::consistency::{at, device, tenant};
use crate::testing::sql_live;
use sqlx::{Connection as _, PgConnection, Postgres, Transaction};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

/// Rounds of concurrent creates for each kind of key, and creators a round.
const ROUNDS: u8 = 30;
const CREATORS: usize = 16;

/// The rows of the test tenant whose fingerprint is `fp` repeated.
async fn rows_of_key(store: &PostgresDeviceStore, fp: u8) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM devices WHERE tenant_id = $1 AND fingerprint_hash = $2",
    )
    .bind(tenant().to_string())
    .bind(vec![fp; 32])
    .fetch_one(&store.pool)
    .await
    .unwrap()
}

/// The rows of the test tenant with the id of `d`.
async fn rows_of_id(store: &PostgresDeviceStore, d: &Device) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM devices WHERE tenant_id = $1 AND id = $2")
        .bind(tenant().to_string())
        .bind(d.id.to_string())
        .fetch_one(&store.pool)
        .await
        .unwrap()
}

/// One create of a device, as a race runs it.
type Create = fn(
    PostgresDeviceStore,
    Device,
) -> Pin<Box<dyn Future<Output = Result<Device, SqlDeviceStoreError>> + Send>>;

/// [`race_by`] with the store's own `create_or_find`.
async fn race(store: &PostgresDeviceStore, label: &str) {
    race_by(store, label, |store, d| {
        Box::pin(async move { store.create_or_find(&d, at(10)).await })
    })
    .await;
}

/// Creators of one key start together, an owned key and then an unowned
/// one each round: every creator must get one device back, and the table,
/// not only the answers, must hold one row of the key.
async fn race_by(store: &PostgresDeviceStore, label: &str, create: Create) {
    for owned in [true, false] {
        for round in 0..ROUNDS {
            let fp = round | if owned { 0x40 } else { 0x80 };
            let start = Arc::new(tokio::sync::Barrier::new(CREATORS));
            let creators: Vec<_> = (0..CREATORS)
                .map(|n| {
                    let store = store.clone();
                    let start = start.clone();
                    let mut d = device(
                        &format!("{label}-{owned}-{round}-{n}"),
                        fp,
                        DeviceTrustLevel::Seen,
                        at(10),
                    );
                    if !owned {
                        d.user_id = None;
                    }
                    tokio::spawn(async move {
                        start.wait().await;
                        create(store, d).await
                    })
                })
                .collect();
            let mut ids = Vec::new();
            for c in creators {
                // The error in full, its SQLSTATE included: a create runs
                // again after a serialization failure (40001), and answers
                // one only after its last run.
                let found = c.await.unwrap().unwrap_or_else(|e| {
                    panic!("{label}, owned {owned}, round {round}: a create failed: {e:?}")
                });
                ids.push(found.id);
            }
            ids.sort_by_key(ToString::to_string);
            ids.dedup();
            assert_eq!(
                ids.len(),
                1,
                "{label}, owned {owned}, round {round}: the creators got {} devices",
                ids.len()
            );
            let stored = rows_of_key(store, fp).await;
            assert_eq!(
                stored, 1,
                "{label}, owned {owned}, round {round}: {stored} rows of one create key"
            );
            assert!(store.load(&tenant(), &ids[0]).await.unwrap().is_some());
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn concurrent_creates_of_one_key_leave_one_live_device() {
    let store = PostgresDeviceStore::plaintext_insecure(sql_live::postgres_pool(24).await);
    store.init_schema().await.unwrap();
    race(&store, "default").await;
}

/// A store whose connections default to `level` and the race on it. A
/// server, role or database may default to REPEATABLE READ or SERIALIZABLE
/// (`default_transaction_isolation`); the create must still leave one device
/// and answer every creator, so a creator that waited on the lock has to
/// read what the creator before it committed.
async fn race_by_default_at(label: &str, session: &'static str) {
    let pool = sql_live::postgres_pool_with_session(24, session).await;
    let store = PostgresDeviceStore::plaintext_insecure(pool);
    store.init_schema().await.unwrap();
    race(&store, label).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn concurrent_creates_leave_one_device_on_a_repeatable_read_default() {
    race_by_default_at(
        "repeatable-read",
        "SET default_transaction_isolation TO 'repeatable read'",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn concurrent_creates_leave_one_device_on_a_serializable_default() {
    race_by_default_at(
        "serializable",
        "SET default_transaction_isolation TO 'serializable'",
    )
    .await;
}

/// The PostgreSQL dialect with one change: every transaction (a create, a
/// save, a bindings swap) begins at SERIALIZABLE, as CockroachDB runs it on
/// a cluster that has READ COMMITTED switched off
/// (`sql.txn.read_committed_isolation.enabled = false`). Every statement is
/// the store's own.
pub(super) struct Serializable;

impl DeviceSql for Serializable {
    type Db = Postgres;

    const SERIALIZATION_ATTEMPTS: u32 = PostgresSql::SERIALIZATION_ATTEMPTS;

    async fn begin_write(pool: &PgPool) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
        pool.begin_with("BEGIN TRANSACTION ISOLATION LEVEL SERIALIZABLE")
            .await
    }

    async fn begin_create<'c>(
        conn: &'c mut PgConnection,
        device: &Device,
    ) -> Result<Transaction<'c, Postgres>, SqlDeviceStoreError> {
        let mut tx = conn
            .begin_with("BEGIN TRANSACTION ISOLATION LEVEL SERIALIZABLE")
            .await?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(create_lock_key(device))
            .execute(&mut *tx)
            .await?;
        Ok(tx)
    }

    async fn end_create(conn: &mut PgConnection, device: &Device) -> Result<(), sqlx::Error> {
        PostgresSql::end_create(conn, device).await
    }

    async fn live_of_key(
        tx: &mut Transaction<'_, Postgres>,
        w: &DeviceWrite,
    ) -> Result<Option<DeviceRow>, sqlx::Error> {
        PostgresSql::live_of_key(tx, w).await
    }

    async fn insert(
        tx: &mut Transaction<'_, Postgres>,
        w: &DeviceWrite,
    ) -> Result<(), sqlx::Error> {
        PostgresSql::insert(tx, w).await
    }

    async fn upsert(
        tx: &mut Transaction<'_, Postgres>,
        w: &DeviceWrite,
    ) -> Result<bool, sqlx::Error> {
        PostgresSql::upsert(tx, w).await
    }

    async fn rewrite_family_index(
        tx: &mut Transaction<'_, Postgres>,
        tenant: &str,
        device_id: &str,
        family_ids: &[String],
    ) -> Result<(), sqlx::Error> {
        PostgresSql::rewrite_family_index(tx, tenant, device_id, family_ids).await
    }

    async fn trust_and_bindings(
        pool: &PgPool,
        tenant: &str,
        device_id: &str,
    ) -> Result<Option<(String, String)>, sqlx::Error> {
        PostgresSql::trust_and_bindings(pool, tenant, device_id).await
    }

    async fn swap_bindings(
        tx: &mut Transaction<'_, Postgres>,
        tenant: &str,
        device_id: &str,
        swap: &BindingsSwap,
    ) -> Result<u64, sqlx::Error> {
        PostgresSql::swap_bindings(tx, tenant, device_id, swap).await
    }

    async fn rows_of_user(
        pool: &PgPool,
        tenant: &str,
        user: &str,
        listed: Listed,
        limit: i64,
    ) -> Result<Vec<DeviceRow>, sqlx::Error> {
        PostgresSql::rows_of_user(pool, tenant, user, listed, limit).await
    }

    async fn family_ids(
        pool: &PgPool,
        tenant: &str,
        family: &str,
    ) -> Result<Vec<String>, sqlx::Error> {
        PostgresSql::family_ids(pool, tenant, family).await
    }

    async fn trust_level(
        pool: &PgPool,
        tenant: &str,
        device_id: &str,
    ) -> Result<Option<String>, sqlx::Error> {
        PostgresSql::trust_level(pool, tenant, device_id).await
    }

    async fn touch(
        pool: &PgPool,
        tenant: &str,
        device_id: &str,
        ts: i64,
    ) -> Result<(), sqlx::Error> {
        PostgresSql::touch(pool, tenant, device_id, ts).await
    }

    async fn guarded_trust(
        pool: &PgPool,
        tenant: &str,
        device_id: &str,
        w: &GuardedTrustWrite,
    ) -> Result<u64, sqlx::Error> {
        PostgresSql::guarded_trust(pool, tenant, device_id, w).await
    }

    async fn claim(
        pool: &PgPool,
        tenant: &str,
        device_id: &str,
        user: &str,
    ) -> Result<u64, sqlx::Error> {
        PostgresSql::claim(pool, tenant, device_id, user).await
    }

    async fn owner(
        pool: &PgPool,
        tenant: &str,
        device_id: &str,
    ) -> Result<Option<Option<String>>, sqlx::Error> {
        PostgresSql::owner(pool, tenant, device_id).await
    }

    async fn reseal(pool: &PgPool, r: &Reseal) -> Result<u64, sqlx::Error> {
        PostgresSql::reseal(pool, r).await
    }

    async fn bindings_page(
        pool: &PgPool,
        tenant: &str,
        device_id: &str,
    ) -> Result<Vec<StoredBindings>, sqlx::Error> {
        PostgresSql::bindings_page(pool, tenant, device_id).await
    }

    async fn sweep_stage(
        pool: &PgPool,
        stage: SweepStage,
        tenant: &str,
        cutoffs: &SweepCutoffs,
        batch: i64,
    ) -> Result<u64, sqlx::Error> {
        PostgresSql::sweep_stage(pool, stage, tenant, cutoffs, batch).await
    }
}

/// The race on the create a cluster without READ COMMITTED runs: at
/// SERIALIZABLE a creator that waited on the lock reads with a snapshot
/// from before the previous creator's commit, so the engine refuses its
/// insert as a serialization failure (SQLSTATE 40001), and the create must
/// run again rather than fail or leave a second device.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn concurrent_creates_at_serializable_leave_one_device() {
    let store = PostgresDeviceStore::plaintext_insecure(sql_live::postgres_pool(24).await);
    store.init_schema().await.unwrap();
    race_by(&store, "serializable-create", |store, d| {
        Box::pin(async move {
            ops::create_or_find::<Serializable>(
                store.pool.clone(),
                store.codec.clone(),
                crate::device::store::for_save(&d, at(10)),
            )
            .await
        })
    })
    .await;
}

/// Whether the create lock `key` is free, asked on `observer` in a
/// transaction of its own, so a lock it takes is given up at once. Both
/// engines have `pg_try_advisory_xact_lock(bigint)`.
async fn lock_is_free(observer: &mut sqlx::PgConnection, key: i64) -> bool {
    sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)")
        .bind(key)
        .fetch_one(observer)
        .await
        .unwrap()
}

/// A create that is dropped while it holds its lock must give it up: the
/// next create of the key, or any other, would wait on it. The pool has
/// three connections and the test holds two, so the create runs on the one
/// left, as on a pool of one. The create is held after it has taken its lock
/// by an uncommitted row of another transaction with the device's primary
/// key, which its insert waits on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn a_cancelled_create_does_not_keep_its_lock() {
    let pool = sql_live::postgres_pool(3).await;
    let store = PostgresDeviceStore::plaintext_insecure(pool.clone());
    store.init_schema().await.unwrap();
    let d = device("cancelled", 0x31, DeviceTrustLevel::Seen, at(10));
    let key = create_lock_key(&d);

    let mut holding = pool.begin().await.unwrap();
    sqlx::query(
        "INSERT INTO devices (tenant_id, id, user_id, trust_level, fingerprint_hash, \
         first_seen_at, last_seen_at, bindings) VALUES ($1, $2, NULL, 'Seen', $3, 0, 0, '')",
    )
    .bind(d.tenant_id.to_string())
    .bind(d.id.to_string())
    .bind(vec![0x32u8; 32])
    .execute(&mut *holding)
    .await
    .unwrap();
    let mut observer = pool.acquire().await.unwrap();

    let create = tokio::spawn({
        let store = store.clone();
        let d = d.clone();
        async move { store.create_or_find(&d, at(10)).await }
    });
    let mut waited = 0;
    while lock_is_free(&mut observer, key).await {
        assert!(waited < 500, "the create never took its lock");
        tokio::time::sleep(Duration::from_millis(10)).await;
        waited += 1;
    }
    create.abort();
    assert!(create.await.unwrap_err().is_cancelled());
    holding.rollback().await.unwrap();

    let mut waited = 0;
    while !lock_is_free(&mut observer, key).await {
        assert!(
            waited < 500,
            "a create cancelled while holding its lock still holds it"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
        waited += 1;
    }
    drop(observer);
    assert_eq!(
        rows_of_id(&store, &d).await,
        0,
        "the cancelled create's row"
    );
    let created = tokio::time::timeout(Duration::from_secs(10), store.create_or_find(&d, at(10)))
        .await
        .expect("a create after the cancelled one waited on its lock")
        .unwrap();
    assert_eq!(created.id, d.id);
    assert_eq!(rows_of_key(&store, 0x31).await, 1);
}
