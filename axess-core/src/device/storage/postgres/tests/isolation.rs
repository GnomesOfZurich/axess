//! The store's writes under each isolation a PostgreSQL server, role or
//! database may default to (`default_transaction_isolation`), against a
//! real server, ignored by default (`POSTGRES_URL`).
//!
//! In each test a transaction of the test's own changes the row a write is
//! about to reach and commits once the write waits on it. At READ COMMITTED
//! PostgreSQL then checks the write's conditions again against the committed
//! row; at REPEATABLE READ and SERIALIZABLE it refuses the write with
//! SQLSTATE 40001. Under every default the store must answer what its
//! contract says of a row that changed under the write, and leave the row
//! as that answer says.

use super::create_lock::Serializable;
use super::*;
use crate::device::storage::sql_common::{DeviceWrite, Reseal, ops};
use crate::device::store::consistency::{at, device, tenant, user};
use crate::testing::sql_live::{
    self, POSTGRES_DEFAULT_ISOLATIONS, commit_while_waited_on, under_each_default,
};
use axess_clock::Timestamp;
use axess_testing::mock_tracing::TracingCapture;
use sqlx::{Postgres, Transaction};
use std::sync::Arc;

async fn store_at(session: &'static str) -> PostgresDeviceStore {
    let pool = sql_live::postgres_pool_with_session(4, session).await;
    let store = PostgresDeviceStore::plaintext_insecure(pool);
    store.init_schema().await.expect("init_schema");
    store
}

fn refresh(family: &str) -> DeviceBinding {
    DeviceBinding::Refresh {
        family_id: family.to_string(),
        issued_at: at(0),
        last_used_at: at(0),
    }
}

/// A transaction that has run `sql` on the row of `d` (`$1` the tenant,
/// `$2` the id, `$3` the text `value`) and not committed.
async fn holding(
    store: &PostgresDeviceStore,
    d: &Device,
    sql: &'static str,
    value: &str,
) -> Transaction<'static, Postgres> {
    let mut tx = store.pool.begin().await.unwrap();
    sqlx::query(sql)
        .bind(d.tenant_id.to_string())
        .bind(d.id.to_string())
        .bind(value)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx
}

/// A transaction that has moved the last sighting of `d` to an instant of
/// its own and not committed.
async fn holding_sighting(
    store: &PostgresDeviceStore,
    d: &Device,
) -> Transaction<'static, Postgres> {
    holding(
        store,
        d,
        "UPDATE devices SET last_seen_at = CAST($3 AS BIGINT) WHERE tenant_id = $1 AND id = $2",
        &at(20).unix_seconds().to_string(),
    )
    .await
}

/// A transaction that has revoked `d` at `revoked_at` and not committed.
async fn holding_revocation(
    store: &PostgresDeviceStore,
    d: &Device,
    revoked_at: Timestamp,
) -> Transaction<'static, Postgres> {
    holding(
        store,
        d,
        "UPDATE devices SET trust_level = 'Revoked', revoked_at = CAST($3 AS BIGINT) \
         WHERE tenant_id = $1 AND id = $2",
        &revoked_at.unix_seconds().to_string(),
    )
    .await
}

/// A transaction that has deleted `d` and not committed.
async fn holding_delete(store: &PostgresDeviceStore, d: &Device) -> Transaction<'static, Postgres> {
    let mut tx = store.pool.begin().await.unwrap();
    sqlx::query("DELETE FROM devices WHERE tenant_id = $1 AND id = $2")
        .bind(d.tenant_id.to_string())
        .bind(d.id.to_string())
        .execute(&mut *tx)
        .await
        .unwrap();
    tx
}

async fn stored(store: &PostgresDeviceStore, d: &Device) -> Option<Device> {
    store.load(&d.tenant_id, &d.id).await.unwrap()
}

/// A save is written over a row another write changed while it waited.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn a_save_behind_a_write_lands() {
    under_each_default(|level, session| async move {
        let store = store_at(session).await;
        let d = device("save", 1, DeviceTrustLevel::Seen, at(10));
        store.save(&d, at(10)).await.unwrap();
        let holder = holding_sighting(&store, &d).await;
        let mut changed = d.clone();
        changed.last_seen_at = at(50);
        changed.bindings = vec![refresh("fam-save")];
        let (s, c) = (store.clone(), changed.clone());
        let saved =
            commit_while_waited_on(&store.pool, holder, async move { s.save(&c, at(50)).await })
                .await;
        saved.unwrap_or_else(|e| panic!("{level}: the save failed: {e}"));
        assert_eq!(stored(&store, &d).await, Some(changed), "{level}");
        assert_eq!(
            store
                .find_by_refresh_family(&tenant(), "fam-save")
                .await
                .unwrap()
                .len(),
            1,
            "{level}: the family index follows the save"
        );
    })
    .await;
}

/// A sighting moves the last sighting forward past a change that landed
/// while it waited, and reports the level.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn a_sighting_behind_a_write_is_recorded() {
    under_each_default(|level, session| async move {
        let store = store_at(session).await;
        let d = device("sighting", 2, DeviceTrustLevel::Seen, at(10));
        store.save(&d, at(10)).await.unwrap();
        let holder = holding_sighting(&store, &d).await;
        let (s, t, id) = (store.clone(), d.tenant_id, d.id);
        let found = commit_while_waited_on(&store.pool, holder, async move {
            s.record_sighting(&t, &id, at(50)).await
        })
        .await;
        assert_eq!(
            found.unwrap_or_else(|e| panic!("{level}: the sighting failed: {e}")),
            DeviceTrustLevel::Seen,
            "{level}"
        );
        assert_eq!(
            stored(&store, &d).await.unwrap().last_seen_at,
            at(50),
            "{level}"
        );
    })
    .await;
}

/// A trust change is written over a change that landed while it waited.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn a_trust_change_behind_a_write_lands() {
    under_each_default(|level, session| async move {
        let store = store_at(session).await;
        let d = device("trust", 3, DeviceTrustLevel::Seen, at(10));
        store.save(&d, at(10)).await.unwrap();
        let holder = holding_sighting(&store, &d).await;
        let (s, t, id) = (store.clone(), d.tenant_id, d.id);
        let changed = commit_while_waited_on(&store.pool, holder, async move {
            s.set_trust_level(&t, &id, DeviceTrustLevel::Trusted, at(50))
                .await
        })
        .await;
        changed.unwrap_or_else(|e| panic!("{level}: the trust change failed: {e}"));
        let row = stored(&store, &d).await.unwrap();
        assert_eq!(row.trust_level, DeviceTrustLevel::Trusted, "{level}");
        assert_eq!(row.last_seen_at, at(20), "{level}: the other write is kept");
    })
    .await;
}

/// A conditional trust change whose row was revoked while it waited is
/// refused, and the revocation stands.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn a_conditional_trust_change_behind_a_revocation_is_refused() {
    under_each_default(|level, session| async move {
        let store = store_at(session).await;
        let d = device("guarded", 4, DeviceTrustLevel::Seen, at(10));
        store.save(&d, at(10)).await.unwrap();
        let holder = holding_revocation(&store, &d, at(20)).await;
        let (s, t, id) = (store.clone(), d.tenant_id, d.id);
        let outcome = commit_while_waited_on(&store.pool, holder, async move {
            s.set_trust_level_if(
                &t,
                &id,
                DeviceTrustLevel::Seen,
                DeviceTrustLevel::Trusted,
                at(50),
            )
            .await
        })
        .await;
        assert_eq!(
            outcome.unwrap_or_else(|e| panic!("{level}: the conditional change failed: {e}")),
            TrustTransition::Refused {
                current: DeviceTrustLevel::Revoked
            },
            "{level}"
        );
        let row = stored(&store, &d).await.unwrap();
        assert_eq!(row.trust_level, DeviceTrustLevel::Revoked, "{level}");
        assert_eq!(row.revoked_at, Some(at(20)), "{level}");
    })
    .await;
}

/// A bindings swap whose row took other bindings while it waited is a
/// conflict, and the other bindings stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn a_bindings_swap_behind_a_bindings_write_is_a_conflict() {
    under_each_default(|level, session| async move {
        let store = store_at(session).await;
        let mut d = device("swap", 5, DeviceTrustLevel::Seen, at(10));
        d.bindings = vec![refresh("fam-a")];
        store.save(&d, at(10)).await.unwrap();
        let mut other = d.clone();
        other.bindings = vec![refresh("fam-b")];
        let blob = DeviceWrite::new(&store.codec, &other).unwrap().bindings;
        let holder = holding(
            &store,
            &d,
            "UPDATE devices SET bindings = $3 WHERE tenant_id = $1 AND id = $2",
            &blob,
        )
        .await;
        let (s, t, id) = (store.clone(), d.tenant_id, d.id);
        let outcome = commit_while_waited_on(&store.pool, holder, async move {
            s.replace_bindings(&t, &id, &[refresh("fam-a")], &[refresh("fam-c")], at(50))
                .await
        })
        .await;
        assert_eq!(
            outcome.unwrap_or_else(|e| panic!("{level}: the swap failed: {e}")),
            BindingsUpdate::Conflict,
            "{level}"
        );
        assert_eq!(
            stored(&store, &d).await.unwrap().bindings,
            other.bindings,
            "{level}"
        );
    })
    .await;
}

/// A claim of a device another user claimed while it waited finds that
/// owner, and the owner stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn a_claim_behind_another_claim_finds_the_owner() {
    under_each_default(|level, session| async move {
        let store = store_at(session).await;
        let mut d = device("claim", 6, DeviceTrustLevel::Seen, at(10));
        d.user_id = None;
        store.save(&d, at(10)).await.unwrap();
        let other = testing::user("first-claimant");
        let holder = holding(
            &store,
            &d,
            "UPDATE devices SET user_id = $3 WHERE tenant_id = $1 AND id = $2",
            &other.to_string(),
        )
        .await;
        let (s, t, id) = (store.clone(), d.tenant_id, d.id);
        let outcome = commit_while_waited_on(&store.pool, holder, async move {
            s.claim_owner(&t, &id, &user(), at(50)).await
        })
        .await;
        assert_eq!(
            outcome.unwrap_or_else(|e| panic!("{level}: the claim failed: {e}")),
            OwnerClaim::OwnedByOther,
            "{level}"
        );
        assert_eq!(
            stored(&store, &d).await.unwrap().user_id,
            Some(other),
            "{level}"
        );
    })
    .await;
}

/// A delete removes the row whether a write or another delete got to it
/// first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn a_delete_behind_a_write_or_a_delete_removes_the_row() {
    under_each_default(|level, session| async move {
        let store = store_at(session).await;
        for (n, first) in ["write", "delete"].into_iter().enumerate() {
            let d = device(
                &format!("delete-{first}"),
                7 + n as u8,
                DeviceTrustLevel::Seen,
                at(10),
            );
            store.save(&d, at(10)).await.unwrap();
            let holder = if first == "write" {
                holding_sighting(&store, &d).await
            } else {
                holding_delete(&store, &d).await
            };
            let (s, t, id) = (store.clone(), d.tenant_id, d.id);
            let deleted =
                commit_while_waited_on(&store.pool, holder, async move { s.delete(&t, &id).await })
                    .await;
            deleted.unwrap_or_else(|e| panic!("{level}, behind a {first}: the delete failed: {e}"));
            assert!(
                stored(&store, &d).await.is_none(),
                "{level}, behind a {first}"
            );
        }
    })
    .await;
}

/// A sweep whose row was revoked while the demotion waited on it leaves the
/// revocation as it is. The revocation is as recent as the sweep, so its
/// grace keeps the row from the purge.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn a_sweep_behind_a_revocation_leaves_it_revoked() {
    let now = at(200 * 86_400);
    under_each_default(|level, session| async move {
        let store = store_at(session).await;
        let d = device("sweep", 9, DeviceTrustLevel::Trusted, at(0));
        store.save(&d, at(0)).await.unwrap();
        let holder = holding_revocation(&store, &d, now).await;
        let s = store.clone();
        let counts =
            commit_while_waited_on(
                &store.pool,
                holder,
                async move { s.sweep(&tenant(), now).await },
            )
            .await;
        let counts = counts.unwrap_or_else(|e| panic!("{level}: the sweep failed: {e}"));
        assert_eq!(counts.trusted_to_seen, 0, "{level}");
        assert_eq!(counts.revoked_purged, 0, "{level}");
        let row = stored(&store, &d).await.unwrap();
        assert_eq!(row.trust_level, DeviceTrustLevel::Revoked, "{level}");
        assert_eq!(row.revoked_at, Some(now), "{level}");
    })
    .await;
}

/// A re-seal whose row another write changed while it waited has no
/// failure to log. The test runs on one thread, where the capture sees the
/// spawned write's events, and each default is judged by the events logged
/// while it ran.
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn a_reseal_behind_a_write_logs_no_failure() {
    let capture = &TracingCapture::install();
    under_each_default(|level, session| async move {
        let before = capture.events().len();
        let store = store_at(session).await;
        let mut d = device("reseal", 10, DeviceTrustLevel::Seen, at(10));
        d.bindings = vec![refresh("fam-reseal")];
        store.save(&d, at(10)).await.unwrap();
        let blob = DeviceWrite::new(&store.codec, &d).unwrap().bindings;
        let holder = holding_sighting(&store, &d).await;
        let reseal = Reseal {
            tenant: d.tenant_id.to_string(),
            id: d.id.to_string(),
            stored: blob.clone(),
            blob,
        };
        let pool = store.pool.clone();
        commit_while_waited_on(&store.pool, holder, async move {
            ops::reseal_rows::<Sql>(&pool, [reseal]).await;
        })
        .await;
        assert_eq!(
            stored(&store, &d).await.unwrap().last_seen_at,
            at(20),
            "{level}"
        );
        let logged = capture.events().split_off(before);
        assert!(
            !logged.iter().any(|e| e.level == tracing::Level::WARN
                && e.message.contains("bindings re-seal failed")),
            "{level}: {logged:#?}"
        );
    })
    .await;
}

/// Sightings of one device from many requests at once all land, and the
/// last sighting is the latest of them, under every default: a write that
/// loses a race is run again, never failed.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn concurrent_sightings_of_one_device_all_land() {
    const ROUNDS: i64 = 10;
    const SIGHTINGS: i64 = 8;
    under_each_default(|level, session| async move {
        let pool = sql_live::postgres_pool_with_session(12, session).await;
        let store = PostgresDeviceStore::plaintext_insecure(pool);
        store.init_schema().await.unwrap();
        let d = device("many-sightings", 11, DeviceTrustLevel::Seen, at(0));
        store.save(&d, at(0)).await.unwrap();
        for round in 0..ROUNDS {
            let start = Arc::new(tokio::sync::Barrier::new(SIGHTINGS as usize));
            let sightings: Vec<_> = (0..SIGHTINGS)
                .map(|n| {
                    let (s, t, id, start) = (store.clone(), d.tenant_id, d.id, start.clone());
                    tokio::spawn(async move {
                        start.wait().await;
                        s.record_sighting(&t, &id, at(100 * (round + 1) + n)).await
                    })
                })
                .collect();
            for s in sightings {
                s.await
                    .unwrap()
                    .unwrap_or_else(|e| panic!("{level}, round {round}: a sighting failed: {e}"));
            }
            assert_eq!(
                stored(&store, &d).await.unwrap().last_seen_at,
                at(100 * (round + 1) + SIGHTINGS - 1),
                "{level}, round {round}"
            );
        }
    })
    .await;
}

/// A sweep whose revocation of an idle device waited on a sighting of it
/// leaves the device seen. The sighting moved the last sighting to the
/// sweep's own instant, so the device is no longer idle.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn a_sweep_behind_a_sighting_keeps_the_device_seen() {
    let now = at(200 * 86_400);
    under_each_default(|level, session| async move {
        let store = store_at(session).await;
        let d = device("idle", 12, DeviceTrustLevel::Seen, at(0));
        store.save(&d, at(0)).await.unwrap();
        let holder = holding(
            &store,
            &d,
            "UPDATE devices SET last_seen_at = CAST($3 AS BIGINT) WHERE tenant_id = $1 AND id = $2",
            &now.unix_seconds().to_string(),
        )
        .await;
        let s = store.clone();
        let counts =
            commit_while_waited_on(
                &store.pool,
                holder,
                async move { s.sweep(&tenant(), now).await },
            )
            .await;
        let counts = counts.unwrap_or_else(|e| panic!("{level}: the sweep failed: {e}"));
        assert_eq!(counts.seen_to_revoked, 0, "{level}");
        let row = stored(&store, &d).await.unwrap();
        assert_eq!(row.trust_level, DeviceTrustLevel::Seen, "{level}");
        assert_eq!(row.last_seen_at, now, "{level}");
    })
    .await;
}

/// A sweep whose purge of a device revoked long ago waited on a change
/// that brought the device back leaves the device in place.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn a_purge_behind_a_reinstatement_keeps_the_device() {
    let now = at(200 * 86_400);
    under_each_default(|level, session| async move {
        let store = store_at(session).await;
        let d = device("purge", 13, DeviceTrustLevel::Revoked, at(0));
        store.save(&d, at(0)).await.unwrap();
        let holder = holding(
            &store,
            &d,
            "UPDATE devices SET trust_level = $3, revoked_at = NULL \
             WHERE tenant_id = $1 AND id = $2",
            "Seen",
        )
        .await;
        let s = store.clone();
        let counts =
            commit_while_waited_on(
                &store.pool,
                holder,
                async move { s.sweep(&tenant(), now).await },
            )
            .await;
        let counts = counts.unwrap_or_else(|e| panic!("{level}: the sweep failed: {e}"));
        assert_eq!(counts.revoked_purged, 0, "{level}");
        let row = stored(&store, &d).await;
        assert_eq!(
            row.map(|r| r.trust_level),
            Some(DeviceTrustLevel::Seen),
            "{level}"
        );
    })
    .await;
}

/// A sweep whose stamp of a revoked row without a revocation time waited
/// on another stamp keeps the other one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn a_stamp_behind_another_stamp_keeps_it() {
    let now = at(200 * 86_400);
    let other = at(199 * 86_400);
    under_each_default(|level, session| async move {
        let store = store_at(session).await;
        let d = device("stamp", 14, DeviceTrustLevel::Revoked, at(0));
        store.save(&d, at(0)).await.unwrap();
        sqlx::query("UPDATE devices SET revoked_at = NULL WHERE tenant_id = $1 AND id = $2")
            .bind(d.tenant_id.to_string())
            .bind(d.id.to_string())
            .execute(&store.pool)
            .await
            .unwrap();
        let holder = holding(
            &store,
            &d,
            "UPDATE devices SET revoked_at = CAST($3 AS BIGINT) WHERE tenant_id = $1 AND id = $2",
            &other.unix_seconds().to_string(),
        )
        .await;
        let s = store.clone();
        let counts =
            commit_while_waited_on(
                &store.pool,
                holder,
                async move { s.sweep(&tenant(), now).await },
            )
            .await;
        counts.unwrap_or_else(|e| panic!("{level}: the sweep failed: {e}"));
        let row = stored(&store, &d).await.unwrap();
        assert_eq!(row.trust_level, DeviceTrustLevel::Revoked, "{level}");
        assert_eq!(row.revoked_at, Some(other), "{level}");
    })
    .await;
}

/// A save whose row was revoked while it waited does not undo the
/// revocation: no column of the row and no family index row is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn a_save_behind_a_revocation_does_not_undo_it() {
    under_each_default(|level, session| async move {
        let store = store_at(session).await;
        let d = device("save-revoked", 17, DeviceTrustLevel::Trusted, at(10));
        store.save(&d, at(10)).await.unwrap();
        let holder = holding_revocation(&store, &d, at(20)).await;
        let mut changed = d.clone();
        changed.user_id = Some(testing::user("someone-else"));
        changed.last_seen_at = at(50);
        changed.bindings = vec![refresh("fam-revoked")];
        let (s, c) = (store.clone(), changed);
        let saved =
            commit_while_waited_on(&store.pool, holder, async move { s.save(&c, at(50)).await })
                .await;
        saved.unwrap_or_else(|e| panic!("{level}: the save failed: {e}"));
        let row = stored(&store, &d).await.unwrap();
        assert_eq!(row.trust_level, DeviceTrustLevel::Revoked, "{level}");
        assert_eq!(row.revoked_at, Some(at(20)), "{level}");
        assert_eq!(
            row.user_id, d.user_id,
            "{level}: no other column is written"
        );
        assert_eq!(row.last_seen_at, at(10), "{level}");
        assert!(row.bindings.is_empty(), "{level}");
        assert!(
            store
                .find_by_refresh_family(&tenant(), "fam-revoked")
                .await
                .unwrap()
                .is_empty(),
            "{level}: no family index row is written"
        );
    })
    .await;
}

/// A sighting of a device revoked while it waited moves no sighting and
/// reports the revocation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn a_sighting_behind_a_revocation_reports_it() {
    under_each_default(|level, session| async move {
        let store = store_at(session).await;
        let d = device("sighting-revoked", 18, DeviceTrustLevel::Seen, at(10));
        store.save(&d, at(10)).await.unwrap();
        let holder = holding_revocation(&store, &d, at(20)).await;
        let (s, t, id) = (store.clone(), d.tenant_id, d.id);
        let found = commit_while_waited_on(&store.pool, holder, async move {
            s.record_sighting(&t, &id, at(50)).await
        })
        .await;
        assert_eq!(
            found.unwrap_or_else(|e| panic!("{level}: the sighting failed: {e}")),
            DeviceTrustLevel::Revoked,
            "{level}"
        );
        let row = stored(&store, &d).await.unwrap();
        assert_eq!(row.last_seen_at, at(10), "{level}");
        assert_eq!(row.revoked_at, Some(at(20)), "{level}");
    })
    .await;
}

/// A bindings swap on a device revoked while it waited is refused as
/// revoked, and the bindings and their family index stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn a_bindings_swap_behind_a_revocation_is_refused() {
    under_each_default(|level, session| async move {
        let store = store_at(session).await;
        let mut d = device("swap-revoked", 19, DeviceTrustLevel::Seen, at(10));
        d.bindings = vec![refresh("fam-kept")];
        store.save(&d, at(10)).await.unwrap();
        let holder = holding_revocation(&store, &d, at(20)).await;
        let (s, t, id) = (store.clone(), d.tenant_id, d.id);
        let outcome = commit_while_waited_on(&store.pool, holder, async move {
            s.replace_bindings(
                &t,
                &id,
                &[refresh("fam-kept")],
                &[refresh("fam-new")],
                at(50),
            )
            .await
        })
        .await;
        assert_eq!(
            outcome.unwrap_or_else(|e| panic!("{level}: the swap failed: {e}")),
            BindingsUpdate::Revoked,
            "{level}"
        );
        let row = stored(&store, &d).await.unwrap();
        assert_eq!(row.trust_level, DeviceTrustLevel::Revoked, "{level}");
        assert_eq!(row.bindings, d.bindings, "{level}");
        assert!(
            store
                .find_by_refresh_family(&tenant(), "fam-new")
                .await
                .unwrap()
                .is_empty(),
            "{level}: no family index row is written"
        );
    })
    .await;
}

/// A claim of an unowned device revoked while it waited fails closed, and
/// the device stays revoked and unowned.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn a_claim_behind_a_revocation_is_refused() {
    under_each_default(|level, session| async move {
        let store = store_at(session).await;
        let mut d = device("claim-revoked", 20, DeviceTrustLevel::Seen, at(10));
        d.user_id = None;
        store.save(&d, at(10)).await.unwrap();
        let holder = holding_revocation(&store, &d, at(20)).await;
        let (s, t, id) = (store.clone(), d.tenant_id, d.id);
        let outcome = commit_while_waited_on(&store.pool, holder, async move {
            s.claim_owner(&t, &id, &user(), at(50)).await
        })
        .await;
        assert_eq!(
            outcome.unwrap_or_else(|e| panic!("{level}: the claim failed: {e}")),
            OwnerClaim::OwnedByOther,
            "{level}"
        );
        let row = stored(&store, &d).await.unwrap();
        assert_eq!(row.trust_level, DeviceTrustLevel::Revoked, "{level}");
        assert_eq!(row.user_id, None, "{level}");
    })
    .await;
}

/// A save begun at SERIALIZABLE, as CockroachDB runs it on a cluster that
/// has READ COMMITTED switched off, behind a write to its row: PostgreSQL
/// refuses it as a serialization failure once the write commits, and the
/// run after it lands, with its family index.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn a_save_begun_at_serializable_behind_a_write_lands() {
    let store = store_at(POSTGRES_DEFAULT_ISOLATIONS[0].1).await;
    let d = device("save-serializable", 15, DeviceTrustLevel::Seen, at(10));
    store.save(&d, at(10)).await.unwrap();
    let holder = holding_sighting(&store, &d).await;
    let mut changed = d.clone();
    changed.last_seen_at = at(50);
    changed.bindings = vec![refresh("fam-save")];
    let (s, c) = (store.clone(), changed.clone());
    let saved = commit_while_waited_on(&store.pool, holder, async move {
        let c = crate::device::store::for_save(&c, at(50));
        ops::save::<Serializable>(s.pool.clone(), s.codec.clone(), c).await
    })
    .await;
    saved.unwrap_or_else(|e| panic!("the save failed: {e}"));
    assert_eq!(stored(&store, &d).await, Some(changed));
    assert_eq!(
        store
            .find_by_refresh_family(&tenant(), "fam-save")
            .await
            .unwrap()
            .len(),
        1,
        "the family index follows the save"
    );
}

/// A bindings swap begun at SERIALIZABLE behind another bindings write: the
/// run after the refusal matches no row, and the swap is a conflict that
/// leaves the other bindings.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn a_bindings_swap_begun_at_serializable_behind_a_bindings_write_is_a_conflict() {
    let store = store_at(POSTGRES_DEFAULT_ISOLATIONS[0].1).await;
    let mut d = device("swap-serializable", 16, DeviceTrustLevel::Seen, at(10));
    d.bindings = vec![refresh("fam-a")];
    store.save(&d, at(10)).await.unwrap();
    let mut other = d.clone();
    other.bindings = vec![refresh("fam-b")];
    let blob = DeviceWrite::new(&store.codec, &other).unwrap().bindings;
    let holder = holding(
        &store,
        &d,
        "UPDATE devices SET bindings = $3 WHERE tenant_id = $1 AND id = $2",
        &blob,
    )
    .await;
    let (s, t, id) = (store.clone(), d.tenant_id.to_string(), d.id.to_string());
    let outcome = commit_while_waited_on(&store.pool, holder, async move {
        let (from, to) = (vec![refresh("fam-a")], vec![refresh("fam-c")]);
        ops::replace_bindings::<Serializable>(s.pool.clone(), s.codec.clone(), t, id, from, to)
            .await
    })
    .await;
    assert_eq!(
        outcome.unwrap_or_else(|e| panic!("the swap failed: {e}")),
        BindingsUpdate::Conflict
    );
    assert_eq!(stored(&store, &d).await.unwrap().bindings, other.bindings);
}
