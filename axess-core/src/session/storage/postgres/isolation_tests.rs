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

use super::*;
use crate::session::crypto::SessionCrypto;
use crate::session::id::SessionId;
use crate::session::storage::sql_helpers::serialization::SerializationFailure as _;
use crate::testing::sql_live::{
    self, POSTGRES_DEFAULT_ISOLATIONS, commit_or_refusal_while_waited_on, commit_while_waited_on,
    under_each_default,
};
use axess_rng::SystemRng;
use axess_testing::mock_tracing::TracingCapture;
use sqlx::{Postgres, Transaction};

const KEY: [u8; 32] = crate::testing::test_key(5);
const TTL: Duration = Duration::from_secs(60);

async fn store_at(session: &'static str) -> PostgresSessionStore {
    let pool = sql_live::postgres_pool_with_session(4, session).await;
    let store = PostgresSessionStore::new(pool, SessionCrypto::new(KEY));
    store.init_schema().await.expect("init_schema");
    store
}

fn new_key() -> SessionKey {
    SessionKey::of(&SessionId::new(&SystemRng))
}

fn data(role: &str, revision: u64) -> SessionData {
    SessionData {
        revision,
        custom: serde_json::json!({ "role": role }),
        ..SessionData::default()
    }
}

fn role(data: &SessionData) -> &str {
    data.custom["role"].as_str().unwrap_or_default()
}

/// A transaction that has written `data` into the row of `key`, live for an
/// hour, and not committed.
async fn holding_write(
    store: &PostgresSessionStore,
    key: &SessionKey,
    data: &SessionData,
) -> Transaction<'static, Postgres> {
    let mut tx = store.pool.begin().await.unwrap();
    sqlx::query("UPDATE sessions SET data_bin = $1, expires_at = $2 WHERE id = $3")
        .bind(store.codec.encode_bytes(key, data).unwrap())
        .bind(store.clock.now().unix_seconds() + 3_600)
        .bind(key.to_string())
        .execute(&mut *tx)
        .await
        .unwrap();
    tx
}

/// A transaction that has deleted the row of `key`, as a logout does, and
/// not committed.
async fn holding_delete(
    store: &PostgresSessionStore,
    key: &SessionKey,
) -> Transaction<'static, Postgres> {
    let mut tx = store.pool.begin().await.unwrap();
    sqlx::query("DELETE FROM sessions WHERE id = $1")
        .bind(key.to_string())
        .execute(&mut *tx)
        .await
        .unwrap();
    tx
}

async fn rows(store: &PostgresSessionStore) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM sessions")
        .fetch_one(&store.pool)
        .await
        .unwrap()
}

/// A save is written over a row another write changed while it waited.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn a_save_behind_a_write_lands() {
    under_each_default(|level, session| async move {
        let store = store_at(session).await;
        let key = new_key();
        store.save(&key, &data("a", 1), TTL).await.unwrap();
        let holder = holding_write(&store, &key, &data("b", 2)).await;
        let (s, k) = (store.clone(), key);
        let saved = commit_while_waited_on(&store.pool, holder, async move {
            s.save(&k, &data("c", 3), TTL).await
        })
        .await;
        saved.unwrap_or_else(|e| panic!("{level}: the save failed: {e}"));
        let stored = store.load(&key).await.unwrap().unwrap();
        assert_eq!(role(&stored), "c", "{level}");
    })
    .await;
}

/// An update of a live row is written over a change that landed while it
/// waited, and reports the session kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn an_update_behind_a_write_lands() {
    under_each_default(|level, session| async move {
        let store = store_at(session).await;
        let key = new_key();
        store.save(&key, &data("a", 1), TTL).await.unwrap();
        let holder = holding_write(&store, &key, &data("b", 2)).await;
        let (s, k) = (store.clone(), key);
        let kept = commit_while_waited_on(&store.pool, holder, async move {
            s.update(&k, &data("c", 3), TTL).await
        })
        .await;
        assert!(
            kept.unwrap_or_else(|e| panic!("{level}: the update failed: {e}")),
            "{level}"
        );
        let stored = store.load(&key).await.unwrap().unwrap();
        assert_eq!(role(&stored), "c", "{level}");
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
        for first in ["write", "delete"] {
            let key = new_key();
            store.save(&key, &data("a", 1), TTL).await.unwrap();
            let holder = if first == "write" {
                holding_write(&store, &key, &data("b", 2)).await
            } else {
                holding_delete(&store, &key).await
            };
            let (s, k) = (store.clone(), key);
            let deleted =
                commit_while_waited_on(&store.pool, holder, async move { s.delete(&k).await })
                    .await;
            deleted.unwrap_or_else(|e| panic!("{level}, behind a {first}: the delete failed: {e}"));
            assert!(
                store.load(&key).await.unwrap().is_none(),
                "{level}, behind a {first}"
            );
        }
    })
    .await;
}

/// A conditional update whose row moved to another revision while it waited
/// is a conflict, and writes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn a_conditional_update_behind_a_write_is_a_conflict() {
    under_each_default(|level, session| async move {
        let store = store_at(session).await;
        let key = new_key();
        store.save(&key, &data("a", 1), TTL).await.unwrap();
        let holder = holding_write(&store, &key, &data("b", 2)).await;
        let (s, k) = (store.clone(), key);
        let outcome = commit_while_waited_on(&store.pool, holder, async move {
            s.update_if_revision(&k, 1, &data("c", 2), TTL).await
        })
        .await;
        assert_eq!(
            outcome.unwrap_or_else(|e| panic!("{level}: the conditional update failed: {e}")),
            ConditionalUpdate::Conflict,
            "{level}"
        );
        let stored = store.load(&key).await.unwrap().unwrap();
        assert_eq!(role(&stored), "b", "{level}");
    })
    .await;
}

/// A rotation whose old row a logout deleted while it waited finds the
/// session gone and writes no new row.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn a_rotation_behind_a_logout_finds_the_session_gone() {
    under_each_default(|level, session| async move {
        let store = store_at(session).await;
        let (old, new) = (new_key(), new_key());
        store.save(&old, &data("a", 1), TTL).await.unwrap();
        let holder = holding_delete(&store, &old).await;
        let (s, o, n) = (store.clone(), old, new);
        let outcome = commit_while_waited_on(&store.pool, holder, async move {
            s.cycle(&o, &n, &data("a", 1), TTL, true).await
        })
        .await;
        assert_eq!(
            outcome.unwrap_or_else(|e| panic!("{level}: the rotation failed: {e}")),
            CycleOutcome::SessionGone,
            "{level}"
        );
        assert_eq!(rows(&store).await, 0, "{level}: no row is left or written");
    })
    .await;
}

/// A rotation in place of a row another write changed while it waited is
/// written over it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn a_rotation_in_place_behind_a_write_lands() {
    under_each_default(|level, session| async move {
        let store = store_at(session).await;
        let key = new_key();
        store.save(&key, &data("a", 1), TTL).await.unwrap();
        let holder = holding_write(&store, &key, &data("b", 2)).await;
        let (s, k) = (store.clone(), key);
        let outcome = commit_while_waited_on(&store.pool, holder, async move {
            s.cycle(&k, &k, &data("c", 3), TTL, true).await
        })
        .await;
        assert_eq!(
            outcome.unwrap_or_else(|e| panic!("{level}: the rotation failed: {e}")),
            CycleOutcome::Rotated,
            "{level}"
        );
        let stored = store.load(&key).await.unwrap().unwrap();
        assert_eq!(role(&stored), "c", "{level}");
    })
    .await;
}

/// A conditional rotation whose old row moved to another revision while it
/// waited is a conflict: the old row keeps the newer write and no new row
/// is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn a_conditional_rotation_behind_a_write_is_a_conflict() {
    under_each_default(|level, session| async move {
        let store = store_at(session).await;
        let (old, new) = (new_key(), new_key());
        store.save(&old, &data("a", 1), TTL).await.unwrap();
        let holder = holding_write(&store, &old, &data("b", 2)).await;
        let (s, o, n) = (store.clone(), old, new);
        let outcome = commit_while_waited_on(&store.pool, holder, async move {
            s.cycle_if_revision(&o, &n, &data("a", 2), TTL, true, 1)
                .await
        })
        .await;
        assert_eq!(
            outcome.unwrap_or_else(|e| panic!("{level}: the rotation failed: {e}")),
            CycleOutcome::Conflict,
            "{level}"
        );
        assert_eq!(
            role(&store.load(&old).await.unwrap().unwrap()),
            "b",
            "{level}"
        );
        assert!(store.load(&new).await.unwrap().is_none(), "{level}");
    })
    .await;
}

/// The cleanup leaves an expired row that a save brought back to life while
/// the cleanup waited on it. CockroachDB may order the cleanup first instead
/// and refuse the save's commit as a serialization failure; the store runs
/// a refused save again, and that run writes the row anew. So on CockroachDB
/// a refused revival runs again as the store's save, and in either order the
/// row ends live and holding the save.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn the_cleanup_behind_a_revival_keeps_the_row() {
    under_each_default(|level, session| async move {
        let store = store_at(session).await;
        let cockroach = sql_live::is_cockroach(&store.pool).await;
        let key = new_key();
        store.save(&key, &data("a", 1), TTL).await.unwrap();
        sqlx::query("UPDATE sessions SET expires_at = $1 WHERE id = $2")
            .bind(store.clock.now().unix_seconds() - 10)
            .bind(key.to_string())
            .execute(&store.pool)
            .await
            .unwrap();
        let holder = holding_write(&store, &key, &data("b", 2)).await;
        let s = store.clone();
        let (revived, removed) =
            commit_or_refusal_while_waited_on(&store.pool, holder, async move {
                s.cleanup_expired().await
            })
            .await;
        let removed = removed.unwrap_or_else(|e| panic!("{level}: the cleanup failed: {e}"));
        match revived {
            Ok(()) => assert_eq!(removed, 0, "{level}: the cleanup removed the revived row"),
            Err(e) if cockroach && e.is_serialization_failure() => {
                assert_eq!(removed, 1, "{level}: the cleanup ordered first");
                store
                    .save(&key, &data("b", 2), TTL)
                    .await
                    .unwrap_or_else(|e| panic!("{level}: the save run again failed: {e}"));
            }
            Err(e) => panic!("{level}: commit the held change: {e:?}"),
        }
        let stored = store.load(&key).await.unwrap().unwrap();
        assert_eq!(role(&stored), "b", "{level}");
    })
    .await;
}

/// A re-seal whose row a save changed while it waited leaves the save, and
/// has no failure to log. The test runs on one thread, where the capture
/// sees the spawned write's events, and each default is judged by the
/// events logged while it ran.
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn a_reseal_behind_a_save_keeps_the_save_and_logs_no_failure() {
    let capture = &TracingCapture::install();
    under_each_default(|level, session| async move {
        let before = capture.events().len();
        let store = store_at(session).await;
        let key = new_key();
        store.save(&key, &data("a", 1), TTL).await.unwrap();
        let read: Vec<u8> = sqlx::query_scalar("SELECT data_bin FROM sessions WHERE id = $1")
            .bind(key.to_string())
            .fetch_one(&store.pool)
            .await
            .unwrap();
        let holder = holding_write(&store, &key, &data("b", 2)).await;
        let (s, k) = (store.clone(), key);
        let now = store.clock.now().unix_seconds();
        commit_while_waited_on(&store.pool, holder, async move {
            s.reseal(&k, &data("a", 1), &read, now).await;
        })
        .await;
        let stored = store.load(&key).await.unwrap().unwrap();
        assert_eq!(role(&stored), "b", "{level}");
        let logged = capture.events().split_off(before);
        assert!(
            !logged
                .iter()
                .any(|e| e.level == tracing::Level::WARN && e.message.contains("could not re-seal")),
            "{level}: {logged:#?}"
        );
    })
    .await;
}

/// A conditional update with no time to live left, whose row moved to
/// another revision while its removal waited, is a conflict, and the row
/// keeps the newer write.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn a_conditional_removal_behind_a_write_is_a_conflict() {
    under_each_default(|level, session| async move {
        let store = store_at(session).await;
        let key = new_key();
        store.save(&key, &data("a", 1), TTL).await.unwrap();
        let holder = holding_write(&store, &key, &data("b", 2)).await;
        let (s, k) = (store.clone(), key);
        let outcome = commit_while_waited_on(&store.pool, holder, async move {
            s.update_if_revision(&k, 1, &data("c", 2), Duration::ZERO)
                .await
        })
        .await;
        assert_eq!(
            outcome.unwrap_or_else(|e| panic!("{level}: the conditional removal failed: {e}")),
            ConditionalUpdate::Conflict,
            "{level}"
        );
        let stored = store.load(&key).await.unwrap().unwrap();
        assert_eq!(role(&stored), "b", "{level}");
    })
    .await;
}

/// A rotation with no time to live left removes both rows, whatever a
/// write that landed while it waited put in the old one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn a_rotation_with_no_time_left_behind_a_write_removes_both_rows() {
    under_each_default(|level, session| async move {
        let store = store_at(session).await;
        let (old, new) = (new_key(), new_key());
        store.save(&old, &data("a", 1), TTL).await.unwrap();
        store.save(&new, &data("n", 1), TTL).await.unwrap();
        let holder = holding_write(&store, &old, &data("b", 2)).await;
        let (s, o, n) = (store.clone(), old, new);
        let outcome = commit_while_waited_on(&store.pool, holder, async move {
            s.cycle(&o, &n, &data("a", 1), Duration::ZERO, true).await
        })
        .await;
        assert_eq!(
            outcome.unwrap_or_else(|e| panic!("{level}: the rotation failed: {e}")),
            CycleOutcome::SessionGone,
            "{level}"
        );
        assert_eq!(rows(&store).await, 0, "{level}: both rows are removed");
    })
    .await;
}

/// A conditional rotation in place whose row moved to another revision
/// while it waited is a conflict, and the row keeps the newer write.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn a_conditional_rotation_in_place_behind_a_write_is_a_conflict() {
    under_each_default(|level, session| async move {
        let store = store_at(session).await;
        let key = new_key();
        store.save(&key, &data("a", 1), TTL).await.unwrap();
        let holder = holding_write(&store, &key, &data("b", 2)).await;
        let (s, k) = (store.clone(), key);
        let outcome = commit_while_waited_on(&store.pool, holder, async move {
            s.cycle_if_revision(&k, &k, &data("c", 2), TTL, true, 1)
                .await
        })
        .await;
        assert_eq!(
            outcome.unwrap_or_else(|e| panic!("{level}: the rotation failed: {e}")),
            CycleOutcome::Conflict,
            "{level}"
        );
        let stored = store.load(&key).await.unwrap().unwrap();
        assert_eq!(role(&stored), "b", "{level}");
    })
    .await;
}

/// An update whose row a logout deleted while it waited reports the session
/// not kept, and writes no row.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn an_update_behind_a_logout_keeps_no_session() {
    under_each_default(|level, session| async move {
        let store = store_at(session).await;
        let key = new_key();
        store.save(&key, &data("a", 1), TTL).await.unwrap();
        let holder = holding_delete(&store, &key).await;
        let (s, k) = (store.clone(), key);
        let kept = commit_while_waited_on(&store.pool, holder, async move {
            s.update(&k, &data("c", 3), TTL).await
        })
        .await;
        assert!(
            !kept.unwrap_or_else(|e| panic!("{level}: the update failed: {e}")),
            "{level}"
        );
        assert_eq!(rows(&store).await, 0, "{level}: no row is written");
    })
    .await;
}

/// A conditional update whose row a logout deleted while it waited finds
/// the session gone, and writes no row.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn a_conditional_update_behind_a_logout_finds_the_session_gone() {
    under_each_default(|level, session| async move {
        let store = store_at(session).await;
        let key = new_key();
        store.save(&key, &data("a", 1), TTL).await.unwrap();
        let holder = holding_delete(&store, &key).await;
        let (s, k) = (store.clone(), key);
        let outcome = commit_while_waited_on(&store.pool, holder, async move {
            s.update_if_revision(&k, 1, &data("c", 2), TTL).await
        })
        .await;
        assert_eq!(
            outcome.unwrap_or_else(|e| panic!("{level}: the conditional update failed: {e}")),
            ConditionalUpdate::Gone,
            "{level}"
        );
        assert_eq!(rows(&store).await, 0, "{level}: no row is written");
    })
    .await;
}

/// A rotation that does not require the old row, whose old row a logout
/// deleted while it waited, writes the new row.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn a_rotation_not_requiring_the_old_row_behind_a_logout_lands() {
    under_each_default(|level, session| async move {
        let store = store_at(session).await;
        let (old, new) = (new_key(), new_key());
        store.save(&old, &data("a", 1), TTL).await.unwrap();
        let holder = holding_delete(&store, &old).await;
        let (s, o, n) = (store.clone(), old, new);
        let outcome = commit_while_waited_on(&store.pool, holder, async move {
            s.cycle(&o, &n, &data("c", 3), TTL, false).await
        })
        .await;
        assert_eq!(
            outcome.unwrap_or_else(|e| panic!("{level}: the rotation failed: {e}")),
            CycleOutcome::Rotated,
            "{level}"
        );
        assert_eq!(
            role(&store.load(&new).await.unwrap().unwrap()),
            "c",
            "{level}"
        );
        assert_eq!(rows(&store).await, 1, "{level}: only the new row is left");
    })
    .await;
}

/// A rotation that does not require the old row removes an expired remnant
/// of it that another write changed while the removal waited, and writes
/// the new row. The remnant stays expired, so only the removal of the
/// remnant meets the held row.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn a_rotation_not_requiring_the_old_row_removes_a_remnant_behind_a_write() {
    under_each_default(|level, session| async move {
        let store = store_at(session).await;
        let (old, new) = (new_key(), new_key());
        store.save(&old, &data("a", 1), TTL).await.unwrap();
        sqlx::query("UPDATE sessions SET expires_at = $1 WHERE id = $2")
            .bind(store.clock.now().unix_seconds() - 10)
            .bind(old.to_string())
            .execute(&store.pool)
            .await
            .unwrap();
        let mut holder = store.pool.begin().await.unwrap();
        sqlx::query("UPDATE sessions SET data_bin = $1 WHERE id = $2")
            .bind(store.codec.encode_bytes(&old, &data("b", 2)).unwrap())
            .bind(old.to_string())
            .execute(&mut *holder)
            .await
            .unwrap();
        let (s, o, n) = (store.clone(), old, new);
        let outcome = commit_while_waited_on(&store.pool, holder, async move {
            s.cycle(&o, &n, &data("c", 3), TTL, false).await
        })
        .await;
        assert_eq!(
            outcome.unwrap_or_else(|e| panic!("{level}: the rotation failed: {e}")),
            CycleOutcome::Rotated,
            "{level}"
        );
        assert_eq!(
            role(&store.load(&new).await.unwrap().unwrap()),
            "c",
            "{level}"
        );
        assert_eq!(rows(&store).await, 1, "{level}: the remnant is removed");
    })
    .await;
}

/// A save of a key another transaction inserted while the save waited is
/// written over that row.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn a_save_behind_an_insert_of_its_key_lands() {
    under_each_default(|level, session| async move {
        let store = store_at(session).await;
        let key = new_key();
        let mut holder = store.pool.begin().await.unwrap();
        sqlx::query(
            "INSERT INTO sessions (id, data, data_bin, expires_at) VALUES ($1, '', $2, $3)",
        )
        .bind(key.to_string())
        .bind(store.codec.encode_bytes(&key, &data("b", 2)).unwrap())
        .bind(store.clock.now().unix_seconds() + 3_600)
        .execute(&mut *holder)
        .await
        .unwrap();
        let (s, k) = (store.clone(), key);
        let saved = commit_while_waited_on(&store.pool, holder, async move {
            s.save(&k, &data("c", 3), TTL).await
        })
        .await;
        saved.unwrap_or_else(|e| panic!("{level}: the save failed: {e}"));
        assert_eq!(
            role(&store.load(&key).await.unwrap().unwrap()),
            "c",
            "{level}"
        );
        assert_eq!(rows(&store).await, 1, "{level}");
    })
    .await;
}

/// The statement a rotation's transaction begins with in effect on a
/// CockroachDB cluster that has READ COMMITTED switched off
/// (`sql.txn.read_committed_isolation.enabled = false`).
const SERIALIZABLE: &str = "BEGIN TRANSACTION ISOLATION LEVEL SERIALIZABLE";

/// A rotation of `old` to `new` with `data`, as `cycle` runs it, whose
/// transaction begins at SERIALIZABLE.
async fn rotate_at_serializable(
    store: PostgresSessionStore,
    old: SessionKey,
    new: SessionKey,
    data: SessionData,
) -> Result<CycleOutcome, sqlx::Error> {
    let sealed = store.codec.encode_bytes(&new, &data).unwrap();
    let (old, new) = (old.to_string(), new.to_string());
    let rotation = Rotation {
        old: &old,
        new: &new,
        sealed: &sealed,
        expires_at: expires_at(&*store.clock, TTL),
        now: store.clock.now().unix_seconds(),
        require_old: true,
    };
    store.rotate_retried(&rotation, SERIALIZABLE).await
}

/// A rotation begun at SERIALIZABLE behind a logout: PostgreSQL refuses its
/// delete as a serialization failure once the logout commits, and the run
/// after it finds the session gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn a_rotation_begun_at_serializable_behind_a_logout_finds_the_session_gone() {
    let store = store_at(POSTGRES_DEFAULT_ISOLATIONS[0].1).await;
    let (old, new) = (new_key(), new_key());
    store.save(&old, &data("a", 1), TTL).await.unwrap();
    let holder = holding_delete(&store, &old).await;
    let (s, o, n) = (store.clone(), old, new);
    let outcome = commit_while_waited_on(&store.pool, holder, async move {
        rotate_at_serializable(s, o, n, data("a", 1)).await
    })
    .await;
    assert_eq!(
        outcome.unwrap_or_else(|e| panic!("the rotation failed: {e}")),
        CycleOutcome::SessionGone
    );
    assert_eq!(rows(&store).await, 0, "no row is left or written");
}

/// A rotation begun at SERIALIZABLE behind a write to the old row: the run
/// after the refusal removes the row as the write left it and writes the
/// new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn a_rotation_begun_at_serializable_behind_a_write_lands() {
    let store = store_at(POSTGRES_DEFAULT_ISOLATIONS[0].1).await;
    let (old, new) = (new_key(), new_key());
    store.save(&old, &data("a", 1), TTL).await.unwrap();
    let holder = holding_write(&store, &old, &data("b", 2)).await;
    let (s, o, n) = (store.clone(), old, new);
    let outcome = commit_while_waited_on(&store.pool, holder, async move {
        rotate_at_serializable(s, o, n, data("c", 3)).await
    })
    .await;
    assert_eq!(
        outcome.unwrap_or_else(|e| panic!("the rotation failed: {e}")),
        CycleOutcome::Rotated
    );
    assert!(store.load(&old).await.unwrap().is_none());
    assert_eq!(role(&store.load(&new).await.unwrap().unwrap()), "c");
    assert_eq!(rows(&store).await, 1);
}
