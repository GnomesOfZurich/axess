//! [`execute_postgres`] against a real PostgreSQL server, ignored by default
//! (`POSTGRES_URL`): how many times a lone write the server refuses runs,
//! and at which level its runs after the first begin.
//!
//! Each run of the test's write waits on an advisory lock of its own, which
//! the test holds. While a run waits, the test commits a change to the row
//! the write updates and then gives the lock up, so the run meets a row that
//! changed after its snapshot. At REPEATABLE READ and SERIALIZABLE
//! PostgreSQL refuses such a run with SQLSTATE 40001; at READ COMMITTED it
//! checks the changed row again and writes it. CockroachDB has no session
//! advisory locks, and runs a refused lone statement again by itself, so the
//! CockroachDB Compatibility job leaves this module out.

use super::*;
use crate::testing::sql_live;
use axess_rng::{SecureRng, SystemRng};
use sqlx::postgres::PgQueryResult;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

/// Every connection of the test's pool defaults to SERIALIZABLE, so the
/// first run of the write, at the default, is refused like the others.
const SERIALIZABLE_DEFAULT: &str = "SET default_transaction_isolation TO 'serializable'";

/// The statement a transaction of [`Runs::BegunAtSerializable`] begins with.
const SERIALIZABLE: &str = "BEGIN TRANSACTION ISOLATION LEVEL SERIALIZABLE";

/// How a test runs its write.
#[derive(Clone, Copy)]
enum Runs {
    /// [`execute_postgres`], as the stores run every lone write.
    AsTheStoresDo,
    /// Each run after the first in a transaction begun at SERIALIZABLE, as
    /// CockroachDB runs the transaction [`execute_postgres`] begins on a
    /// cluster that has READ COMMITTED switched off.
    BegunAtSerializable,
}

/// The first of the advisory lock keys the write's runs wait on, one a run:
/// a random key under 2^30, so that each key is the `objid` of its lock in
/// `pg_locks`, with a `classid` of 0, and is no other test's.
fn first_key() -> i64 {
    let mut draw = [0u8; 4];
    SystemRng.fill_bytes(&mut draw);
    i64::from(u32::from_le_bytes(draw) >> 2)
}

/// What a lone write that adds 1 to a row answers when each of its first
/// `refused` runs meets the row changed (by 1000) while it waited, run as
/// `runs` says: its outcome, how many runs it made, and the row's value.
async fn a_lone_write(runs: Runs, refused: u32) -> (Result<PgQueryResult, sqlx::Error>, u32, i64) {
    let pool = sql_live::postgres_pool_with_session(4, SERIALIZABLE_DEFAULT).await;
    sqlx::query("CREATE TABLE probe (id INT PRIMARY KEY, v BIGINT NOT NULL)")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO probe (id, v) VALUES (1, 0)")
        .execute(&pool)
        .await
        .unwrap();
    let key = first_key();
    let mut gate = pool.acquire().await.unwrap();
    for run in 0..i64::from(refused) {
        sqlx::query("SELECT pg_advisory_lock($1)")
            .bind(key + run)
            .execute(&mut *gate)
            .await
            .unwrap();
    }
    let calls = Arc::new(AtomicU32::new(0));
    let write = tokio::spawn({
        let (pool, calls) = (pool.clone(), calls.clone());
        async move {
            // The lock is taken in the statement's condition, after the
            // snapshot and before the row is written.
            let statement = || {
                let run = calls.fetch_add(1, Ordering::SeqCst);
                sqlx::query(
                    "UPDATE probe SET v = v + 1 \
                     WHERE id = 1 AND pg_advisory_xact_lock($1) IS NOT NULL",
                )
                .bind(key + i64::from(run))
            };
            match runs {
                Runs::AsTheStoresDo => execute_postgres(&pool, statement).await,
                Runs::BegunAtSerializable => {
                    execute_postgres_begun(&pool, SERIALIZABLE, statement).await
                }
            }
        }
    });
    for run in 0..i64::from(refused) {
        let mut polls = 0;
        while !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' \
             AND classid = 0 AND objid::bigint = $1 AND objsubid = 1 AND NOT granted)",
        )
        .bind(key + run)
        .fetch_one(&pool)
        .await
        .unwrap()
        {
            assert!(polls < 1_000, "run {run} never waited on its lock");
            tokio::time::sleep(Duration::from_millis(10)).await;
            polls += 1;
        }
        sqlx::query("UPDATE probe SET v = v + 1000 WHERE id = 1")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("SELECT pg_advisory_unlock($1)")
            .bind(key + run)
            .execute(&mut *gate)
            .await
            .unwrap();
    }
    let outcome = write.await.unwrap();
    let v = sqlx::query_scalar("SELECT v FROM probe WHERE id = 1")
        .fetch_one(&pool)
        .await
        .unwrap();
    (outcome, calls.load(Ordering::SeqCst), v)
}

/// The stores' lone write, refused at the default, runs again at READ
/// COMMITTED: there the row changed while it waited is checked again and
/// written, so the second run is the last.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn a_lone_write_refused_at_the_default_lands_at_read_committed() {
    let (outcome, calls, v) = a_lone_write(Runs::AsTheStoresDo, 2).await;
    assert_eq!(outcome.unwrap().rows_affected(), 1);
    assert_eq!(calls, 2, "the run at READ COMMITTED is not refused");
    assert_eq!(v, 2_001);
}

/// A lone write whose runs after the first begin at SERIALIZABLE, refused
/// three times, runs a fourth time, which lands.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn a_lone_write_begun_at_serializable_runs_until_a_run_lands() {
    let (outcome, calls, v) = a_lone_write(Runs::BegunAtSerializable, 3).await;
    assert_eq!(outcome.unwrap().rows_affected(), 1);
    assert_eq!(calls, 4);
    assert_eq!(v, 3_001);
}

/// A lone write whose runs after the first begin at SERIALIZABLE, refused at
/// every run, runs ten times in all and answers the last refusal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn a_lone_write_begun_at_serializable_refused_every_time_runs_ten_times() {
    let (outcome, calls, v) = a_lone_write(Runs::BegunAtSerializable, POSTGRES_ATTEMPTS).await;
    assert!(outcome.unwrap_err().is_serialization_failure());
    assert_eq!(calls, POSTGRES_ATTEMPTS);
    assert_eq!(v, 10_000, "no run wrote the row");
}
