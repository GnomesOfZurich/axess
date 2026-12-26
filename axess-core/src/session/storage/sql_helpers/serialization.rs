//! Serialization failures: a statement or transaction the server refuses
//! with SQLSTATE 40001, and how the SQL stores run one again.
//!
//! The server rolls a refused statement or transaction back, so it has
//! written nothing and can run again from its start. PostgreSQL refuses one
//! at REPEATABLE READ and SERIALIZABLE where READ COMMITTED checks the row
//! again: a write that waited on a row a concurrent transaction changed, and
//! at SERIALIZABLE also a statement or commit whose reads a concurrent commit
//! made stale. A server, role or database may default to either level
//! (`default_transaction_isolation`). CockroachDB runs a transaction at
//! SERIALIZABLE unless it asks for READ COMMITTED and the cluster allows it
//! (`sql.txn.read_committed_isolation.enabled`, on by default), answers 40001
//! for a transaction it could not order, and runs a lone statement again by
//! itself but leaves a transaction of several round trips to its client.
//!
//! The writes of the PostgreSQL stores are written for READ COMMITTED: each
//! names its row by key and states its condition in the statement, so the
//! server decides it against the row as committed, and a write that waited
//! on a concurrent commit is checked again against the committed row. So a
//! transaction of more than one statement begins at READ COMMITTED
//! ([`READ_COMMITTED`]) whatever the server defaults to, at no cost over a
//! plain `BEGIN`, and a lone write runs at the default, in one round trip,
//! and after a serialization failure again in a transaction begun at READ
//! COMMITTED ([`execute_postgres`]). On PostgreSQL that second run checks
//! the row instead of being refused. A run that CockroachDB refuses, with
//! READ COMMITTED switched off, runs again, [`POSTGRES_ATTEMPTS`] times in
//! all.
//!
//! MySQL answers 40001 for a deadlock: InnoDB rolls one of the transactions
//! that wait for each other back whole. Two that each delete rows that are
//! not there and then insert them, as the first save of a device and the
//! rotation of a session not stored yet do, each lock the gap the other
//! inserts into, so such a deadlock is an everyday one. The refused
//! transaction runs again, [`MYSQL_ATTEMPTS`] times in all.

use axess_rng::{SecureRng, SystemRng};
use std::future::Future;
use std::time::Duration;

/// How many times, in all, a statement or transaction of the PostgreSQL
/// stores runs while the server refuses it as a serialization failure: a
/// lone write's first run, at the server's default, is one of them. The
/// last refusal is returned to the caller.
#[cfg(feature = "postgres")]
pub(crate) const POSTGRES_ATTEMPTS: u32 = 10;

/// How many times, in all, a transaction of the MySQL stores runs while the
/// server refuses it as a deadlock. The last refusal is returned to the
/// caller.
#[cfg(feature = "mysql")]
pub(crate) const MYSQL_ATTEMPTS: u32 = 10;

/// The statement every transaction of the PostgreSQL stores begins with:
/// PostgreSQL's syntax, and CockroachDB's, which runs it as SERIALIZABLE on
/// a cluster that has READ COMMITTED switched off.
#[cfg(feature = "postgres")]
pub(crate) const READ_COMMITTED: &str = "BEGIN TRANSACTION ISOLATION LEVEL READ COMMITTED";

/// The longest pause before a run again.
const MAX_PAUSE: Duration = Duration::from_millis(32);

/// An error that may be the server's refusal of a statement or transaction
/// as a serialization failure.
pub(crate) trait SerializationFailure {
    /// Whether the server refused the statement or transaction with
    /// SQLSTATE 40001, so that nothing it did is committed.
    fn is_serialization_failure(&self) -> bool;
}

impl SerializationFailure for sqlx::Error {
    fn is_serialization_failure(&self) -> bool {
        matches!(self, sqlx::Error::Database(e) if e.code().as_deref() == Some("40001"))
    }
}

/// Run `run` up to `attempts` times in all: again each time it fails with a
/// serialization failure, after a pause ([`pause_before`]). Any other
/// outcome, and the outcome of the last attempt, is returned as it is. Each
/// call of `run` starts its statement or transaction afresh, and is one
/// statement or one transaction: a run of several, each committed on its
/// own, would repeat the ones that had committed.
pub(crate) async fn retry_serialization_failures<T, E, F, Fut>(
    attempts: u32,
    mut run: F,
) -> Result<T, E>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, E>>,
    E: SerializationFailure,
{
    let mut failed = 0;
    loop {
        match run().await {
            Err(e) if e.is_serialization_failure() && failed + 1 < attempts => {
                failed += 1;
                tokio::time::sleep(pause_before(failed)).await;
            }
            outcome => return outcome,
        }
    }
}

/// The pause after `failed` serialization failures in a row, drawn at
/// random ([`pause_at`]): runs the server refused at one moment, as it
/// refuses the writers of one row, then run again at different moments
/// rather than meet again.
fn pause_before(failed: u32) -> Duration {
    let mut draw = [0u8; 4];
    SystemRng.fill_bytes(&mut draw);
    pause_at(failed, u32::from_le_bytes(draw))
}

/// The pause after `failed` serialization failures in a row for the draw
/// `draw`: within the upper half of a step of 1 ms after the first failure,
/// doubling with each up to [`MAX_PAUSE`], half the step at a draw of 0 and
/// the whole step at `u32::MAX`. The lower half is left out so that the
/// transaction a run lost to can end before the next run begins.
fn pause_at(failed: u32, draw: u32) -> Duration {
    let shift = failed.saturating_sub(1).min(5);
    let step = Duration::from_millis(1 << shift).min(MAX_PAUSE);
    let half = step / 2;
    let spread = u64::try_from((step - half).as_micros()).unwrap_or(u64::MAX);
    half + Duration::from_micros(spread * u64::from(draw) / u64::from(u32::MAX))
}

/// Run the lone write `statement` builds on `pool`: at the server's default
/// isolation, in one round trip, and after a serialization failure in a
/// transaction begun at READ COMMITTED, the level the statement's condition
/// is written for, up to [`POSTGRES_ATTEMPTS`] runs in all, the first
/// included. `statement` is called once a run, so each run binds its values
/// afresh.
#[cfg(feature = "postgres")]
pub(crate) async fn execute_postgres<'q, F>(
    pool: &sqlx::PgPool,
    statement: F,
) -> Result<sqlx::postgres::PgQueryResult, sqlx::Error>
where
    F: Fn() -> sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments>,
{
    execute_postgres_begun(pool, READ_COMMITTED, statement).await
}

/// [`execute_postgres`] with each run after the first in a transaction begun
/// with `begin`. The live tests begin it at SERIALIZABLE, as CockroachDB runs
/// the transaction on a cluster that has READ COMMITTED switched off.
#[cfg(feature = "postgres")]
async fn execute_postgres_begun<'q, F>(
    pool: &sqlx::PgPool,
    begin: &'static str,
    statement: F,
) -> Result<sqlx::postgres::PgQueryResult, sqlx::Error>
where
    F: Fn() -> sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments>,
{
    let statement = &statement;
    lone_then_again(
        POSTGRES_ATTEMPTS,
        || statement().execute(pool),
        move || async move {
            let mut tx = pool.begin_with(begin).await?;
            let done = statement().execute(&mut *tx).await?;
            tx.commit().await?;
            Ok(done)
        },
    )
    .await
}

/// Run `lone` once and, while the server refuses the run before as a
/// serialization failure, `again`, up to `attempts` runs in all, `lone`
/// counted, and `lone` whatever `attempts` is. Any other outcome, and the
/// outcome of the last run, is returned as it is.
#[cfg(feature = "postgres")]
async fn lone_then_again<T, E, L, LFut, A, AFut>(attempts: u32, lone: L, again: A) -> Result<T, E>
where
    L: FnOnce() -> LFut,
    LFut: Future<Output = Result<T, E>>,
    A: FnMut() -> AFut,
    AFut: Future<Output = Result<T, E>>,
    E: SerializationFailure,
{
    match lone().await {
        Err(e) if e.is_serialization_failure() && attempts > 1 => {}
        done => return done,
    }
    retry_serialization_failures(attempts - 1, again).await
}

#[cfg(all(test, feature = "postgres"))]
mod live_tests;

#[cfg(test)]
mod tests;
