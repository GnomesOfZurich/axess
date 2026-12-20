//! Pools for the live-server tests of the Postgres and MySQL stores.
//!
//! Each call hands back a pool on a schema (PostgreSQL), a database and a
//! schema in it (CockroachDB) or a database (MySQL) that nothing else uses,
//! so tests that run in parallel, and runs that repeat against the same
//! server, never see each other's rows. The tests that use these are
//! `#[ignore]`d; when they are run on purpose a missing URL or an
//! unreachable server is a failure, never a skip.
//!
//! A name carries the time it was made, read from the server's own clock,
//! and an earlier run's leftovers are those the server's clock says are
//! old: the sweep compares one clock with itself, across processes and
//! hosts, and no test reads the clock of the machine it runs on.

use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);

/// Every name [`unique_name`] makes starts with this.
const PREFIX: &str = "axt_";

/// How old a test schema or database must be before a later run drops it.
/// Far longer than any live run, so a run going on in parallel keeps its own.
const STALE_AFTER_NANOS: u128 = 60 * 60 * 1_000_000_000;

/// The server's time in nanoseconds since the Unix epoch, from a query
/// that answers it in microseconds.
#[cfg(any(feature = "postgres", feature = "mysql"))]
async fn server_nanos<DB>(admin: &sqlx::Pool<DB>, micros_sql: &'static str) -> u128
where
    DB: sqlx::Database,
    DB::Arguments: sqlx::IntoArguments<DB>,
    for<'c> &'c sqlx::Pool<DB>: sqlx::Executor<'c, Database = DB>,
    i64: sqlx::Type<DB> + for<'r> sqlx::Decode<'r, DB>,
    usize: sqlx::ColumnIndex<DB::Row>,
{
    let micros: i64 = sqlx::query_scalar(micros_sql)
        .fetch_one(admin)
        .await
        .expect("read the server's clock");
    u128::try_from(micros).expect("the server's clock is after 1970") * 1_000
}

/// A name no other test, process or earlier run has used, made at `now`
/// (the server's time, [`server_nanos`]).
fn unique_name(now: u128) -> String {
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    format!("{PREFIX}{}_{now}_{n}", std::process::id())
}

/// Whether `name` is one [`unique_name`] made more than [`STALE_AFTER_NANOS`]
/// before `now`. A name of any other shape is never stale, so the sweep
/// cannot drop a schema or database these helpers did not create.
fn is_stale(name: &str, now: u128) -> bool {
    let Some(rest) = name.strip_prefix(PREFIX) else {
        return false;
    };
    let mut parts = rest.split('_');
    let (Some(pid), Some(made), Some(n), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !(digits(pid) && digits(n)) {
        return false;
    }
    made.parse::<u128>()
        .is_ok_and(|made| now.saturating_sub(made) > STALE_AFTER_NANOS)
}

/// Drop what an earlier run left behind: list the `axt%` schemas (PostgreSQL)
/// or databases (CockroachDB, MySQL) with `list_sql`, and drop every one [`is_stale`]
/// accepts at `now` with the statement `drop_sql` builds for it. Once per
/// process for each server (`swept`), through [`sweep_stale_once`].
#[cfg(any(feature = "postgres", feature = "mysql"))]
async fn sweep_stale<DB>(
    swept: &'static tokio::sync::OnceCell<()>,
    admin: &sqlx::Pool<DB>,
    list_sql: &'static str,
    drop_sql: impl Fn(&str) -> String,
    now: u128,
) where
    DB: sqlx::Database,
    DB::Arguments: sqlx::IntoArguments<DB>,
    for<'c> &'c sqlx::Pool<DB>: sqlx::Executor<'c, Database = DB>,
    String: sqlx::Type<DB> + for<'r> sqlx::Decode<'r, DB>,
    usize: sqlx::ColumnIndex<DB::Row>,
{
    sweep_stale_once(
        swept,
        sqlx::query_scalar(list_sql).fetch_all(admin),
        |stale| {
            let statement = drop_sql(&stale);
            async move {
                sqlx::query(sqlx::AssertSqlSafe(statement))
                    .execute(admin)
                    .await
                    .map(drop)
            }
        },
        now,
    )
    .await;
}

/// The sweep's decisions, apart from any server: the names `list` returns
/// that are stale at `now` (see [`is_stale`]), each dropped with `drop`. Once per process
/// for each `swept` cell, so test processes running in parallel do not all
/// race to drop the same schema, and a failed list or drop (Postgres can
/// answer "tuple concurrently deleted" when another process got there
/// first) is logged, not a panic that fails an unrelated test: the sweep is
/// housekeeping.
#[cfg(any(feature = "postgres", feature = "mysql"))]
async fn sweep_stale_once<L, D, DF>(
    swept: &'static tokio::sync::OnceCell<()>,
    list: L,
    drop: D,
    now: u128,
) where
    L: std::future::Future<Output = Result<Vec<String>, sqlx::Error>>,
    D: Fn(String) -> DF,
    DF: std::future::Future<Output = Result<(), sqlx::Error>>,
{
    swept
        .get_or_init(|| async {
            let names = match list.await {
                Ok(names) => names,
                Err(e) => {
                    tracing::warn!(error = %e, "live-test sweep: could not list earlier schemas");
                    return;
                }
            };
            for stale in names.into_iter().filter(|n| is_stale(n, now)) {
                if let Err(e) = drop(stale.clone()).await {
                    tracing::warn!(%stale, error = %e, "live-test sweep: could not drop");
                }
            }
        })
        .await;
}

fn url_from(var: &str) -> String {
    std::env::var(var).unwrap_or_else(|_| {
        panic!("{var} is not set: these tests need a live server and run only with --ignored")
    })
}

/// A Postgres pool whose connections all use a fresh, empty schema.
#[cfg(feature = "postgres")]
pub(crate) async fn postgres_pool(max_connections: u32) -> sqlx::PgPool {
    postgres_pool_on(max_connections, None).await
}

/// A Postgres pool as [`postgres_pool`] makes it, whose connections each
/// run `session` once they are set to their schema, as a role's or a
/// database's settings would apply on the server (`SET
/// default_transaction_isolation TO 'serializable'`, say).
#[cfg(feature = "postgres")]
pub(crate) async fn postgres_pool_with_session(
    max_connections: u32,
    session: &'static str,
) -> sqlx::PgPool {
    postgres_pool_on(max_connections, Some(session)).await
}

#[cfg(feature = "postgres")]
async fn postgres_pool_on(max_connections: u32, session: Option<&'static str>) -> sqlx::PgPool {
    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
    use std::str::FromStr;

    let url = url_from("POSTGRES_URL");
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .unwrap_or_else(|e| panic!("POSTGRES_URL is set but the server is unreachable: {e}"));
    let now = server_nanos(
        &admin,
        "SELECT CAST(EXTRACT(EPOCH FROM clock_timestamp()) * 1000000 AS BIGINT)",
    )
    .await;
    let schema = unique_name(now);
    let mut options = PgConnectOptions::from_str(&url).expect("POSTGRES_URL parses");
    static SWEPT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
    if is_cockroach(&admin).await {
        // A database of its own as well. A CREATE SCHEMA or DROP SCHEMA
        // changes the descriptor of the database it is in, and CockroachDB
        // refuses (40001) a transaction whose timestamp has moved past a
        // change to a descriptor it used. Tests that share a database have
        // their transactions refused that way by each other's schemas, and a
        // create that waits on its lock behind the other creators can be
        // refused at every one of its runs.
        sweep_stale(
            &SWEPT,
            &admin,
            "SELECT datname::text FROM pg_database WHERE datname LIKE 'axt%'",
            |stale| format!("DROP DATABASE IF EXISTS {stale} CASCADE"),
            now,
        )
        .await;
        for create in [
            format!("CREATE DATABASE {schema}"),
            format!("CREATE SCHEMA {schema}.{schema}"),
        ] {
            sqlx::query(sqlx::AssertSqlSafe(create))
                .execute(&admin)
                .await
                .expect("create the test database and its schema");
        }
        options = options.database(&schema);
    } else {
        sweep_stale(
            &SWEPT,
            &admin,
            "SELECT schema_name::text FROM information_schema.schemata WHERE schema_name LIKE 'axt%'",
            |stale| format!("DROP SCHEMA IF EXISTS {stale} CASCADE"),
            now,
        )
        .await;
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
            .execute(&admin)
            .await
            .expect("create the test schema");
    }
    admin.close().await;

    PgPoolOptions::new()
        .max_connections(max_connections)
        .after_connect(move |conn, _| {
            let set = format!("SET search_path TO {schema}");
            Box::pin(async move {
                sqlx::query(sqlx::AssertSqlSafe(set))
                    .execute(&mut *conn)
                    .await?;
                if let Some(session) = session {
                    sqlx::query(session).execute(&mut *conn).await?;
                }
                Ok(())
            })
        })
        .connect_with(options)
        .await
        .expect("connect to the test schema")
}

/// Whether the server `pool` reaches is CockroachDB rather than PostgreSQL.
#[cfg(feature = "postgres")]
pub(crate) async fn is_cockroach(pool: &sqlx::PgPool) -> bool {
    let version: String = sqlx::query_scalar("SELECT version()")
        .fetch_one(pool)
        .await
        .expect("read the server's version");
    version.contains("CockroachDB")
}

/// The isolation levels a PostgreSQL server, role or database may default
/// to, each with the statement that makes it a connection's default
/// (`default_transaction_isolation`), as `ALTER ROLE ... SET` or `ALTER
/// DATABASE ... SET` does for every connection of the role or database.
/// CockroachDB takes all three, and runs a level a cluster setting has
/// switched off as SERIALIZABLE.
#[cfg(feature = "postgres")]
pub(crate) const POSTGRES_DEFAULT_ISOLATIONS: [(&str, &str); 3] = [
    (
        "read committed",
        "SET default_transaction_isolation TO 'read committed'",
    ),
    (
        "repeatable read",
        "SET default_transaction_isolation TO 'repeatable read'",
    ),
    (
        "serializable",
        "SET default_transaction_isolation TO 'serializable'",
    ),
];

/// Run `test` once under each default of [`POSTGRES_DEFAULT_ISOLATIONS`],
/// given the level's name and the statement that sets it. Every level runs
/// to its end, also after an earlier one has failed, and the call then fails
/// once, naming each level that failed and its panic. A loop that stopped at
/// its first failing level would never show how the later ones answer.
#[cfg(feature = "postgres")]
pub(crate) async fn under_each_default<F, Fut>(mut test: F)
where
    F: FnMut(&'static str, &'static str) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let mut failed = Vec::new();
    for (level, session) in POSTGRES_DEFAULT_ISOLATIONS {
        if let Err(panic) = CatchPanic(Box::pin(test(level, session))).await {
            failed.push(format!("[{level}] {}", panic_text(&*panic)));
        }
    }
    assert!(
        failed.is_empty(),
        "failed under {} of {} default isolations:\n{}",
        failed.len(),
        POSTGRES_DEFAULT_ISOLATIONS.len(),
        failed.join("\n")
    );
}

/// The future it wraps, with a panic in it answered as an `Err` holding
/// the panic's payload. The wrapped future is dropped with this one.
#[cfg(feature = "postgres")]
struct CatchPanic<F>(std::pin::Pin<Box<F>>);

#[cfg(feature = "postgres")]
impl<F: std::future::Future> std::future::Future for CatchPanic<F> {
    type Output = std::thread::Result<F::Output>;

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        let inner = self.0.as_mut();
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| inner.poll(cx))) {
            Ok(std::task::Poll::Pending) => std::task::Poll::Pending,
            Ok(std::task::Poll::Ready(out)) => std::task::Poll::Ready(Ok(out)),
            Err(panic) => std::task::Poll::Ready(Err(panic)),
        }
    }
}

/// The message of a panic's payload, as `panic!` and `assert!` leave it.
#[cfg(feature = "postgres")]
fn panic_text(panic: &(dyn std::any::Any + Send)) -> &str {
    match (panic.downcast_ref::<String>(), panic.downcast_ref::<&str>()) {
        (Some(text), _) => text,
        (None, Some(text)) => text,
        (None, None) => "a panic without a message",
    }
}

/// What `op` answers when a change to the row it writes commits while it
/// waits on that row: `holder` is a transaction that has changed the row
/// and not committed, `op` is started, and `holder` commits once a
/// transaction waits on it ([`waits_on_holder`]). An `op` that never waits,
/// and a commit of `holder` the server refuses, fail the test.
#[cfg(feature = "postgres")]
pub(crate) async fn commit_while_waited_on<T: Send + 'static>(
    observer: &sqlx::PgPool,
    holder: sqlx::Transaction<'static, sqlx::Postgres>,
    op: impl std::future::Future<Output = T> + Send + 'static,
) -> T {
    let (committed, done) = commit_or_refusal_while_waited_on(observer, holder, op).await;
    committed.expect("commit the held change");
    done
}

/// [`commit_while_waited_on`], answering the commit of `holder` beside what
/// `op` answers instead of failing the test when the server refuses it.
/// CockroachDB may order `op` first and then refuse the commit (40001),
/// where PostgreSQL has `op` wait for it.
#[cfg(feature = "postgres")]
pub(crate) async fn commit_or_refusal_while_waited_on<T: Send + 'static>(
    observer: &sqlx::PgPool,
    mut holder: sqlx::Transaction<'static, sqlx::Postgres>,
    op: impl std::future::Future<Output = T> + Send + 'static,
) -> (Result<(), sqlx::Error>, T) {
    let holder_pid: Option<i32> = if is_cockroach(observer).await {
        None
    } else {
        Some(
            sqlx::query_scalar("SELECT pg_backend_pid()")
                .fetch_one(&mut *holder)
                .await
                .expect("the holder's backend"),
        )
    };
    let task = tokio::spawn(op);
    let mut polls = 0;
    while !waits_on_holder(observer, holder_pid).await {
        assert!(polls < 1_000, "the write never waited on the held change");
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        polls += 1;
    }
    let committed = holder.commit().await;
    (committed, task.await.expect("the write's task"))
}

/// Whether a transaction waits on the held change. On PostgreSQL
/// (`holder_pid`, the holder's backend) a backend the holder blocks, which
/// only a write is, so the write has taken its snapshot before the commit.
/// On CockroachDB (`None`) a lock of the observer's database and schema,
/// the test's own, that a transaction has asked for and not been granted
/// (`crdb_internal.cluster_locks`): a write's, or the read of one at
/// SERIALIZABLE, which there waits on a change that has not committed.
#[cfg(feature = "postgres")]
async fn waits_on_holder(observer: &sqlx::PgPool, holder_pid: Option<i32>) -> bool {
    let waiting: Result<bool, sqlx::Error> = match holder_pid {
        Some(pid) => sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY (pg_blocking_pids(pid)))",
        )
        .bind(pid)
        .fetch_one(observer)
        .await,
        None => {
            sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM crdb_internal.cluster_locks \
                 WHERE database_name = current_database() \
                 AND schema_name = current_schema() AND NOT granted)",
            )
            .fetch_one(observer)
            .await
        }
    };
    waiting.expect("ask whether a transaction waits on the held change")
}

/// A MySQL pool on a fresh, empty database.
#[cfg(feature = "mysql")]
pub(crate) async fn mysql_pool(max_connections: u32) -> sqlx::MySqlPool {
    use sqlx::mysql::{MySqlConnectOptions, MySqlPoolOptions};
    use std::str::FromStr;

    let url = url_from("MYSQL_URL");
    // `caching_sha2_password` needs a secure channel; the container's
    // certificate is self-signed, so it is required but not verified.
    let options = MySqlConnectOptions::from_str(&url)
        .expect("MYSQL_URL parses")
        .ssl_mode(sqlx::mysql::MySqlSslMode::Required);
    let admin = MySqlPoolOptions::new()
        .max_connections(1)
        .connect_with(options.clone())
        .await
        .unwrap_or_else(|e| panic!("MYSQL_URL is set but the server is unreachable: {e}"));
    let now = server_nanos(
        &admin,
        "SELECT CAST(UNIX_TIMESTAMP(NOW(6)) * 1000000 AS SIGNED)",
    )
    .await;
    let database = unique_name(now);
    static SWEPT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
    sweep_stale(
        &SWEPT,
        &admin,
        "SELECT CAST(schema_name AS CHAR) FROM information_schema.schemata WHERE schema_name LIKE 'axt%'",
        |stale| format!("DROP DATABASE IF EXISTS {stale}"),
        now,
    )
    .await;
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {database}")))
        .execute(&admin)
        .await
        .expect("create the test database");
    admin.close().await;

    MySqlPoolOptions::new()
        .max_connections(max_connections)
        .connect_with(options.database(&database))
        .await
        .expect("connect to the test database")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_this_helpers_names_older_than_the_cutoff_are_stale() {
        let now = 10 * STALE_AFTER_NANOS;
        let made = |at: u128| format!("axt_4242_{at}_0");
        assert!(
            is_stale(&made(now - 2 * STALE_AFTER_NANOS), now),
            "an earlier run's name"
        );
        assert!(
            !is_stale(&made(now - STALE_AFTER_NANOS / 2), now),
            "a run going on now"
        );
        assert!(
            !is_stale(&made(now + STALE_AFTER_NANOS), now),
            "a name from a clock ahead"
        );
        for other in [
            "axess_test",
            "axt_",
            "axt_4242_1",
            "axt_4242_1_0_9",
            "axt_x_1_0",
            "axt_4242_1_y",
            "axt_4242_notanumber_0",
            "public",
        ] {
            assert!(!is_stale(other, now), "{other} is not one of ours");
        }
    }

    #[test]
    fn a_fresh_name_is_not_stale_and_has_the_swept_shape() {
        let now = 5 * STALE_AFTER_NANOS;
        let name = unique_name(now);
        assert!(!is_stale(&name, now));
        assert!(is_stale(&name, now + 2 * STALE_AFTER_NANOS));
    }

    /// Every default runs, also after an earlier one failed, and the failure
    /// names each level that failed with its message, and no other level.
    #[cfg(feature = "postgres")]
    #[tokio::test]
    async fn each_default_runs_and_each_failure_is_named() {
        let ran = std::sync::Mutex::new(Vec::new());
        let outcome = CatchPanic(Box::pin(under_each_default(|level, session| {
            ran.lock().unwrap().push((level, session));
            async move {
                assert_ne!(level, "repeatable read", "refused at the second");
                if level == "serializable" {
                    panic!("refused at the third");
                }
            }
        })))
        .await;
        assert_eq!(*ran.lock().unwrap(), POSTGRES_DEFAULT_ISOLATIONS);
        let panic = outcome.expect_err("two levels failed");
        let text = panic_text(&*panic);
        assert!(
            text.starts_with("failed under 2 of 3 default isolations:\n"),
            "{text}"
        );
        assert!(
            text.contains(
                "[repeatable read] assertion `left != right` failed: refused at the second"
            ),
            "{text}"
        );
        assert!(
            text.contains("[serializable] refused at the third"),
            "{text}"
        );
        assert!(!text.contains("[read committed]"), "{text}");

        let passing = CatchPanic(Box::pin(under_each_default(|_, _| async {}))).await;
        assert!(passing.is_ok(), "no level failed");
    }

    /// A drop that fails (another process dropped the schema first) is
    /// logged, not a panic, and the sweep runs once per process.
    #[cfg(any(feature = "postgres", feature = "mysql"))]
    #[tokio::test]
    async fn the_sweep_runs_once_and_survives_a_failed_drop() {
        static SWEPT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
        let now = 5 * STALE_AFTER_NANOS;
        let stale = format!("axt_1_{}_0", now - 2 * STALE_AFTER_NANOS);
        let tried = std::sync::atomic::AtomicUsize::new(0);
        sweep_stale_once(
            &SWEPT,
            async { Ok(vec![stale.clone()]) },
            |_| {
                tried.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async { Err(sqlx::Error::RowNotFound) }
            },
            now,
        )
        .await;
        assert_eq!(tried.load(std::sync::atomic::Ordering::SeqCst), 1);
        sweep_stale_once(
            &SWEPT,
            async { panic!("the sweep ran a second time") },
            |_| async { Ok(()) },
            now,
        )
        .await;
    }
}
