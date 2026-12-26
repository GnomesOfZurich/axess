//! A reset link works once and a user holds no more live links than the
//! limit, also when requests race, and a request that lost a race is refused
//! and not failed.
//!
//! The store is opened as `main` opens it, a database file in WAL mode behind
//! a pool of five connections: there a transaction that reads first and then
//! writes answers "database is locked" to the request that lost.

use axess::authn::UserId;
use axess_clock::testing::MockClock;
use axess_core::testing::store_contract::assert_reset_token_contract;
use axess_example_sqlite::models::backend::{OurBackend, seed};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use std::str::FromStr;
use std::sync::Arc;

const ALICE: &str = "00000000-0000-0000-0000-000000000010";

/// A seeded database file of its own, opened as the application opens its
/// database, and the directory to remove afterwards.
async fn backend_on_a_file() -> (OurBackend, sqlx::SqlitePool, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("axess-reset-tokens-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let opts =
        SqliteConnectOptions::from_str(&format!("sqlite://{}", dir.join("reset.db").display()))
            .expect("database url")
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal);
    let pool = SqlitePoolOptions::new()
        .max_connections(5)
        .connect_with(opts)
        .await
        .expect("connect to the database file");
    sqlx::migrate!().run(&pool).await.expect("migrations");
    let clock = MockClock::at_reference();
    seed(
        &clock,
        &pool,
        &axess::authn::FactorSecretCipher::new(*b"0123456789abcdef0123456789abcdeF")
            .with_clock(Arc::new(clock.clone())),
    )
    .await
    .expect("seed");
    let backend = OurBackend::new(pool.clone()).with_clock(Arc::new(clock));
    (backend, pool, dir)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_store_meets_the_reset_token_contract() {
    let (backend, pool, dir) = backend_on_a_file().await;

    assert_reset_token_contract(Arc::new(backend), &UserId::try_new(ALICE).expect("user")).await;

    pool.close().await;
    std::fs::remove_dir_all(&dir).expect("remove the scratch dir");
}
