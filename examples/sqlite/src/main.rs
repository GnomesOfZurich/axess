//! # axess-example-sqlite
//!
//! The reference application on a SQLite backend. The README describes each
//! flow.
//!
//! ```sh
//! cargo run -p axess-example-sqlite
//! ```
//!
//! The server listens on <http://127.0.0.1:3000>.
//!
//! ## Test accounts
//!
//! | Username | Tenant  | Password        | Login            |
//! |----------|---------|-----------------|------------------|
//! | alice    | default | Sample2+Example | Password         |
//! | bob      | default | Sample2+Example | Password and TOTP |
//!
//! A debug build seeds them, or a release build run with `EXAMPLE_SEED=1`.
//! Bob's TOTP secret is logged at startup at debug level on the `dev_seed`
//! target (search for "TOTP secret").
//!
//! To sign up instead, open <http://127.0.0.1:3000/signup>, then enroll TOTP
//! from the dashboard; later logins ask for the password and a 6-digit code.
//!
//! ## Database
//!
//! `db/axess-example.db`, relative to the working directory. Migrations run
//! at startup; seeding is idempotent.
//!
//! ## Keys
//!
//! The session signing key, the session sealing key and the TOTP sealing key
//! (with device keys, also the device store's key and the fingerprint pepper)
//! live in owner-only files under `db/`, created on first start and read on
//! every later one. A restart keeps a login in progress, the sealed TOTP
//! secrets and the devices. A signed-in session still ends at a restart,
//! because the session registry is in memory; the Valkey registry keeps it.
//! **In production, load the keys from a secret store.**

use axess::SystemClock;
use axess_example_sqlite::{DEFAULT_LOG_FILTER, models, web};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use std::{error::Error, str::FromStr};
use tracing::info;
use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    tracing_subscriber::registry()
        .with(EnvFilter::new(
            std::env::var("RUST_LOG").unwrap_or_else(|_| DEFAULT_LOG_FILTER.into()),
        ))
        .with(tracing_subscriber::fmt::layer())
        .try_init()?;

    info!("Starting axess-example-sqlite");

    // Resolve the DB path relative to the working directory.
    let db_dir = std::env::current_dir()?.join("db");
    std::fs::create_dir_all(&db_dir)?;
    let db_path = db_dir.join("axess-example.db");

    info!("Database path: {}", db_path.display());

    let connect_options =
        SqliteConnectOptions::from_str(&format!("sqlite://{}", db_path.display()))?
            .create_if_missing(true)
            .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal);

    let pool = SqlitePoolOptions::new()
        .max_connections(5)
        .connect_with(connect_options)
        .await?;

    // Run all migrations from the `migrations/` directory.
    sqlx::migrate!().run(&pool).await?;
    info!("Migrations applied");

    // Seed test data (idempotent): a debug build, or EXAMPLE_SEED=1. The
    // accounts share a published password, so a release build creates none
    // unless asked.
    if models::backend::seed_enabled() {
        let totp_secret =
            models::backend::seed(&SystemClock, &pool, &*web::app::factor_secret_cipher()?).await?;
        info!("Test accounts seeded (see the login page).");
        // The secret is a credential: it goes to the debug-level `dev_seed`
        // target, never to an info-level log.
        tracing::debug!(
            target: "dev_seed",
            totp_secret = %totp_secret,
            "Bob's TOTP secret; scan it with your TOTP app."
        );
    } else {
        info!("Test accounts not seeded (set EXAMPLE_SEED=1 to create them).");
    }

    // A setting or a key file that stops the start is printed with its
    // reason, and the process exits.
    let (router, session_store) = web::app::build_router(pool).await?;

    // Background task: purge expired sessions from SQLite every hour.
    // In production, adjust the interval based on session TTL and traffic volume.
    // The handle is kept: the loop is served beside the server below.
    let cleanup = tokio::spawn({
        let store = session_store.clone();
        async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(3600));
            // A stall makes ticks late; Delay runs one cleanup then, not one
            // per missed tick.
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            interval.tick().await; // first tick completes immediately; skip it
            loop {
                interval.tick().await;
                match store.cleanup_expired().await {
                    Ok(n) => tracing::info!(deleted = n, "Session cleanup completed"),
                    Err(e) => tracing::warn!(error = %e, "Session cleanup failed"),
                }
            }
        }
    });

    let listener = tokio::net::TcpListener::bind(web::app::LISTEN_ADDR).await?;
    info!("Listening on http://{}", web::app::LISTEN_ADDR);
    // Served beside the cleanup loop: a loop that ends (a panic) stops the
    // process, with the reason, rather than leave expired sessions piling up.
    axess_example_dev_env::serve_beside(
        axum::serve(listener, router.into_make_service()),
        "session cleanup",
        cleanup,
    )
    .await?;

    Ok(())
}
