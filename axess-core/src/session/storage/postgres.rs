//! PostgreSQL-backed session store using sqlx.
//!
//! # Schema
//!
//! ```sql
//! CREATE TABLE IF NOT EXISTS sessions (
//!   id TEXT PRIMARY KEY,           -- the session's key, 64 hex characters
//!   data TEXT NOT NULL,
//!   data_bin BYTEA,
//!   expires_at BIGINT NOT NULL
//! );
//!
//! CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions (expires_at);
//! ```
//!
//! `id` holds the session's key: the 64 lowercase hexadecimal characters of
//! its [`SessionKey`], a SHA-256 digest of the
//! session id. The id itself, the value a cookie carries, is in no column,
//! so a read of this table yields nothing a cookie could carry.
//!
//! `data_bin` holds the session as raw bytes (MessagePack, sealed with
//! AES-256-GCM when encryption is on), and is the only column a load reads.
//! `data` is the text column earlier releases kept the session in, and is
//! unused: every write stores an empty string there, so it can stay
//! `NOT NULL` and a table an earlier release created needs no change to it.
//! A row whose `data_bin` is NULL is refused as undecodable, whatever its
//! `data` holds: sessions stored by an earlier release are not carried
//! over.
//!
//! # Upgrading an existing deployment
//!
//! `CREATE TABLE IF NOT EXISTS` leaves an existing table as it is, so a
//! deployment created by an earlier release must run, once, before the new
//! code serves a request (a load selects `data_bin`):
//!
//! ```sql
//! ALTER TABLE sessions ADD COLUMN IF NOT EXISTS data_bin BYTEA;
//! ```
//!
//! A rollback to the earlier release finds none of the sessions this release
//! stored (they are named by their key and sealed in a form it does not
//! read): their holders sign in again.
//!
//! A row an earlier release stored under the session id itself (36
//! characters) is never read again, since no key is 36 characters long. It
//! expires by itself; to remove such rows at once:
//!
//! ```sql
//! DELETE FROM sessions WHERE length(id) <> 64;
//! ```
//!
//! # Isolation
//!
//! The store is correct whatever isolation the server, role or database
//! defaults to (`default_transaction_isolation`), and on CockroachDB. Its
//! writes are written for READ COMMITTED, where a write that waited on a
//! row a concurrent transaction changed checks its condition against the
//! committed row; at REPEATABLE READ and SERIALIZABLE PostgreSQL refuses
//! such a write as a serialization failure (SQLSTATE 40001) instead. So a
//! rotation's transaction begins at READ COMMITTED, and every other
//! statement runs at the default, in one round trip, and runs again when
//! the server refuses it, a write in a transaction begun at READ COMMITTED.
//! CockroachDB runs a transaction at SERIALIZABLE unless READ COMMITTED is
//! asked for and enabled on the cluster; a run it refuses runs again, up to
//! ten times in all.

use crate::session::storage::row_reseal::RowResealReport;
use crate::session::storage::session_codec::{
    DEFAULT_MAX_PAYLOAD_BYTES, Decoded, SessionCodec, SqlStoreError, expires_at,
};
use crate::session::storage::sql_helpers::reseal::{reseal_all_rows, reseal_read_row};
use crate::session::storage::sql_helpers::serialization::{
    POSTGRES_ATTEMPTS, READ_COMMITTED, execute_postgres, retry_serialization_failures,
};
use crate::session::storage::sql_helpers::{log_cleanup_outcome, require_cleanup_interval};
use crate::session::{
    data::SessionData,
    id::SessionKey,
    store::{
        ConditionalUpdate, CycleOutcome, SessionStore,
        cas::{CasRow, CasWrite, cas_by_revision, cycle_by_revision},
    },
};
use axess_clock::{Clock, SystemClock};
use sqlx::PgPool;
use std::sync::Arc;
use std::time::Duration;

mod reseal;

/// [`SqlStoreError`] under the name of this store.
pub type PostgresStoreError = SqlStoreError;

/// PostgreSQL-backed session store with AES-256-GCM encryption at rest.
///
/// Wrap an existing [`PgPool`] and call [`init_schema`](Self::init_schema) once at startup.
/// **Production deployments must also schedule cleanup** of expired session
/// rows: either by calling [`spawn_cleanup_task`](Self::spawn_cleanup_task)
/// at startup, configuring `pg_cron` on the database side, or running an
/// external job that invokes [`cleanup_expired`](Self::cleanup_expired).
/// Without one of these, the `sessions` table grows unbounded.
///
/// # Encryption
///
/// The primary constructor [`new`](PostgresSessionStore::new) requires a
/// [`SessionCrypto`](crate::session::crypto::SessionCrypto) key; session data
/// is encrypted before storage and decrypted on load.
///
/// For local development or testing where encryption is not needed, use
/// [`plaintext_insecure`](PostgresSessionStore::plaintext_insecure) instead.
///
/// ```rust,no_run
/// use axess_core::PostgresSessionStore;
/// use axess_core::session::SessionCrypto;
///
/// # fn stores(pool: sqlx::PgPool, key: [u8; 32]) {
/// // Production: encrypted (required).
/// let store = PostgresSessionStore::new(pool.clone(), SessionCrypto::new(key));
///
/// // Development only: plaintext (explicit opt-out).
/// let store = PostgresSessionStore::plaintext_insecure(pool);
/// # }
/// ```
#[derive(Clone)]
pub struct PostgresSessionStore {
    pool: PgPool,
    codec: SessionCodec,
    clock: Arc<dyn Clock>,
    /// Largest encoded payload a write accepts, in bytes.
    max_payload_bytes: usize,
}

impl PostgresSessionStore {
    /// Create an **encrypted** store (recommended for production).
    pub fn new(pool: PgPool, crypto: crate::session::crypto::SessionCrypto) -> Self {
        Self {
            pool,
            codec: SessionCodec::encrypted(crypto),
            clock: Arc::new(SystemClock),
            max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
        }
    }

    /// Create a **plaintext** store (development/testing only).
    ///
    /// Session data (including the user id) is stored **unsealed**: anyone who
    /// can read the table can read every session. The named opt-out beside
    /// [`new`](Self::new), which takes the key; do not use in production.
    pub fn plaintext_insecure(pool: PgPool) -> Self {
        tracing::warn!(
            "PostgresSessionStore created without encryption; \
             do not use in production"
        );
        Self {
            pool,
            codec: SessionCodec::plaintext(),
            clock: Arc::new(SystemClock),
            max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
        }
    }

    /// Set the largest encoded session payload a write accepts, in bytes
    /// (default 256 KiB, as for the Valkey store). `save`, `update`, `cycle`
    /// and the conditional updates return
    /// [`SqlStoreError::PayloadTooLarge`] over it, so session data an
    /// attacker can grow does not grow the row without bound.
    ///
    /// Leave room for the custom-data cap
    /// ([`with_max_custom_bytes`](crate::session::Sessions::with_max_custom_bytes))
    /// and for what the library itself puts into a row: an assembly refuses
    /// sessions whose cap does not fit, naming every number
    /// ([`SessionStore::max_row_bytes`]). Rows stored under a higher limit are
    /// still read, and cannot be written again until they are shorter.
    pub fn with_max_payload(mut self, max_bytes: usize) -> Self {
        self.max_payload_bytes = max_bytes;
        self
    }

    /// Inject a [`Clock`] for deterministic-simulation testing.
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Create the `sessions` table and index if they don't already exist.
    /// Idempotent: safe to call on every startup.
    ///
    /// The two statements run one by one, not in one transaction:
    /// CockroachDB, which this store also serves, by default commits an open
    /// transaction before each schema change (its autocommit_before_ddl
    /// session setting). Each is `IF NOT EXISTS`, so a crash between them
    /// leaves the table, and the next call adds the index.
    pub async fn init_schema(&self) -> Result<(), sqlx::Error> {
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS sessions (
                id TEXT PRIMARY KEY,
                data TEXT NOT NULL,
                data_bin BYTEA,
                expires_at BIGINT NOT NULL
            )
            "#,
        )
        .execute(&self.pool)
        .await?;

        sqlx::query("CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions (expires_at)")
            .execute(&self.pool)
            .await?;

        Ok(())
    }

    /// Re-seal, in the current form and under the current key, every session
    /// that is not at rest there yet: one an earlier release sealed, or one
    /// sealed under the previous key. For an upgrade or a key rotation,
    /// where a load re-seals only the rows it meets.
    ///
    /// The rows are read a page at a time and each is written on the
    /// condition that it still holds what was read, so the sweep can run
    /// beside serving nodes, never overwrites a save and keeps every expiry.
    /// It can be stopped at any row and run again: a row already moved is
    /// left alone. An expired session is passed over. A row that cannot be
    /// read is named in a warning, counted as
    /// [`refused`](RowResealReport::refused) and left as it is, and so is
    /// one whose id is no session key, counted as
    /// [`skipped`](RowResealReport::skipped). A plaintext store seals nothing
    /// and reports zeroes.
    ///
    /// # Errors
    ///
    /// [`SqlStoreError::Db`] when the database refuses a read or a write. What was moved before it stays moved.
    pub async fn reseal_earlier_rows(&self) -> Result<RowResealReport, SqlStoreError> {
        reseal_all_rows(self, &self.codec, || self.clock.now().unix_seconds()).await
    }

    /// Re-seal in the current form, under the current key, a row the codec
    /// marked for a re-seal: one whose blob only the previous key opened. See
    /// [`reseal_read_row`].
    async fn reseal(&self, key: &SessionKey, data: &SessionData, old: &[u8], now: i64) {
        reseal_read_row(self, &self.codec, key, data, old, now).await;
    }

    /// Delete all sessions whose `expires_at` is now or in the past: the
    /// instant from which `load` no longer returns them.
    pub async fn cleanup_expired(&self) -> Result<u64, sqlx::Error> {
        let now = self.clock.now().unix_seconds();
        // The expiry is checked against each row as committed, so a row a
        // save brought back to life meanwhile is kept. CockroachDB may order
        // the cleanup first instead and refuse the save, which then runs
        // again and writes the row anew. One statement: a refused run has
        // removed nothing.
        let result = execute_postgres(&self.pool, || {
            sqlx::query("DELETE FROM sessions WHERE expires_at <= $1").bind(now)
        })
        .await?;
        Ok(result.rows_affected())
    }

    /// [`rotate`](Self::rotate) until the server does not refuse it as a
    /// serialization failure, [`POSTGRES_ATTEMPTS`] runs at most: a refused
    /// transaction has written nothing, so it runs again from its start.
    /// Each run's transaction begins with `begin`.
    async fn rotate_retried(
        &self,
        r: &Rotation<'_>,
        begin: &'static str,
    ) -> Result<CycleOutcome, sqlx::Error> {
        retry_serialization_failures(POSTGRES_ATTEMPTS, move || self.rotate(r, begin)).await
    }

    /// One run of [`cycle`](SessionStore::cycle)'s transaction, for a ttl
    /// that is not zero, begun with `begin`.
    ///
    /// `cycle` begins it at READ COMMITTED whatever the server, role or
    /// database defaults to, the level its first statement is written for:
    /// a delete or update that waited on a logout's delete of the old row
    /// finds no live row once the logout commits, and the rotation is
    /// refused, where REPEATABLE READ and SERIALIZABLE would refuse the
    /// statement as a serialization failure. CockroachDB runs it at
    /// SERIALIZABLE on a cluster that has READ COMMITTED switched off, and
    /// may refuse it there, at a statement or at the commit;
    /// [`rotate_retried`](Self::rotate_retried) then runs it again. The live
    /// tests begin it at SERIALIZABLE to run it as such a cluster does.
    async fn rotate(
        &self,
        r: &Rotation<'_>,
        begin: &'static str,
    ) -> Result<CycleOutcome, sqlx::Error> {
        let mut tx = self.pool.begin_with(begin).await?;

        // The delete of the old row comes first and decides whether the
        // rotation may proceed: it takes the row lock, so a logout that
        // deleted the row first leaves nothing to remove here, and a logout
        // that arrives later waits for this transaction. With `require_old`
        // a delete that removed no live row rolls the transaction back (by
        // dropping it) instead of writing the authenticated data under the
        // new key.
        if r.old == r.new {
            if r.require_old {
                let replaced = sqlx::query(
                    "UPDATE sessions SET data = '', data_bin = $1, expires_at = $2 \
                     WHERE id = $3 AND expires_at > $4",
                )
                .bind(r.sealed)
                .bind(r.expires_at)
                .bind(r.new)
                .bind(r.now)
                .execute(&mut *tx)
                .await?;
                if replaced.rows_affected() == 0 {
                    return Ok(CycleOutcome::SessionGone);
                }
                tx.commit().await?;
                return Ok(CycleOutcome::Rotated);
            }
        } else {
            let removed = sqlx::query("DELETE FROM sessions WHERE id = $1 AND expires_at > $2")
                .bind(r.old)
                .bind(r.now)
                .execute(&mut *tx)
                .await?;
            if r.require_old && removed.rows_affected() == 0 {
                return Ok(CycleOutcome::SessionGone);
            }
            if removed.rows_affected() == 0 {
                // An expired remnant of the old key is removed too.
                sqlx::query("DELETE FROM sessions WHERE id = $1")
                    .bind(r.old)
                    .execute(&mut *tx)
                    .await?;
            }
        }

        sqlx::query(UPSERT)
            .bind(r.new)
            .bind(r.sealed)
            .bind(r.expires_at)
            .execute(&mut *tx)
            .await?;

        tx.commit().await?;
        Ok(CycleOutcome::Rotated)
    }

    /// Spawn a background task that calls [`cleanup_expired`](Self::cleanup_expired) on a fixed interval.
    ///
    /// SQL stores accumulate expired session rows forever unless something
    /// removes them. Production deployments **must** either call this
    /// helper once at startup, run an external scheduled job (e.g. `pg_cron`
    /// on the database side), or accept unbounded table growth. Dropping
    /// the returned [`tokio::task::JoinHandle`] leaves the loop running;
    /// keep it so the shutdown path can call `abort`. Which rows expire is
    /// decided by the injected [`Clock`]; the pacing of the sweeps is the
    /// Tokio timer's.
    ///
    /// # Panics
    ///
    /// When `interval` is zero: the value is refused here, at startup, by name.
    ///
    /// Errors from `cleanup_expired` are logged at `warn` and swallowed;
    /// the loop keeps running so a single transient DB blip does not
    /// silently halt cleanup forever.
    ///
    /// ```rust,no_run
    /// # use axess_core::{PostgresSessionStore, session::SessionCrypto};
    /// # async fn start(pool: sqlx::PgPool, crypto: SessionCrypto) -> Result<(), Box<dyn std::error::Error>> {
    /// let store = PostgresSessionStore::new(pool, crypto);
    /// store.init_schema().await?;
    /// let cleanup = store.spawn_cleanup_task(std::time::Duration::from_secs(3600));
    /// // ... serve, and at shutdown:
    /// cleanup.abort();
    /// # Ok(())
    /// # }
    /// ```
    pub fn spawn_cleanup_task(&self, interval: Duration) -> tokio::task::JoinHandle<()> {
        require_cleanup_interval("postgres", interval);
        let store = self.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            // A stall (a suspended host, a slow pass) makes ticks late; the
            // default Burst then fires every missed tick back to back. Delay
            // fires once and resumes the normal spacing.
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                log_cleanup_outcome("postgres", store.cleanup_expired().await);
            }
        })
    }
}

/// What a rotation writes: the rows by their key's text, the new row's
/// sealed blob and expiry, the instant a row is live against, and whether
/// the old row must be live.
struct Rotation<'a> {
    old: &'a str,
    new: &'a str,
    sealed: &'a [u8],
    expires_at: i64,
    now: i64,
    require_old: bool,
}

/// The row under a key, whether or not one is there: key, sealed blob, expiry.
const UPSERT: &str = "INSERT INTO sessions (id, data, data_bin, expires_at) VALUES ($1, '', $2, $3) \
     ON CONFLICT (id) DO UPDATE SET data = '', data_bin = EXCLUDED.data_bin, \
     expires_at = EXCLUDED.expires_at";

impl SessionStore for PostgresSessionStore {
    /// The limit set with [`with_max_payload`](Self::with_max_payload).
    fn max_row_bytes(&self) -> Option<usize> {
        Some(self.max_payload_bytes)
    }

    /// SQL rows hold the session as one sealed blob with no user column, so
    /// they cannot be listed by user.
    async fn find_sessions_for_user(
        &self,
        _: &crate::authn::ids::UserId,
        _: usize,
    ) -> Result<Vec<(SessionKey, SessionData)>, Self::Error> {
        Err(SqlStoreError::Unsupported("find_sessions_for_user"))
    }

    type Error = SqlStoreError;

    fn is_unreadable_row(error: &Self::Error) -> bool {
        error.is_of_one_row()
    }

    async fn load(&self, key: &SessionKey) -> Result<Option<SessionData>, Self::Error> {
        let key_text = key.to_string();
        let now = self.clock.now().unix_seconds();

        // A lone read, which PostgreSQL may refuse at SERIALIZABLE: it runs
        // again as it is.
        let row = retry_serialization_failures(POSTGRES_ATTEMPTS, || {
            sqlx::query_as::<_, (Option<Vec<u8>>,)>(
                "SELECT data_bin FROM sessions WHERE id = $1 AND expires_at > $2",
            )
            .bind(&key_text)
            .bind(now)
            .fetch_optional(&self.pool)
        })
        .await?;

        match row {
            Some((binary,)) => {
                let blob = SessionCodec::binary_column(binary)?;
                let Decoded { data, reseal } = self.codec.decode_bytes_checked(key, &blob)?;
                if reseal {
                    self.reseal(key, &data, &blob, now).await;
                }
                Ok(Some(data))
            }
            None => Ok(None),
        }
    }

    async fn save(
        &self,
        key: &SessionKey,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<(), Self::Error> {
        if ttl.is_zero() {
            // Already expired: nothing may be stored, and a previous row under
            // this key must not outlive the expiry it was just given.
            return SessionStore::delete(self, key).await;
        }
        let key_text = key.to_string();
        let encoded = self
            .codec
            .encode_bytes_within(key, data, self.max_payload_bytes)?;
        let exp = expires_at(&*self.clock, ttl);

        // An upsert by key: at READ COMMITTED it lands over whatever a
        // concurrent write left in the row, as the last save wins.
        execute_postgres(&self.pool, || {
            sqlx::query(UPSERT).bind(&key_text).bind(&encoded).bind(exp)
        })
        .await?;

        Ok(())
    }

    async fn delete(&self, key: &SessionKey) -> Result<(), Self::Error> {
        let key_text = key.to_string();
        // By key: at READ COMMITTED it removes what a concurrent write left,
        // and finds nothing behind a concurrent delete.
        execute_postgres(&self.pool, || {
            sqlx::query("DELETE FROM sessions WHERE id = $1").bind(&key_text)
        })
        .await?;
        Ok(())
    }

    async fn update(
        &self,
        key: &SessionKey,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<bool, Self::Error> {
        if ttl.is_zero() {
            // Already expired: nothing may stay stored under this key, and
            // the session is reported as not kept.
            SessionStore::delete(self, key).await?;
            return Ok(false);
        }
        let key_text = key.to_string();
        let encoded = self
            .codec
            .encode_bytes_within(key, data, self.max_payload_bytes)?;
        let exp = expires_at(&*self.clock, ttl);
        let now = self.clock.now().unix_seconds();

        // A live row only, checked against the row as committed: a logout
        // that landed meanwhile leaves nothing to update.
        let result = execute_postgres(&self.pool, || {
            sqlx::query(
                "UPDATE sessions SET data = '', data_bin = $1, expires_at = $2 \
                 WHERE id = $3 AND expires_at > $4",
            )
            .bind(&encoded)
            .bind(exp)
            .bind(&key_text)
            .bind(now)
        })
        .await?;

        Ok(result.rows_affected() > 0)
    }

    async fn update_if_revision(
        &self,
        key: &SessionKey,
        expected_revision: u64,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<ConditionalUpdate, Self::Error> {
        cas_by_revision(self, key, expected_revision, data, ttl).await
    }

    async fn cycle(
        &self,
        old: &SessionKey,
        new: &SessionKey,
        data: &SessionData,
        ttl: Duration,
        require_old: bool,
    ) -> Result<CycleOutcome, Self::Error> {
        let old_text = old.to_string();
        let new_text = new.to_string();
        if ttl.is_zero() {
            // Already expired: the rotated session is stored nowhere, so both
            // rows go and the session is reported gone, never as rotated.
            // By key, whatever a concurrent write left in either row.
            execute_postgres(&self.pool, || {
                sqlx::query("DELETE FROM sessions WHERE id IN ($1, $2)")
                    .bind(&old_text)
                    .bind(&new_text)
            })
            .await?;
            return Ok(CycleOutcome::SessionGone);
        }
        let encoded = self
            .codec
            .encode_bytes_within(new, data, self.max_payload_bytes)?;
        let rotation = Rotation {
            old: &old_text,
            new: &new_text,
            sealed: &encoded,
            expires_at: expires_at(&*self.clock, ttl),
            now: self.clock.now().unix_seconds(),
            require_old,
        };
        // READ COMMITTED, the level the rotation's statements are written
        // for; see `rotate`.
        Ok(self.rotate_retried(&rotation, READ_COMMITTED).await?)
    }

    async fn cycle_if_revision(
        &self,
        old: &SessionKey,
        new: &SessionKey,
        data: &SessionData,
        ttl: Duration,
        require_old: bool,
        expected_revision: u64,
    ) -> Result<CycleOutcome, Self::Error> {
        cycle_by_revision(self, old, new, data, ttl, require_old, expected_revision).await
    }

    async fn prune_expired(&self) -> Result<u64, Self::Error> {
        // Trait surface over the existing inherent
        // `cleanup_expired`; applications that hold a `dyn SessionStore`
        // can now drive the sweep without downcasting.
        Ok(self.cleanup_expired().await?)
    }
}

/// The SQL store compares the stored columns: a write names the bytes it
/// read, the only thing a statement can match on.
impl CasRow for PostgresSessionStore {
    type Seen = Vec<u8>;
    type Error = SqlStoreError;

    async fn read(&self, key: &SessionKey) -> Result<Option<(u64, Self::Seen)>, Self::Error> {
        let (key_text, now) = (key.to_string(), self.clock.now().unix_seconds());
        // A lone read, run again as it is when refused (see `load`).
        let row = retry_serialization_failures(POSTGRES_ATTEMPTS, || {
            sqlx::query_as::<_, (Option<Vec<u8>>,)>(
                "SELECT data_bin FROM sessions WHERE id = $1 AND expires_at > $2",
            )
            .bind(&key_text)
            .bind(now)
            .fetch_optional(&self.pool)
        })
        .await?;
        let Some((binary,)) = row else {
            return Ok(None);
        };
        let blob = SessionCodec::binary_column(binary)?;
        let stored = self.codec.decode_bytes_checked(key, &blob)?.data;
        Ok(Some((stored.revision, blob)))
    }

    async fn delete_if(
        &self,
        key: &SessionKey,
        blob: &Self::Seen,
    ) -> Result<CasWrite, Self::Error> {
        let key_text = key.to_string();
        // On the condition that the row holds the bytes read: at READ
        // COMMITTED a write that landed meanwhile makes it a miss, which the
        // caller answers by reading the row again.
        let removed = execute_postgres(&self.pool, || {
            sqlx::query("DELETE FROM sessions WHERE id = $1 AND data_bin = $2")
                .bind(&key_text)
                .bind(blob)
        })
        .await?;
        Ok(if removed.rows_affected() > 0 {
            CasWrite::Done
        } else {
            CasWrite::Missed
        })
    }

    async fn replace_if(
        &self,
        key: &SessionKey,
        blob: &Self::Seen,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<CasWrite, Self::Error> {
        // Sealed once the row is known to be live: a session that is gone or
        // moved on costs no seal.
        let encoded = self
            .codec
            .encode_bytes_within(key, data, self.max_payload_bytes)?;
        let (exp, key_text) = (expires_at(&*self.clock, ttl), key.to_string());
        let now = self.clock.now().unix_seconds();
        // On the condition that the row holds the bytes read, as in
        // `delete_if`.
        let replaced = execute_postgres(&self.pool, || {
            sqlx::query(
                "UPDATE sessions SET data = '', data_bin = $1, expires_at = $2 \
                 WHERE id = $3 AND expires_at > $4 AND data_bin = $5",
            )
            .bind(&encoded)
            .bind(exp)
            .bind(&key_text)
            .bind(now)
            .bind(blob)
        })
        .await?;
        Ok(if replaced.rows_affected() > 0 {
            CasWrite::Done
        } else {
            CasWrite::Missed
        })
    }

    /// One transaction, so a new row that cannot be written leaves the old
    /// one; at READ COMMITTED, as in `delete_if`.
    async fn move_if(
        &self,
        old: &SessionKey,
        blob: &Self::Seen,
        new: &SessionKey,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<CasWrite, Self::Error> {
        let encoded = self
            .codec
            .encode_bytes_within(new, data, self.max_payload_bytes)?;
        let (old, new) = (old.to_string(), new.to_string());
        let exp = expires_at(&*self.clock, ttl);
        let moved: Result<CasWrite, sqlx::Error> =
            retry_serialization_failures(POSTGRES_ATTEMPTS, || async {
                let mut tx = self.pool.begin_with(READ_COMMITTED).await?;
                let removed = sqlx::query("DELETE FROM sessions WHERE id = $1 AND data_bin = $2")
                    .bind(&old)
                    .bind(blob)
                    .execute(&mut *tx)
                    .await?;
                if removed.rows_affected() == 0 {
                    return Ok(CasWrite::Missed);
                }
                sqlx::query(UPSERT)
                    .bind(&new)
                    .bind(&encoded)
                    .bind(exp)
                    .execute(&mut *tx)
                    .await?;
                tx.commit().await?;
                Ok(CasWrite::Done)
            })
            .await;
        Ok(moved?)
    }
}

// ── HealthCheck ──────────────────────────────────────────────────────────────

use crate::health::{HealthCheck, HealthStatus};
use crate::session::storage::sql_helpers::sql_health_probe;

impl HealthCheck for PostgresSessionStore {
    fn check(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = HealthStatus> + Send + '_>> {
        Box::pin(sql_health_probe(
            "postgres",
            sqlx::query("SELECT 1").execute(&self.pool),
        ))
    }
}

// ── Store<SessionKey, SessionData> ────────────────────────────────────────────
//
// surface; see the same impl on `SqliteSessionStore` for the
// rationale. Identical body shape (forwards to `SessionStore`).

impl crate::store::Store<SessionKey, SessionData> for PostgresSessionStore {
    type Error = SqlStoreError;

    fn get(
        &self,
        key: &SessionKey,
    ) -> impl std::future::Future<Output = Result<Option<SessionData>, Self::Error>> + Send {
        <Self as SessionStore>::load(self, key)
    }

    fn put(
        &self,
        key: &SessionKey,
        value: &SessionData,
        ttl: Duration,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send {
        <Self as SessionStore>::save(self, key, value, ttl)
    }

    fn delete(
        &self,
        key: &SessionKey,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send {
        <Self as SessionStore>::delete(self, key)
    }

    fn prune_expired(&self) -> impl std::future::Future<Output = Result<u64, Self::Error>> + Send {
        <Self as SessionStore>::prune_expired(self)
    }
}

#[cfg(test)]
mod live_tests;

#[cfg(test)]
mod isolation_tests;

#[cfg(test)]
mod postgres_tests {
    //! Pin every `<impl SessionStore for PostgresSessionStore>` body
    //! against `Ok(...)` body-replacement mutations without requiring a live
    //! Postgres. Strategy: a `PgPool` created via `connect_lazy` against a
    //! port that refuses connections produces a deterministic `sqlx::Error`
    //! on the first DB round-trip. Real impl: returns `Err`. Mutated impl:
    //! returns `Ok(...)`. The two are distinguishable, so the mutation is
    //! caught.
    use super::*;
    use crate::session::data::SessionData;
    use crate::session::id::SessionId;
    use axess_testing::mock_tracing::TracingCapture;
    use sqlx::postgres::PgPoolOptions;

    fn unreachable_pool() -> PgPool {
        // 127.0.0.1:1; port 1 is reserved IANA and never opened by
        // local services. `connect_lazy_with` does not initiate a
        // connection, so this constructor itself never blocks; the
        // first query will fail with ECONNREFUSED in well under the
        // 200 ms acquire timeout.
        PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(Duration::from_millis(200))
            .connect_lazy("postgres://user:pass@127.0.0.1:1/nodb")
            .expect("connect_lazy must parse a valid URL")
    }

    /// An encrypted store: only `plaintext_constructor_emits_warning` calls
    /// `plaintext_insecure`, so no other test hits that warning's callsite while the
    /// capture is installed.
    fn store() -> PostgresSessionStore {
        let key = std::array::from_fn(|i| u8::try_from(i).unwrap_or(0) + 1);
        PostgresSessionStore::new(
            unreachable_pool(),
            crate::session::crypto::SessionCrypto::new(key),
        )
    }

    fn sample_key() -> SessionKey {
        SessionKey::of(&SessionId::new(&axess_rng::SystemRng))
    }

    #[tokio::test]
    async fn plaintext_constructor_emits_warning() {
        // Pins `plaintext_insecure` against `-> Default::default()` (unviable; no
        // `Default` impl exists) AND the inline `tracing::warn!`
        // diagnostic against accidental removal during refactors.
        let capture = TracingCapture::install();
        drop(PostgresSessionStore::plaintext_insecure(unreachable_pool()));
        assert!(
            capture.contains_at_level(tracing::Level::WARN, "without encryption"),
            "plaintext_insecure() must warn operators; captured events: {:#?}",
            capture.events()
        );
    }

    #[tokio::test]
    async fn load_propagates_connection_error_not_ok_none() {
        // Pins the body against `Ok(None)` and
        // `Ok(Some(Default::default()))` mutations.
        let result = store().load(&sample_key()).await;
        assert!(
            result.is_err(),
            "load must propagate sqlx error from an unreachable pool, \
             not silently return an Ok variant"
        );
    }

    #[tokio::test]
    async fn save_propagates_connection_error_not_ok_unit() {
        // Pins the body against `Ok(())`.
        let result = store()
            .save(
                &sample_key(),
                &SessionData::default(),
                Duration::from_secs(60),
            )
            .await;
        assert!(
            result.is_err(),
            "save must propagate sqlx error, not Ok(())"
        );
    }

    #[tokio::test]
    async fn delete_propagates_connection_error_not_ok_unit() {
        // Pins the body against `Ok(())`.
        let result = store().delete(&sample_key()).await;
        assert!(
            result.is_err(),
            "delete must propagate sqlx error, not Ok(())"
        );
    }

    #[tokio::test]
    async fn cycle_propagates_connection_error_not_ok_unit() {
        // Pins the body against `Ok(())`. Even though `cycle` opens
        // a transaction with two statements, the *begin* fails first
        // against an unreachable pool; so we observe Err from the very
        // first await.
        let result = store()
            .cycle(
                &sample_key(),
                &sample_key(),
                &SessionData::default(),
                Duration::from_secs(60),
                true,
            )
            .await;
        assert!(
            result.is_err(),
            "cycle must propagate sqlx error, not Ok(())"
        );
    }

    #[tokio::test]
    async fn prune_expired_propagates_connection_error_not_ok_count() {
        // Pins the body against `Ok(0)` and `Ok(1)`. `prune_expired`
        // is a thin wrapper around `cleanup_expired`, which is itself
        // covered below; this test specifically guards the trait surface.
        let result = store().prune_expired().await;
        assert!(
            result.is_err(),
            "prune_expired must propagate sqlx error, not an Ok(u64) count"
        );
    }

    #[tokio::test]
    async fn cleanup_expired_propagates_connection_error_not_ok_count() {
        // Pins the body against `Ok(0)` and `Ok(1)` mutations on
        // the inherent `cleanup_expired` method.
        let result = store().cleanup_expired().await;
        assert!(
            result.is_err(),
            "cleanup_expired must propagate sqlx error, not an Ok(u64) count"
        );
    }

    #[tokio::test]
    async fn init_schema_propagates_connection_error_not_ok_unit() {
        // Pins the body against `Ok(())`.
        let result = store().init_schema().await;
        assert!(
            result.is_err(),
            "init_schema must propagate sqlx error, not Ok(())"
        );
    }

    #[tokio::test]
    async fn health_check_returns_unhealthy_on_unreachable_pool() {
        // Pins the body against `Pin::new(...)`-style mutations
        // that would degrade the response to a default future. The
        // original yields a real `HealthStatus::Unhealthy(_)` against
        // an unreachable pool.
        let status = store().check().await;
        assert!(
            matches!(status, HealthStatus::Unhealthy(_)),
            "check() must report Unhealthy against unreachable pool, got {status:?}"
        );
    }
}

#[cfg(test)]
mod reseal_tests;
