//! MySQL- and MariaDB-backed session store using sqlx.
//!
//! # Schema
//!
//! ```sql
//! CREATE TABLE IF NOT EXISTS sessions (
//!   id VARCHAR(64) PRIMARY KEY,   -- the session's key, 64 hex characters
//!   data MEDIUMTEXT NOT NULL,
//!   data_bin LONGBLOB,
//!   expires_at BIGINT NOT NULL,
//!   INDEX idx_sessions_expires_at (expires_at)
//! );
//! ```
//!
//! `id` holds the session's key: the 64 lowercase hexadecimal characters of
//! its [`SessionKey`], a SHA-256 digest of the
//! session id. The id itself, the value a cookie carries, is in no column,
//! so a read of this table yields nothing a cookie could carry.
//!
//! The key fills the column exactly. MySQL compares the column under its
//! default collation, which folds case and ignores trailing spaces; that
//! cannot make two keys one, because the store binds only the text a
//! `SessionKey` prints (lowercase, 64 characters, no space) and nothing
//! else parses as a key.
//!
//! The schema mirrors the Postgres backend (a binary `data_bin`, the
//! unused text `data`, BIGINT Unix-epoch-seconds expiry) so the same codec
//! output round-trips identically across SQL backends. Only the DDL
//! dialect, placeholder syntax (`?` vs `$N`), and UPSERT idiom differ.
//!
//! `data_bin` holds the session as raw bytes (MessagePack, sealed with
//! AES-256-GCM when encryption is on), and is the only column a load reads.
//! `data` is the text column earlier releases kept the session in, and is
//! unused: every write stores an empty string there, so it can stay
//! `NOT NULL` and a table an earlier release created needs no change to it.
//! A row whose `data_bin` is NULL is refused as undecodable, whatever its
//! `data` holds: sessions stored by an earlier release are not carried
//! over. A table created with `data TEXT` needs no change either:
//! the column holds nothing.
//!
//! # Upgrading an existing deployment
//!
//! `CREATE TABLE IF NOT EXISTS` leaves an existing table as it is, so a
//! deployment created before the binary column existed must run, once,
//! before the new code serves a request (a load selects `data_bin`):
//!
//! ```sql
//! ALTER TABLE sessions ADD COLUMN data_bin LONGBLOB NULL;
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
//! DELETE FROM sessions WHERE CHAR_LENGTH(id) <> 64;
//! ```

use crate::session::storage::row_reseal::RowResealReport;
use crate::session::storage::session_codec::{
    DEFAULT_MAX_PAYLOAD_BYTES, Decoded, SessionCodec, SqlStoreError, expires_at,
};
use crate::session::storage::sql_helpers::reseal::{reseal_all_rows, reseal_read_row};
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
use sqlx::MySqlPool;
use std::sync::Arc;
use std::time::Duration;

mod reseal;
mod rotation;

use rotation::Rotation;

/// The `sessions` table. `data` is unused and written empty; it stays
/// `MEDIUMTEXT`, as earlier releases created it: see the module docs.
///
/// `id` is exactly as wide as a session's key. The column's default
/// collation folds case and ignores trailing spaces, so two texts that
/// differ only in those would be one row; no two keys do, because the bound
/// text is always the one `SessionKey` prints (64 lowercase hexadecimal
/// characters) and the strict reader refuses any other text.
const SESSIONS_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS sessions (
    id VARCHAR(64) PRIMARY KEY,
    data MEDIUMTEXT NOT NULL,
    data_bin LONGBLOB,
    expires_at BIGINT NOT NULL,
    INDEX idx_sessions_expires_at (expires_at)
)
"#;

/// [`SqlStoreError`] under the name of this store.
pub type MysqlStoreError = SqlStoreError;

/// MySQL/MariaDB session store with AES-256-GCM encryption at rest.
///
/// Wrap an existing [`MySqlPool`] and call [`init_schema`](Self::init_schema)
/// once at startup. **Production deployments must also schedule
/// cleanup** of expired session rows: either by calling
/// [`spawn_cleanup_task`](Self::spawn_cleanup_task) at startup, configuring
/// the MySQL event scheduler with an equivalent DELETE statement, or
/// running an external job that invokes [`cleanup_expired`](Self::cleanup_expired).
///
/// # Encryption
///
/// The primary constructor [`new`](MysqlSessionStore::new) requires a
/// [`SessionCrypto`](crate::session::crypto::SessionCrypto) key: session
/// data is encrypted before storage and decrypted on load. For local
/// development or testing where encryption is not needed, use
/// [`plaintext_insecure`](MysqlSessionStore::plaintext_insecure) instead.
///
/// ```rust,no_run
/// use axess_core::MysqlSessionStore;
/// use axess_core::session::SessionCrypto;
///
/// # async fn start(pool: sqlx::MySqlPool, key: [u8; 32]) -> Result<(), Box<dyn std::error::Error>> {
/// let store = MysqlSessionStore::new(pool, SessionCrypto::new(key));
/// store.init_schema().await?;
/// let cleanup = store.spawn_cleanup_task(std::time::Duration::from_secs(3600));
/// // ... serve, and at shutdown:
/// cleanup.abort();
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct MysqlSessionStore {
    pool: MySqlPool,
    codec: SessionCodec,
    clock: Arc<dyn Clock>,
    /// Largest encoded payload a write accepts, in bytes.
    max_payload_bytes: usize,
}

impl MysqlSessionStore {
    /// Create an **encrypted** store (recommended for production).
    pub fn new(pool: MySqlPool, crypto: crate::session::crypto::SessionCrypto) -> Self {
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
    pub fn plaintext_insecure(pool: MySqlPool) -> Self {
        tracing::warn!(
            "MysqlSessionStore created without encryption; \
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
    /// Idempotent: safe to call on every startup. It is one statement, so
    /// no crash stops it between statements.
    ///
    /// MySQL's `CREATE INDEX` is not idempotent (no `IF NOT EXISTS`
    /// for indexes before MariaDB 10.5.4 / MySQL 8.0.29), so the
    /// index is declared inline in the CREATE TABLE statement instead.
    pub async fn init_schema(&self) -> Result<(), sqlx::Error> {
        sqlx::query(SESSIONS_DDL).execute(&self.pool).await?;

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
        let result = sqlx::query("DELETE FROM sessions WHERE expires_at <= ?")
            .bind(now)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected())
    }

    /// Spawn a background task that calls [`cleanup_expired`](Self::cleanup_expired)
    /// on a fixed interval. See the Postgres backend doc for the rationale
    /// (same shape, same lifetime requirements).
    ///
    /// # Panics
    ///
    /// When `interval` is zero: the value is refused here, at startup, by name.
    pub fn spawn_cleanup_task(&self, interval: Duration) -> tokio::task::JoinHandle<()> {
        require_cleanup_interval("mysql", interval);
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
                log_cleanup_outcome("mysql", store.cleanup_expired().await);
            }
        })
    }
}

/// The row under a key, whether or not one is there: key, sealed blob, expiry.
const UPSERT: &str = "INSERT INTO sessions (id, data, data_bin, expires_at) VALUES (?, '', ?, ?) \
     ON DUPLICATE KEY UPDATE data = '', data_bin = VALUES(data_bin), \
     expires_at = VALUES(expires_at)";

impl SessionStore for MysqlSessionStore {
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

        let row: Option<(Option<Vec<u8>>,)> =
            sqlx::query_as("SELECT data_bin FROM sessions WHERE id = ? AND expires_at > ?")
                .bind(&key_text)
                .bind(now)
                .fetch_optional(&self.pool)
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

        // MySQL UPSERT; `ON DUPLICATE KEY UPDATE` updates the existing
        // row when the primary key collides. `VALUES(col)` references
        // the value the INSERT attempted to write; deprecated in
        // MySQL 8.0.20 in favour of `... AS new ON DUPLICATE KEY UPDATE
        // col = new.col`, but `VALUES(col)` still works and is
        // compatible with MariaDB through 10.x.
        sqlx::query(UPSERT)
            .bind(&key_text)
            .bind(&encoded)
            .bind(exp)
            .execute(&self.pool)
            .await?;

        Ok(())
    }

    async fn delete(&self, key: &SessionKey) -> Result<(), Self::Error> {
        let key_text = key.to_string();
        sqlx::query("DELETE FROM sessions WHERE id = ?")
            .bind(&key_text)
            .execute(&self.pool)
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

        let result = sqlx::query(
            "UPDATE sessions SET data = '', data_bin = ?, expires_at = ? \
             WHERE id = ? AND expires_at > ?",
        )
        .bind(&encoded)
        .bind(exp)
        .bind(&key_text)
        .bind(now)
        .execute(&self.pool)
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
            sqlx::query("DELETE FROM sessions WHERE id IN (?, ?)")
                .bind(&old_text)
                .bind(&new_text)
                .execute(&self.pool)
                .await?;
            return Ok(CycleOutcome::SessionGone);
        }
        let encoded = self
            .codec
            .encode_bytes_within(new, data, self.max_payload_bytes)?;
        let exp = expires_at(&*self.clock, ttl);
        let now = self.clock.now().unix_seconds();

        let rotation = Rotation {
            old: &old_text,
            new: &new_text,
            sealed: &encoded,
            expires_at: exp,
            now,
            require_old,
        };
        Ok(self.rotate_retried(&rotation).await?)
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
        Ok(self.cleanup_expired().await?)
    }
}

/// The SQL store compares the stored columns: a write names the bytes it
/// read, the only thing a statement can match on.
impl CasRow for MysqlSessionStore {
    type Seen = Vec<u8>;
    type Error = SqlStoreError;

    async fn read(&self, key: &SessionKey) -> Result<Option<(u64, Self::Seen)>, Self::Error> {
        let row: Option<(Option<Vec<u8>>,)> =
            sqlx::query_as("SELECT data_bin FROM sessions WHERE id = ? AND expires_at > ?")
                .bind(key.to_string())
                .bind(self.clock.now().unix_seconds())
                .fetch_optional(&self.pool)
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
        let removed = sqlx::query("DELETE FROM sessions WHERE id = ? AND data_bin = ?")
            .bind(key.to_string())
            .bind(blob)
            .execute(&self.pool)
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
        let replaced = sqlx::query(
            "UPDATE sessions SET data = '', data_bin = ?, expires_at = ? \
             WHERE id = ? AND expires_at > ? AND data_bin = ?",
        )
        .bind(&encoded)
        .bind(expires_at(&*self.clock, ttl))
        .bind(key.to_string())
        .bind(self.clock.now().unix_seconds())
        .bind(blob)
        .execute(&self.pool)
        .await?;
        Ok(if replaced.rows_affected() > 0 {
            CasWrite::Done
        } else {
            CasWrite::Missed
        })
    }

    /// One transaction, so a new row that cannot be written leaves the old
    /// one. It runs again when the server refuses it as a deadlock, as
    /// [`rotate_retried`](Self::rotate_retried) does.
    async fn move_if(
        &self,
        old: &SessionKey,
        blob: &Self::Seen,
        new: &SessionKey,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<CasWrite, Self::Error> {
        // Sealed once, whatever the number of runs.
        let encoded = self
            .codec
            .encode_bytes_within(new, data, self.max_payload_bytes)?;
        let (old, new) = (old.to_string(), new.to_string());
        let exp = expires_at(&*self.clock, ttl);
        Ok(self
            .move_retried((&old, blob), (&new, &encoded, exp))
            .await?)
    }
}

// ── HealthCheck ──────────────────────────────────────────────────────────────

use crate::health::{HealthCheck, HealthStatus};
use crate::session::storage::sql_helpers::sql_health_probe;

impl HealthCheck for MysqlSessionStore {
    fn check(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = HealthStatus> + Send + '_>> {
        Box::pin(sql_health_probe(
            "mysql",
            sqlx::query("SELECT 1").execute(&self.pool),
        ))
    }
}

// ── Store<SessionKey, SessionData> ────────────────────────────────────────────
//
// surface; see the same impl on `SqliteSessionStore` /
// `PostgresSessionStore` for rationale. Identical body shape.

impl crate::store::Store<SessionKey, SessionData> for MysqlSessionStore {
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
mod schema_tests;

#[cfg(test)]
mod live_tests;

#[cfg(test)]
mod deadlock_tests;

#[cfg(test)]
mod mysql_tests {
    //! Pin every `<impl SessionStore for MysqlSessionStore>` body
    //! against `Ok(...)` body-replacement mutations without requiring a
    //! live MySQL/MariaDB. Strategy mirrors the Postgres backend: a
    //! `MySqlPool` created via `connect_lazy` against a port that
    //! refuses connections produces a deterministic `sqlx::Error` on the
    //! first DB round-trip. Real impl: returns `Err`. Mutated impl:
    //! returns `Ok(...)`. The two are distinguishable.
    use super::*;
    use crate::session::data::SessionData;
    use crate::session::id::SessionId;
    use axess_testing::mock_tracing::TracingCapture;
    use sqlx::mysql::MySqlPoolOptions;

    fn unreachable_pool() -> MySqlPool {
        // 127.0.0.1:1; port 1 is reserved IANA and never opened by
        // local services. `connect_lazy` does not initiate a
        // connection, so this constructor itself never blocks; the
        // first query will fail with ECONNREFUSED in well under the
        // 200 ms acquire timeout.
        MySqlPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(Duration::from_millis(200))
            .connect_lazy("mysql://user:pass@127.0.0.1:1/nodb")
            .expect("connect_lazy must parse a valid URL")
    }

    /// An encrypted store: only `plaintext_constructor_emits_warning` calls
    /// `plaintext_insecure`, so no other test hits that warning's callsite while the
    /// capture is installed.
    fn store() -> MysqlSessionStore {
        let key = std::array::from_fn(|i| u8::try_from(i).unwrap_or(0) + 1);
        MysqlSessionStore::new(
            unreachable_pool(),
            crate::session::crypto::SessionCrypto::new(key),
        )
    }

    fn sample_key() -> SessionKey {
        SessionKey::of(&SessionId::new(&axess_rng::SystemRng))
    }

    #[tokio::test]
    async fn plaintext_constructor_emits_warning() {
        let capture = TracingCapture::install();
        drop(MysqlSessionStore::plaintext_insecure(unreachable_pool()));
        assert!(
            capture.contains_at_level(tracing::Level::WARN, "without encryption"),
            "plaintext_insecure() must warn operators; captured events: {:#?}",
            capture.events()
        );
    }

    #[tokio::test]
    async fn load_propagates_connection_error_not_ok_none() {
        let result = store().load(&sample_key()).await;
        assert!(
            result.is_err(),
            "load must propagate sqlx error from an unreachable pool, \
             not silently return an Ok variant"
        );
    }

    #[tokio::test]
    async fn save_propagates_connection_error_not_ok_unit() {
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
        let result = store().delete(&sample_key()).await;
        assert!(
            result.is_err(),
            "delete must propagate sqlx error, not Ok(())"
        );
    }

    #[tokio::test]
    async fn cycle_propagates_connection_error_not_ok_unit() {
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
        let result = store().prune_expired().await;
        assert!(
            result.is_err(),
            "prune_expired must propagate sqlx error, not an Ok(u64) count"
        );
    }

    #[tokio::test]
    async fn cleanup_expired_propagates_connection_error_not_ok_count() {
        let result = store().cleanup_expired().await;
        assert!(
            result.is_err(),
            "cleanup_expired must propagate sqlx error, not an Ok(u64) count"
        );
    }

    #[tokio::test]
    async fn init_schema_propagates_connection_error_not_ok_unit() {
        let result = store().init_schema().await;
        assert!(
            result.is_err(),
            "init_schema must propagate sqlx error, not Ok(())"
        );
    }

    #[tokio::test]
    async fn health_check_returns_unhealthy_on_unreachable_pool() {
        let status = store().check().await;
        assert!(
            matches!(status, HealthStatus::Unhealthy(_)),
            "check() must report Unhealthy against unreachable pool, got {status:?}"
        );
    }
}

#[cfg(test)]
mod reseal_tests;
