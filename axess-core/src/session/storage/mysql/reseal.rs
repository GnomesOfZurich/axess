//! The statements the re-seal of MySQL session rows is built from.

use super::MysqlSessionStore;
use crate::session::id::SessionKey;
use crate::session::storage::sql_helpers::reseal::{PAGE, SealedRow, SealedSessions};
use crate::session::storage::sql_helpers::serialization::{
    MYSQL_ATTEMPTS, retry_serialization_failures,
};

impl SealedSessions for MysqlSessionStore {
    async fn page(&self, after: &str, now: i64) -> Result<Vec<SealedRow>, sqlx::Error> {
        sqlx::query_as(
            "SELECT id, data_bin FROM sessions WHERE id > ? AND expires_at > ? \
             ORDER BY id LIMIT ?",
        )
        .bind(after)
        .bind(now)
        .bind(PAGE)
        .fetch_all(&self.pool)
        .await
    }

    async fn swap(
        &self,
        key: &SessionKey,
        old: &[u8],
        new: &[u8],
        now: i64,
    ) -> Result<u64, sqlx::Error> {
        let key_text = key.to_string();
        // One statement, which has written nothing when the server gives it
        // up for a transaction it is in a deadlock with.
        let written = retry_serialization_failures(MYSQL_ATTEMPTS, || {
            sqlx::query(
                "UPDATE sessions SET data = '', data_bin = ? \
                 WHERE id = ? AND expires_at > ? AND data_bin = ?",
            )
            .bind(new)
            .bind(&key_text)
            .bind(now)
            .bind(old)
            .execute(&self.pool)
        });
        Ok(written.await?.rows_affected())
    }
}
