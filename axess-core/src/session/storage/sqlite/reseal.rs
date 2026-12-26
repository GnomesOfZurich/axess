//! The statements the re-seal of SQLite session rows is built from.

use super::SqliteSessionStore;
use crate::session::id::SessionKey;
use crate::session::storage::sql_helpers::reseal::{PAGE, SealedRow, SealedSessions};

impl SealedSessions for SqliteSessionStore {
    async fn page(&self, after: &str, now: i64) -> Result<Vec<SealedRow>, sqlx::Error> {
        sqlx::query_as(
            "SELECT id, data_bin FROM sessions WHERE id > ?1 AND expires_at > ?2 \
             ORDER BY id LIMIT ?3",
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
        Ok(sqlx::query(
            "UPDATE sessions SET data = '', data_bin = ?1 \
             WHERE id = ?2 AND expires_at > ?3 AND data_bin = ?4",
        )
        .bind(new)
        .bind(key.to_string())
        .bind(now)
        .bind(old)
        .execute(&self.pool)
        .await?
        .rows_affected())
    }
}
