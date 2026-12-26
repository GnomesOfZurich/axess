//! The statements the re-seal of PostgreSQL session rows is built from.

use super::PostgresSessionStore;
use crate::session::id::SessionKey;
use crate::session::storage::sql_helpers::reseal::{PAGE, SealedRow, SealedSessions};
use crate::session::storage::sql_helpers::serialization::{
    POSTGRES_ATTEMPTS, execute_postgres, retry_serialization_failures,
};

impl SealedSessions for PostgresSessionStore {
    async fn page(&self, after: &str, now: i64) -> Result<Vec<SealedRow>, sqlx::Error> {
        // A lone read, which PostgreSQL may refuse at SERIALIZABLE: it runs
        // again as it is.
        retry_serialization_failures(POSTGRES_ATTEMPTS, || {
            sqlx::query_as(
                "SELECT id, data_bin FROM sessions WHERE id > $1 AND expires_at > $2 \
                 ORDER BY id LIMIT $3",
            )
            .bind(after)
            .bind(now)
            .bind(PAGE)
            .fetch_all(&self.pool)
        })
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
        // One row, on the condition that it holds the bytes read: at READ
        // COMMITTED a save that landed meanwhile makes it match nothing.
        Ok(execute_postgres(&self.pool, || {
            sqlx::query(
                "UPDATE sessions SET data = '', data_bin = $1 \
                 WHERE id = $2 AND expires_at > $3 AND data_bin = $4",
            )
            .bind(new)
            .bind(&key_text)
            .bind(now)
            .bind(old)
        })
        .await?
        .rows_affected())
    }
}
