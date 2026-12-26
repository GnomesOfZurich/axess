//! The transaction a rotation runs in, and how one MySQL refused as a
//! deadlock runs again.

use super::{MysqlSessionStore, UPSERT};
use crate::session::storage::sql_helpers::serialization::{
    MYSQL_ATTEMPTS, retry_serialization_failures,
};
use crate::session::store::CycleOutcome;
use crate::session::store::cas::CasWrite;

/// What a rotation writes: the rows by their key's text, the new row's
/// sealed blob and expiry, the instant a row is live against, and whether
/// the old row must be live.
pub(super) struct Rotation<'a> {
    pub(super) old: &'a str,
    pub(super) new: &'a str,
    pub(super) sealed: &'a [u8],
    pub(super) expires_at: i64,
    pub(super) now: i64,
    pub(super) require_old: bool,
}

impl MysqlSessionStore {
    /// [`rotate`](Self::rotate) until the server does not refuse it as a
    /// deadlock, [`MYSQL_ATTEMPTS`] runs at most. The delete of an old row
    /// that is not stored locks the gap it would be in, and two rotations
    /// that each hold the gap the other inserts into are a deadlock: MySQL
    /// rolls one back, which has then written nothing and runs again from
    /// its start.
    pub(super) async fn rotate_retried(
        &self,
        r: &Rotation<'_>,
    ) -> Result<CycleOutcome, sqlx::Error> {
        retry_serialization_failures(MYSQL_ATTEMPTS, move || self.rotate(r)).await
    }

    /// One run of `cycle`'s transaction, for a ttl that is not zero.
    async fn rotate(&self, r: &Rotation<'_>) -> Result<CycleOutcome, sqlx::Error> {
        let mut tx = self.pool.begin().await?;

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
                    "UPDATE sessions SET data = '', data_bin = ?, expires_at = ? \
                     WHERE id = ? AND expires_at > ?",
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
            let removed = sqlx::query("DELETE FROM sessions WHERE id = ? AND expires_at > ?")
                .bind(r.old)
                .bind(r.now)
                .execute(&mut *tx)
                .await?;
            if r.require_old && removed.rows_affected() == 0 {
                return Ok(CycleOutcome::SessionGone);
            }
            if removed.rows_affected() == 0 {
                // An expired remnant of the old key is removed too.
                sqlx::query("DELETE FROM sessions WHERE id = ?")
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

    /// Replace the row under the first key, while it holds the blob beside
    /// it, with the second row (key, sealed blob, expiry), in one
    /// transaction. It runs until the server does not refuse it as a
    /// deadlock, [`MYSQL_ATTEMPTS`] runs at most: a refused run wrote
    /// nothing.
    pub(super) async fn move_retried(
        &self,
        (old, blob): (&str, &[u8]),
        (new, sealed, expires_at): (&str, &[u8], i64),
    ) -> Result<CasWrite, sqlx::Error> {
        retry_serialization_failures(MYSQL_ATTEMPTS, || async {
            let mut tx = self.pool.begin().await?;
            let removed = sqlx::query("DELETE FROM sessions WHERE id = ? AND data_bin = ?")
                .bind(old)
                .bind(blob)
                .execute(&mut *tx)
                .await?;
            if removed.rows_affected() == 0 {
                return Ok(CasWrite::Missed);
            }
            sqlx::query(UPSERT)
                .bind(new)
                .bind(sealed)
                .bind(expires_at)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            Ok(CasWrite::Done)
        })
        .await
    }
}
