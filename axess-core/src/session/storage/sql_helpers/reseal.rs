//! The re-seal of stored sessions, written once for the SQL session stores:
//! the best-effort one a load makes, and the sweep over every row.

use crate::session::data::SessionData;
use crate::session::id::SessionKey;
use crate::session::storage::row_reseal::{RowResealReport, RowTurn};
use crate::session::storage::session_codec::{SessionCodec, SqlStoreError};
use std::future::Future;

/// How many rows the sweep reads at a time.
pub(crate) const PAGE: i64 = 200;

/// A row as the sweep reads it: its id and its binary column.
pub(crate) type SealedRow = (String, Option<Vec<u8>>);

/// The two statements of one SQL dialect the re-seal is built from.
pub(crate) trait SealedSessions: Sync {
    /// At most [`PAGE`] rows that have not expired at `now` (Unix seconds),
    /// in the order of their ids, from the first id after `after`.
    fn page(
        &self,
        after: &str,
        now: i64,
    ) -> impl Future<Output = Result<Vec<SealedRow>, sqlx::Error>> + Send;

    /// Write `new` to the row of `key` where it has not expired at `now` and
    /// still holds `old`, keeping its expiry; the number of rows written.
    fn swap(
        &self,
        key: &SessionKey,
        old: &[u8],
        new: &[u8],
        now: i64,
    ) -> impl Future<Output = Result<u64, sqlx::Error>> + Send;
}

/// Write `data`, just read from `old`, back in the current form under the
/// current key. Best effort: a save that landed meanwhile is never
/// overwritten, and a failure is logged and the row is re-sealed by its next
/// save.
pub(crate) async fn reseal_read_row<S: SealedSessions>(
    store: &S,
    codec: &SessionCodec,
    key: &SessionKey,
    data: &SessionData,
    old: &[u8],
    now: i64,
) {
    let result = match codec.encode_bytes(key, data) {
        Ok(sealed) => store
            .swap(key, old, &sealed, now)
            .await
            .map_err(SqlStoreError::from),
        Err(error) => Err(error),
    };
    if let Err(error) = result {
        tracing::warn!(%error, "could not re-seal a stale session row");
    }
}

/// Re-seal every row that is not at rest in the current form under the
/// current key. `now` answers the time in Unix seconds and is asked again
/// for each page.
///
/// The rows are read in the order of their ids, a page at a time, and each
/// is written by one conditional statement of its own, so the sweep holds no
/// transaction, can be stopped at any row and never overwrites a save. A row
/// whose id is no session key is one no load asks for: it is counted and
/// left.
pub(crate) async fn reseal_all_rows<S: SealedSessions>(
    store: &S,
    codec: &SessionCodec,
    now: impl Fn() -> i64 + Send,
) -> Result<RowResealReport, SqlStoreError> {
    let mut report = RowResealReport::default();
    if !codec.seals() {
        return Ok(report);
    }
    let mut after = String::new();
    loop {
        let at = now();
        let rows = store.page(&after, at).await?;
        let Some((last, _)) = rows.last() else {
            break;
        };
        after.clone_from(last);
        for (id, binary) in rows {
            let Ok(key) = id.parse::<SessionKey>() else {
                report.skipped += 1;
                continue;
            };
            report.count(reseal_row(store, codec, &key, binary, at).await?);
        }
    }
    report.log("sessions");
    Ok(report)
}

/// One row's turn in [`reseal_all_rows`].
async fn reseal_row<S: SealedSessions>(
    store: &S,
    codec: &SessionCodec,
    key: &SessionKey,
    binary: Option<Vec<u8>>,
    now: i64,
) -> Result<RowTurn, SqlStoreError> {
    let read = SessionCodec::binary_column(binary)
        .and_then(|old| Ok((codec.reseal_bytes(key, &old)?, old)));
    match read {
        Ok((None, _)) => Ok(RowTurn::Current),
        Ok((Some(new), old)) => Ok(match store.swap(key, &old, &new, now).await? {
            0 => RowTurn::Changed,
            _ => RowTurn::Resealed,
        }),
        Err(error) => {
            tracing::warn!(session_id = %key.prefix(), %error, "a stored session could not be read and was not re-sealed");
            Ok(RowTurn::Refused)
        }
    }
}

#[cfg(test)]
pub(crate) mod contract;
#[cfg(test)]
mod tests;
