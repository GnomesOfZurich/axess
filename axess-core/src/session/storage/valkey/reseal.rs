//! The re-seal of stored sessions: the best-effort one a load makes, and the
//! sweep over every session.

use super::internal::{RESEAL_SCRIPT, ValkeyStoreError, session_key_stem, session_row_key};
use super::store::ValkeySessionStore;
use crate::session::data::SessionData;
use crate::session::id::SessionKey;
use crate::session::storage::row_reseal::{RowResealReport, RowTurn};
use crate::valkey_scan::KeyWalk;
use fred::bytes::Bytes;
use fred::prelude::*;

impl ValkeySessionStore {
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
    /// [`ValkeyStoreError::Connection`] when the server refuses a command, scripts
    /// among them, and on a cluster when a slot moved to another primary
    /// during the run, which may then have missed a session: run it again.
    /// What was moved before it stays moved.
    pub async fn reseal_earlier_rows(&self) -> Result<RowResealReport, ValkeyStoreError> {
        let mut report = RowResealReport::default();
        if !self.codec.seals() {
            return Ok(report);
        }
        let stem = session_key_stem(&self.prefix);
        let mut walk = KeyWalk::over(&self.client, &stem).await?;
        while let Some(names) = walk.next_page().await? {
            for name in names.iter().filter_map(|name| name.strip_prefix(&stem)) {
                let Ok(key) = name.parse::<SessionKey>() else {
                    report.skipped += 1;
                    continue;
                };
                if let Some(turn) = self.reseal_stored(&key).await? {
                    report.count(turn);
                }
            }
        }
        report.log("sessions");
        Ok(report)
    }

    /// One session's turn in the sweep, or `None` when it ended after its
    /// key was named.
    async fn reseal_stored(&self, key: &SessionKey) -> Result<Option<RowTurn>, ValkeyStoreError> {
        let stored: Option<Vec<u8>> = self.client.get(session_row_key(&self.prefix, key)).await?;
        let Some(old) = stored else {
            return Ok(None);
        };
        Ok(Some(match self.codec.reseal_bytes(key, &old) {
            Ok(None) => RowTurn::Current,
            Ok(Some(new)) if self.swap_sealed(key, &old, &new).await? => RowTurn::Resealed,
            Ok(Some(_)) => RowTurn::Changed,
            Err(error) => {
                tracing::warn!(session_id = %key.prefix(), %error, "a stored session could not be read and was not re-sealed");
                RowTurn::Refused
            }
        }))
    }

    /// Re-seal in the current form, under the current key, a blob the codec
    /// marked for a re-seal: one that only the previous key opened. Best
    /// effort and conditional on the key still holding the bytes that were
    /// read (so a save that landed meanwhile is kept); the key keeps its
    /// expiry. Without scripting the blob is re-sealed by its next save.
    pub(super) async fn reseal(&self, key: &SessionKey, old: &[u8], data: &SessionData) {
        let result = match self.encode(key, data) {
            Ok(sealed) => self.swap_sealed(key, old, &sealed).await.map(drop),
            Err(error) => Err(error),
        };
        if let Err(error) = result {
            tracing::warn!(%error, "could not re-seal a stale session blob");
        }
    }

    /// Put `new` in the place of `old`, keeping the expiry; false when the
    /// key no longer holds `old`.
    async fn swap_sealed(
        &self,
        key: &SessionKey,
        old: &[u8],
        new: &[u8],
    ) -> Result<bool, ValkeyStoreError> {
        let swapped: i64 = self
            .client
            .eval(
                RESEAL_SCRIPT,
                vec![session_row_key(&self.prefix, key)],
                vec![
                    Value::Bytes(Bytes::from(old.to_vec())),
                    Value::Bytes(Bytes::from(new.to_vec())),
                ],
            )
            .await?;
        Ok(swapped == 1)
    }
}
