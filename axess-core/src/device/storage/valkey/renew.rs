//! The re-seal of every device row of the Valkey store.

use fred::prelude::*;

use super::row::{device_key, device_key_stem};
use super::scripts::{RESEAL_ROW, ScriptStatus, reseal_args};
use super::{ValkeyDeviceStore, ValkeyDeviceStoreError};
use crate::authn::ids::{DeviceId, TenantId};
use crate::session::storage::row_reseal::{RowResealReport, RowTurn};
use crate::valkey_scan::KeyWalk;

impl ValkeyDeviceStore {
    /// Write every device row back in the current form: sealed under the
    /// current key, and with the curve of its device key named. For an
    /// upgrade or a key rotation, where a read re-seals only the rows it
    /// meets.
    ///
    /// The rows of every tenant are found by `SCAN`, on each primary of a
    /// cluster, and each is written on the condition that it still holds
    /// what was read, so the run can go on beside serving nodes, never
    /// overwrites a write and keeps every expiry. It can be stopped at any
    /// row and run again: a row already moved is left alone. A row that
    /// cannot be read is named in a warning, counted as
    /// [`refused`](RowResealReport::refused) and left as it is.
    ///
    /// # Errors
    ///
    /// [`ValkeyDeviceStoreError::Connection`] when the server refuses a
    /// command, scripts among them, and on a cluster when a slot moved to
    /// another primary during the run, which may then have missed a device:
    /// run it again. What was moved before it stays moved.
    pub async fn reseal_earlier_rows(&self) -> Result<RowResealReport, ValkeyDeviceStoreError> {
        let mut report = RowResealReport::default();
        let stem = device_key_stem(&self.prefix);
        let mut walk = KeyWalk::over(&self.client, &stem).await?;
        while let Some(names) = walk.next_page().await? {
            let rows = names
                .iter()
                .filter_map(|name| row_ids(name.strip_prefix(&stem)?));
            for (tenant, id) in rows {
                if let Some(turn) = self.renew_stored(tenant, id).await? {
                    report.count(turn);
                }
            }
        }
        report.log("devices");
        Ok(report)
    }

    /// One row's turn in the run, or `None` when it ended after its key was
    /// named.
    async fn renew_stored(
        &self,
        tenant: &str,
        id: &str,
    ) -> Result<Option<RowTurn>, ValkeyDeviceStoreError> {
        let key = device_key(&self.prefix, tenant, id);
        let stored: Option<Vec<u8>> = self.client.get(&key).await?;
        let Some(old) = stored else {
            return Ok(None);
        };
        let new = match self.renew_row(tenant, id, &old) {
            Ok(None) => return Ok(Some(RowTurn::Current)),
            Ok(Some(new)) => new,
            Err(error) => {
                tracing::warn!(tenant_id = %tenant, device_id = %id, %error, "a stored device could not be read and was not re-sealed");
                return Ok(Some(RowTurn::Refused));
            }
        };
        let status = self
            .run_script(RESEAL_ROW, vec![key], reseal_args(&old, &new))
            .await?;
        Ok(Some(match status {
            ScriptStatus::Ok => RowTurn::Resealed,
            _ => RowTurn::Changed,
        }))
    }
}

/// The tenant and device id of a row key, whose name after the stem is
/// `rest`. The keys of the indexes have a word there (`fpz:`, `user:` and the
/// like), which is no tenant id.
fn row_ids(rest: &str) -> Option<(&str, &str)> {
    let (tenant, id) = rest.split_once(':')?;
    (TenantId::try_new(tenant).is_ok() && DeviceId::try_new(id).is_ok()).then_some((tenant, id))
}
