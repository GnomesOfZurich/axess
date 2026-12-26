//! Row writes: the compare-and-swap loop every conditional change runs
//! through, and the unconditional `save`.

use axess_clock::Timestamp;

use super::index::{IndexOp, plan_indexes};
use super::read::StoredRowState;
use super::row::{
    device_key, fingerprint_hex, fingerprint_key, fingerprint_set_key, fingerprint_zset_key,
    tenant_index_key,
};
use super::scripts::{
    REMOVE_DEVICE, ScriptStatus, WRITE_ROW, parse_status, remove_args, write_row_args,
};
use super::{MAX_ATTEMPTS, ValkeyDeviceStore, ValkeyDeviceStoreError};
use crate::device::store::{blocks_save, for_save};
use crate::device::types::{Device, DeviceTrustLevel, FingerprintHash};
use fred::prelude::*;

/// The decision [`ValkeyDeviceStore::apply`] takes for the row it read.
pub(super) enum Step {
    /// Leave the row alone (the caller learns the row it was decided on).
    Skip,
    /// Replace the row with this value.
    Write(Device),
    /// Delete the row.
    Remove,
}

/// The forms [`ValkeyDeviceStore::apply_at`] reads the row in.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadIn {
    /// Those a request is served from.
    ServedForms,
    /// Every form that is still read: what a revocation reads, so that a
    /// row waiting for the re-seal does not keep its device out of reach.
    AnyForm,
}

/// What [`ValkeyDeviceStore::apply`] did.
pub(super) enum Applied {
    /// The row does not exist (or vanished before the write).
    Missing,
    /// The decision was to leave the row; carries the row as read.
    Skipped(Device),
    /// The new row was stored; carries the row as it was read.
    Written { before: Device },
    /// The row was deleted.
    Removed,
}

impl ValkeyDeviceStore {
    pub(super) async fn run_script(
        &self,
        script: &'static str,
        keys: Vec<String>,
        args: Vec<Value>,
    ) -> Result<ScriptStatus, ValkeyDeviceStoreError> {
        // A store whose keys cannot share a slot refuses by name here,
        // before the cluster is asked (see `slots`).
        self.keys_together()?;
        let reply: String = self.client.eval(script, keys, args).await?;
        parse_status(&reply).ok_or(ValkeyDeviceStoreError::UnexpectedScriptReply(reply))
    }

    /// The three fingerprint keys a script addresses for `device`, in script
    /// key order: its fingerprint index (the sorted set), then the plain set
    /// and the single-id key of earlier releases (emptied and cleaned up,
    /// never written).
    fn fingerprint_keys(&self, tenant: &str, device: &Device) -> [String; 3] {
        let hex = fingerprint_hex(&device.fingerprint_hash);
        [
            fingerprint_zset_key(&self.prefix, tenant, &hex),
            fingerprint_set_key(&self.prefix, tenant, &hex),
            fingerprint_key(&self.prefix, tenant, &hex),
        ]
    }

    pub(super) fn contended(tenant: &str, id: &str) -> ValkeyDeviceStoreError {
        ValkeyDeviceStoreError::Contended {
            tenant_id: tenant.to_string(),
            device_id: id.to_string(),
        }
    }

    /// Read a row, let `decide` choose what to do with it, and apply that
    /// decision atomically together with the index changes it implies; on a
    /// concurrent change re-read and decide again. `now` derives the TTL of a
    /// row that is written.
    pub(super) async fn apply<F>(
        &self,
        tenant: &str,
        id: &str,
        now: Timestamp,
        decide: F,
    ) -> Result<Applied, ValkeyDeviceStoreError>
    where
        F: Fn(&Device) -> Step,
    {
        self.apply_at(tenant, id, Some(now), ReadIn::ServedForms, decide)
            .await
    }

    /// [`apply`](Self::apply) for a change of the trust level to `level`.
    ///
    /// A revocation reads the row in every form that is still read, the form
    /// 0.20.0 sealed among them, and its write stores the row in the current
    /// one. A device is so revoked whether or not its row was carried over,
    /// and carrying it over later finds it revoked. Any other change is
    /// refused on such a row, as every read of it is. A row no form of which
    /// opens cannot be written with a new level, and the revocation is
    /// refused as [`ValkeyDeviceStoreError::NotRevoked`], which says what
    /// ends the device instead.
    pub(super) async fn apply_level<F>(
        &self,
        tenant: &str,
        id: &str,
        now: Timestamp,
        level: DeviceTrustLevel,
        decide: F,
    ) -> Result<Applied, ValkeyDeviceStoreError>
    where
        F: Fn(&Device) -> Step,
    {
        if level != DeviceTrustLevel::Revoked {
            return self.apply(tenant, id, now, decide).await;
        }
        self.apply_at(tenant, id, Some(now), ReadIn::AnyForm, decide)
            .await
            .map_err(|error| {
                if error.is_of_one_row() {
                    ValkeyDeviceStoreError::NotRevoked {
                        tenant_id: tenant.to_string(),
                        device_id: id.to_string(),
                        reason: Box::new(error),
                    }
                } else {
                    error
                }
            })
    }

    /// Delete a row with its fingerprint entry and index entries in one
    /// script, conditional on the row as it was read; a writer that changed
    /// it meanwhile conflicts the script and the delete runs again on the
    /// fresh row.
    ///
    /// A row that does not decode is deleted too, against the exact bytes
    /// found: it is the way to clear a row nobody can read (see
    /// [`save_row`](Self::save_row)). The same script takes the device out
    /// of its tenant's index, which needs nothing from the row. Its
    /// fingerprint, user and family entries are not known, so the readers
    /// prune them when they find the members stale.
    pub(super) async fn remove_row(
        &self,
        tenant: &str,
        id: &str,
    ) -> Result<Applied, ValkeyDeviceStoreError> {
        let row_key = device_key(&self.prefix, tenant, id);
        for _ in 0..MAX_ATTEMPTS {
            let StoredRowState::Undecodable(raw, error) =
                self.get_row_for_write(tenant, id).await?
            else {
                return self
                    .apply_at(tenant, id, None, ReadIn::ServedForms, |_| Step::Remove)
                    .await;
            };
            tracing::warn!(%tenant, device = %id, %error, "deleting a device row that cannot be decoded");
            let hex = fingerprint_hex(&FingerprintHash::from_bytes([0; 32]));
            let keys = [
                row_key.clone(),
                fingerprint_zset_key(&self.prefix, tenant, &hex),
                fingerprint_set_key(&self.prefix, tenant, &hex),
                fingerprint_key(&self.prefix, tenant, &hex),
                tenant_index_key(&self.prefix, tenant),
            ];
            let args = remove_args(Some(&raw), id, &[IndexOp::Remove.code()]);
            match self.run_script(REMOVE_DEVICE, keys.to_vec(), args).await? {
                ScriptStatus::Ok => return Ok(Applied::Removed),
                ScriptStatus::Missing => return Ok(Applied::Missing),
                ScriptStatus::Conflict => continue,
            }
        }
        Err(Self::contended(tenant, id))
    }

    /// [`apply`](Self::apply) with the write time optional: `None` is for a
    /// decision that never writes a row, so there is no TTL to derive.
    async fn apply_at<F>(
        &self,
        tenant: &str,
        id: &str,
        now: Option<Timestamp>,
        read: ReadIn,
        decide: F,
    ) -> Result<Applied, ValkeyDeviceStoreError>
    where
        F: Fn(&Device) -> Step,
    {
        let row_key = device_key(&self.prefix, tenant, id);
        // The write of the attempt before, whose answer was a conflict.
        let mut tried: Option<(Vec<u8>, Device)> = None;
        for _ in 0..MAX_ATTEMPTS {
            let found = match read {
                ReadIn::ServedForms => self.get_row(tenant, id).await?,
                ReadIn::AnyForm => self.get_row_in_any_form(tenant, id).await?,
            };
            let Some((device, raw)) = found else {
                return Ok(Applied::Missing);
            };
            // The client may have sent that write twice, and its second run
            // found the row its first run wrote. Each sealing of a row is
            // different, so the same bytes are this call's.
            if let Some((written, before)) = tried.take()
                && self.crypto.is_some()
                && written == raw
            {
                return Ok(Applied::Written { before });
            }
            let step = decide(&device);
            let mut sealed = None;
            let status = match &step {
                Step::Skip => return Ok(Applied::Skipped(device)),
                Step::Write(new) => {
                    let plan = plan_indexes(&self.prefix, Some(&device), Some(new));
                    let row = self.encode_row(new)?;
                    let args = write_row_args(
                        Some(&raw),
                        &row,
                        now.and_then(|now| self.ttl_seconds_for(new, now)),
                        id,
                        new.last_seen_at.unix_seconds(),
                        &plan.ops(),
                    );
                    let keys = [row_key.clone()]
                        .into_iter()
                        .chain(self.fingerprint_keys(tenant, new))
                        .chain(plan.keys());
                    let status = self.run_script(WRITE_ROW, keys.collect(), args).await?;
                    sealed = Some(row);
                    status
                }
                Step::Remove => {
                    let plan = plan_indexes(&self.prefix, Some(&device), None);
                    let args = remove_args(Some(&raw), id, &plan.ops());
                    let keys = [row_key.clone()]
                        .into_iter()
                        .chain(self.fingerprint_keys(tenant, &device))
                        .chain(plan.keys());
                    self.run_script(REMOVE_DEVICE, keys.collect(), args).await?
                }
            };
            match (status, step) {
                (ScriptStatus::Ok, Step::Remove) => return Ok(Applied::Removed),
                (ScriptStatus::Ok, _) => return Ok(Applied::Written { before: device }),
                (ScriptStatus::Missing, _) => return Ok(Applied::Missing),
                (ScriptStatus::Conflict, _) => tried = sealed.map(|row| (row, device)),
            }
        }
        Err(Self::contended(tenant, id))
    }

    /// Store `device` as the row for its id, whatever the row held: the
    /// write is a compare-and-swap against the row as read (or its absence),
    /// retried against the fresh row on a conflict, so the last writer wins
    /// without two saves interleaving their index changes. A stored
    /// `Revoked` row is left as it is by every save, a revoked one
    /// included: nothing is written.
    pub(super) async fn save_row(
        &self,
        device: &Device,
        now: Timestamp,
    ) -> Result<(), ValkeyDeviceStoreError> {
        let device = for_save(device, now);
        let tenant = device.tenant_id.to_string();
        let id = device.id.to_string();
        let row_key = device_key(&self.prefix, &tenant, &id);
        let payload = self.encode_row(&device)?;
        let ttl = self.ttl_seconds_for(&device, now);
        for _ in 0..MAX_ATTEMPTS {
            let previous = match self.get_row_for_write(&tenant, &id).await? {
                StoredRowState::Absent => None,
                StoredRowState::Decoded(prev, raw) => Some((prev, raw)),
                StoredRowState::Undecodable(_, error)
                    if device.trust_level != DeviceTrustLevel::Revoked =>
                {
                    // A row nobody can read may be a revoked device, and a
                    // save that is not itself a revocation would bring it
                    // back as a live one: fail closed. The row is cleared
                    // by deleting the device.
                    tracing::error!(
                        %tenant, device = %id, %error,
                        "refusing to save over a device row that cannot be decoded"
                    );
                    return Err(error);
                }
                StoredRowState::Undecodable(raw, error) => {
                    // A revoking save replaces the unreadable row (against
                    // the exact bytes found): the device ends up revoked
                    // whatever the row held. Its old index entries are not
                    // known; the readers prune them when they find the
                    // members stale.
                    tracing::warn!(
                        %tenant, device = %id, %error,
                        "replacing a device row that cannot be decoded"
                    );
                    let plan = plan_indexes(&self.prefix, None, Some(&device));
                    let args = write_row_args(
                        Some(&raw),
                        &payload,
                        ttl,
                        &id,
                        device.last_seen_at.unix_seconds(),
                        &plan.ops(),
                    );
                    let keys = [row_key.clone()]
                        .into_iter()
                        .chain(self.fingerprint_keys(&tenant, &device))
                        .chain(plan.keys());
                    match self.run_script(WRITE_ROW, keys.collect(), args).await? {
                        ScriptStatus::Ok => return Ok(()),
                        ScriptStatus::Missing | ScriptStatus::Conflict => continue,
                    }
                }
            };
            if let Some((prev, _)) = &previous
                && blocks_save(prev.trust_level)
            {
                return Ok(());
            }
            let plan = plan_indexes(
                &self.prefix,
                previous.as_ref().map(|(d, _)| d),
                Some(&device),
            );
            let args = write_row_args(
                previous.as_ref().map(|(_, raw)| raw.as_slice()),
                &payload,
                ttl,
                &id,
                device.last_seen_at.unix_seconds(),
                &plan.ops(),
            );
            let keys = [row_key.clone()]
                .into_iter()
                .chain(self.fingerprint_keys(&tenant, &device))
                .chain(plan.keys());
            match self.run_script(WRITE_ROW, keys.collect(), args).await? {
                ScriptStatus::Ok => return Ok(()),
                ScriptStatus::Missing | ScriptStatus::Conflict => continue,
            }
        }
        Err(Self::contended(&tenant, &id))
    }
}
