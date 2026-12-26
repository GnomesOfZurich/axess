//! The key schema and the row codec of the Valkey device store.

use axess_clock::Timestamp;

use super::policy::ttl_seconds;
use super::{ValkeyDeviceStore, ValkeyDeviceStoreError};
use crate::device::storage::key_curve::device_with_curves;
use crate::device::types::{Device, FingerprintHash};
use crate::session::crypto::{
    Binding, BoundFormat, CryptoError, OpenBlob, SessionCrypto, device_row_id, device_row_id_v1,
};

/// What stands between the prefix and the tenant in the name of a device row.
const DEVICE_ROWS: &str = ":dev:";

pub(super) fn device_key(prefix: &str, tenant: &str, id: &str) -> String {
    format!("{prefix}{DEVICE_ROWS}{tenant}:{id}")
}

/// What the key of every device row under `prefix` begins with, and the keys
/// of the store's indexes as well.
pub(super) fn device_key_stem(prefix: &str) -> String {
    format!("{prefix}{DEVICE_ROWS}")
}

/// The single-id string key earlier releases pointed at one device with.
/// It is read only by a store built `with_legacy_fingerprint_keys` and
/// removed by the next write of the device it names; nothing creates it.
pub(super) fn fingerprint_key(prefix: &str, tenant: &str, hex_hash: &str) -> String {
    format!("{prefix}:dev:fp:{tenant}:{hex_hash}")
}

/// The set of ids of the devices that carry a fingerprint, as the release
/// before the sorted set kept it. It is read when the store is told to read
/// the earlier layouts and emptied by the next write of each device it
/// lists; nothing adds to it.
pub(super) fn fingerprint_set_key(prefix: &str, tenant: &str, hex_hash: &str) -> String {
    format!("{prefix}:dev:fps:{tenant}:{hex_hash}")
}

/// The sorted set of ids of the devices that carry a fingerprint, scored by
/// each device's `last_seen_at` (Unix seconds) as of its last write, so the
/// newest sightings are read first and a lookup reads a bounded number of
/// rows however many devices share the fingerprint.
pub(super) fn fingerprint_zset_key(prefix: &str, tenant: &str, hex_hash: &str) -> String {
    format!("{prefix}:dev:fpz:{tenant}:{hex_hash}")
}

/// The set of ids of the devices of one user that carry a fingerprint: the
/// per-(tenant, fingerprint, user) index a request from an identified user
/// reads, so finding that user's device does not read every device they own.
pub(super) fn fingerprint_user_key(
    prefix: &str,
    tenant: &str,
    hex_hash: &str,
    user: &str,
) -> String {
    format!("{prefix}:dev:fpu:{tenant}:{hex_hash}:{user}")
}

/// The create guard of `create_or_find` for one `(tenant, fingerprint,
/// owner)`: the device the last create of that key inserted, after the
/// generation of that insert (`generation:device_id`), so a
/// concurrent create of the key conflicts instead of inserting a second row.
/// `user` is `None` for an unowned device.
pub(super) fn create_guard_key(
    prefix: &str,
    tenant: &str,
    hex_hash: &str,
    user: Option<&str>,
) -> String {
    format!(
        "{prefix}:dev:new:{tenant}:{hex_hash}:{}",
        user.unwrap_or("-")
    )
}

pub(super) fn user_index_key(prefix: &str, tenant: &str, user: &str) -> String {
    format!("{prefix}:dev:user:{tenant}:{user}")
}

pub(super) fn family_index_key(prefix: &str, tenant: &str, family: &str) -> String {
    format!("{prefix}:dev:fam:{tenant}:{family}")
}

pub(super) fn tenant_index_key(prefix: &str, tenant: &str) -> String {
    format!("{prefix}:dev:tenant:{tenant}")
}

/// Convert a [`FingerprintHash`] to its 64-char hex representation.
pub(super) fn fingerprint_hex(h: &FingerprintHash) -> String {
    use std::fmt::Write as _;
    let bytes = h.as_bytes();
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(s, "{:02x}", b).expect("writing into a String never fails");
    }
    s
}

impl ValkeyDeviceStore {
    /// Choose whether sealed rows written before row binding (no format
    /// marker) are read; see [`LegacyBlobs`](crate::session::crypto::LegacyBlobs).
    /// The default refuses them; [`LegacyBlobs::AcceptUntil`](crate::session::crypto::LegacyBlobs::AcceptUntil)
    /// reads them for an upgrade window, re-seals what it reads, and refuses a
    /// row whose stored ids differ from its key. Has no effect on a plaintext
    /// store.
    pub fn with_legacy_blobs(mut self, policy: crate::session::crypto::LegacyBlobs) -> Self {
        self.crypto = self.crypto.map(|c| c.with_legacy_blobs(policy));
        self
    }

    /// Native TTL for a row; `None` means the row never expires.
    pub(super) fn ttl_seconds_for(&self, device: &Device, now: Timestamp) -> Option<i64> {
        ttl_seconds(&self.sweep_config, device, now)
    }

    /// Encode a `Device` for storage: msgpack the row, then optionally
    /// seal it with AES-256-GCM bound to the row's tenant and device id.
    /// Valkey's binary-safe values store the bytes directly; no base64 hop.
    ///
    /// A sealed row is `AXR 0xC2 || salt(16) || ciphertext+tag`, under a
    /// key derived for the record with a fixed nonce (the earlier layout,
    /// `AXR 0x02 || nonce(12) || ciphertext+tag`, is a legacy blob), with AAD
    /// `"axess.device-row.v2" || 0x00 || len(tenant_id) || tenant_id ||
    /// len(device_id) || device_id` (each length a big-endian `u32`), so a
    /// row copied under another device's key fails authentication and two
    /// different id pairs can never produce the same AAD. The 0.11.0 form
    /// (`AXR 0x01`, ids joined by a zero byte) and a blob without any marker
    /// (which predates binding and opens under the empty AAD) are read only
    /// under a [`LegacyBlobs`](crate::session::crypto::LegacyBlobs) policy
    /// that reads them, and then only when the ids inside the row match the
    /// key it was stored under; every write
    /// seals the current form, and so does a read that finds an older form (a
    /// conditional write of the exact bytes it read), so the older forms age
    /// out as devices are written or read. A plaintext store has nothing to bind.
    pub(super) fn encode_row(&self, device: &Device) -> Result<Vec<u8>, ValkeyDeviceStoreError> {
        let bytes = rmp_serde::to_vec_named(device)?;
        match &self.crypto {
            Some(c) => Ok(c.seal_bound(
                BoundFormat::DEVICE_ROW,
                &device_row_id(&device.tenant_id.to_string(), &device.id.to_string()),
                &bytes,
            )?),
            None => Ok(bytes),
        }
    }

    /// Decode the row stored under `(tenant, id)`.
    #[cfg(test)]
    pub(super) fn decode_row(
        &self,
        tenant: &str,
        id: &str,
        payload: &[u8],
    ) -> Result<Device, ValkeyDeviceStoreError> {
        self.decode_row_checked(tenant, id, payload)
            .map(|(device, _)| device)
    }

    /// Like [`decode_row`](Self::decode_row), and also reports whether the
    /// stored bytes are in an older format than the one a write seals, so a
    /// reader can re-seal them. A plaintext store is never stale.
    pub(super) fn decode_row_checked(
        &self,
        tenant: &str,
        id: &str,
        payload: &[u8],
    ) -> Result<(Device, bool), ValkeyDeviceStoreError> {
        let (plaintext, stale, proven) =
            self.open_row(tenant, id, payload, SessionCrypto::open_bound)?;
        let device = rmp_serde::from_slice(&plaintext)?;
        self.owned_by_its_key(tenant, id, device, proven)
            .map(|device| (device, stale))
    }

    /// The bytes to store in place of `payload`, or `None` when they are as a
    /// write would store them, for the re-seal of every row: the same device
    /// in the current form under the current key, with the curve of its
    /// device key named.
    pub(super) fn renew_row(
        &self,
        tenant: &str,
        id: &str,
        payload: &[u8],
    ) -> Result<Option<Vec<u8>>, ValkeyDeviceStoreError> {
        match self.decode_any_form(tenant, id, payload)? {
            (_, false) => Ok(None),
            (device, true) => self.encode_row(&device).map(Some),
        }
    }

    /// The device a row holds in any form that is still read: those
    /// [`decode_row_checked`](Self::decode_row_checked) reads, the form
    /// 0.20.0 sealed, and a device key that names no curve. And whether the
    /// row is in another form than a write would store. For the two callers
    /// that write the row back, the re-seal and a revocation; a request is
    /// never served from it.
    pub(super) fn decode_any_form(
        &self,
        tenant: &str,
        id: &str,
        payload: &[u8],
    ) -> Result<(Device, bool), ValkeyDeviceStoreError> {
        let (plaintext, stale, proven) =
            self.open_row(tenant, id, payload, SessionCrypto::open_bound_or_earlier)?;
        let (device, named) = device_with_curves(&plaintext)?;
        let device = self.owned_by_its_key(tenant, id, device, proven)?;
        Ok((device, stale || named))
    }

    /// The device a row holds, still encoded, whether the row is in an older
    /// form than the one a write seals, and whether its seal proves it
    /// belongs to `(tenant, id)`. A sealed row is opened with `open_blob`.
    fn open_row(
        &self,
        tenant: &str,
        id: &str,
        payload: &[u8],
        open_blob: OpenBlob,
    ) -> Result<(Vec<u8>, bool, bool), ValkeyDeviceStoreError> {
        Ok(match &self.crypto {
            Some(c) => {
                let opened = open_blob(
                    c,
                    BoundFormat::DEVICE_ROW,
                    &device_row_id(tenant, id),
                    &[(BoundFormat::DEVICE_ROW_V1, device_row_id_v1(tenant, id))],
                    payload,
                )?;
                (
                    opened.plaintext,
                    opened.stale,
                    opened.binding == Binding::Current,
                )
            }
            None => (payload.to_vec(), false, true),
        })
    }

    /// `device`, read from the row of `(tenant, id)`, unless it names another
    /// key than the one it was found under and its seal does not prove it
    /// belongs there.
    fn owned_by_its_key(
        &self,
        tenant: &str,
        id: &str,
        device: Device,
        proven: bool,
    ) -> Result<Device, ValkeyDeviceStoreError> {
        // A blob without the current binding opens under any key, so the row
        // must name the key it is stored under. A copy moved from another
        // device's key is refused here, before anything re-seals it.
        if !proven && (device.tenant_id.to_string() != tenant || device.id.to_string() != id) {
            tracing::warn!(
                "refusing a device row whose stored identity differs from the key it was read under"
            );
            return Err(CryptoError::Failed.into());
        }
        Ok(device)
    }
}
