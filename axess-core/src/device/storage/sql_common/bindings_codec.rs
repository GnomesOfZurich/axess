//! The codec of the bindings column.

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};

use super::SqlDeviceStoreError;
use crate::device::storage::key_curve::bindings_with_curves;
use crate::device::types::DeviceBinding;
use crate::session::crypto::{
    Binding, BoundFormat, CryptoError, OpenBlob, SessionCrypto, device_row_id, device_row_id_v1,
};

/// Codec for the bindings column on a device row.
///
/// Serialises `Vec<DeviceBinding>` with `rmp-serde` (MessagePack) and
/// optionally encrypts with AES-256-GCM. The output is then base64-encoded
/// so the column stays TEXT (the session stores write a binary column).
///
/// # Binding to the device row
///
/// An encrypted blob is `AXD 0xC2 || salt(16) || ciphertext+tag` (marker
/// bytes `0x41 0x58 0x44 0xC2`), sealed under a key derived for the record;
/// the earlier `AXD 0x02 || nonce(12) || ciphertext+tag` under the key
/// itself is a legacy blob. The AES-GCM additional authenticated data is
/// `"axess.device-bindings.v2" || 0x00 || len(tenant_id) || tenant_id ||
/// len(device_id) || device_id`, each length a big-endian `u32` and each id
/// its UTF-8 bytes, so two different id pairs can never produce the same
/// AAD. The ids are supplied again on every read, so a bindings blob copied
/// into another device's row fails authentication. A blob with a marker is
/// never opened under an empty AAD. The 0.11.0 form (`AXD 0x01`, the ids
/// joined by one zero byte) and a blob without any marker (which predates
/// binding and opens under any ids) are read only under a
/// [`LegacyBlobs`](crate::session::crypto::LegacyBlobs) policy that reads
/// them. The bindings carry no ids of their own, so the policy's cutoff is the
/// protection against a moved legacy blob. An empty column, which no write
/// leaves, proves no row either and is read under the same policies, so whoever
/// can write the store cannot rid a device of its bindings by emptying it.
/// A bindings write seals the current form, and so does a read that finds an
/// older form that is bound to its row (a conditional write of the exact
/// bytes it read); a blob with no binding waits for the device's next write.
/// Plaintext codecs have nothing to bind.
///
/// `SessionCrypto` is reused as a *generic* AES-256-GCM envelope
/// primitive. The "session" prefix in its name is historical; the
/// implementation has no session-specific behaviour. Renaming to
/// `EnvelopeCrypto` is a separate refactor (would touch every
/// session-store call site).
#[derive(Clone)]
pub(crate) struct BindingsCodec {
    crypto: Option<SessionCrypto>,
}

impl BindingsCodec {
    pub fn encrypted(crypto: SessionCrypto) -> Self {
        Self {
            crypto: Some(crypto),
        }
    }

    pub fn plaintext() -> Self {
        Self { crypto: None }
    }

    /// Serialise (and optionally encrypt) the bindings vector.
    pub fn encode(
        &self,
        tenant_id: &str,
        device_id: &str,
        bindings: &[DeviceBinding],
    ) -> Result<String, SqlDeviceStoreError> {
        let bytes = rmp_serde::to_vec_named(bindings)?;
        let payload = match &self.crypto {
            Some(crypto) => crypto.seal_bound(
                BoundFormat::DEVICE_BINDINGS,
                &device_row_id(tenant_id, device_id),
                &bytes,
            )?,
            None => bytes,
        };
        Ok(BASE64.encode(payload))
    }

    /// Deserialise (and optionally decrypt) the bindings vector.
    /// An empty column, as a row from before the bindings column may hold,
    /// is no bindings to a plaintext codec, and to an encrypting one while
    /// its [`LegacyBlobs`](crate::session::crypto::LegacyBlobs) policy reads
    /// blobs that name no row. Any other encrypting codec refuses it.
    pub fn decode(
        &self,
        tenant_id: &str,
        device_id: &str,
        stored: &str,
    ) -> Result<Vec<DeviceBinding>, SqlDeviceStoreError> {
        self.decode_checked(tenant_id, device_id, stored)
            .map(|(bindings, _)| bindings)
    }

    /// Like [`decode`](Self::decode), and also reports whether the reader
    /// should re-seal the stored blob: it is bound to its row (the format of
    /// 0.11.0, or the current format under the previous key) but not in the
    /// form a write seals. A blob of the earlier format whose row ids hold a
    /// zero byte could have been sealed for another pair of ids with the same
    /// joined form, so it is not re-sealed either. A blob without any binding, read under the
    /// [`LegacyBlobs`](crate::session::crypto::LegacyBlobs) window, is not
    /// re-sealed by a read: the bindings name no device or tenant, so nothing
    /// in the plaintext can confirm the blob belongs to the row it sits
    /// under, and a re-seal would bind a copy from another device's row to
    /// this one for good. The row's next bindings write seals what the
    /// application holds. An empty column and a plaintext codec are never
    /// re-sealed.
    pub fn decode_checked(
        &self,
        tenant_id: &str,
        device_id: &str,
        stored: &str,
    ) -> Result<(Vec<DeviceBinding>, bool), SqlDeviceStoreError> {
        if self.reads_as_none(stored) {
            return Ok((Vec::new(), false));
        }
        let opened = self.open(tenant_id, device_id, stored, SessionCrypto::open_bound)?;
        Ok((
            rmp_serde::from_slice(&opened.plaintext)?,
            opened.stale && opened.proven,
        ))
    }

    /// Whether `stored` is an empty column that this codec reads as no
    /// bindings (see [`decode`](Self::decode)).
    fn reads_as_none(&self, stored: &str) -> bool {
        stored.is_empty()
            && self
                .crypto
                .as_ref()
                .is_none_or(SessionCrypto::legacy_blobs_readable)
    }

    /// The bindings a column holds, still encoded, and what the seal says of
    /// them, opened with `open_blob`.
    fn open(
        &self,
        tenant_id: &str,
        device_id: &str,
        stored: &str,
        open_blob: OpenBlob,
    ) -> Result<OpenedBindings, SqlDeviceStoreError> {
        let payload = BASE64
            .decode(stored)
            .map_err(|_| SqlDeviceStoreError::Crypto(CryptoError::Failed))?;
        let Some(crypto) = &self.crypto else {
            return Ok(OpenedBindings {
                plaintext: payload,
                stale: false,
                proven: true,
            });
        };
        let opened = open_blob(
            crypto,
            BoundFormat::DEVICE_BINDINGS,
            &device_row_id(tenant_id, device_id),
            &[(
                BoundFormat::DEVICE_BINDINGS_V1,
                device_row_id_v1(tenant_id, device_id),
            )],
            &payload,
        )?;
        Ok(OpenedBindings {
            plaintext: opened.plaintext,
            stale: opened.stale,
            proven: match opened.binding {
                Binding::Current => true,
                // The earlier format joined the ids with a zero byte, so it
                // names the row unambiguously only when neither id holds one.
                Binding::Earlier => !tenant_id.contains('\0') && !device_id.contains('\0'),
                Binding::Unbound => false,
            },
        })
    }

    /// What to store in place of `stored`, for the re-seal of every row: the
    /// same bindings in the current form under the current key, with the
    /// curve of each device key named.
    pub fn renew(
        &self,
        tenant_id: &str,
        device_id: &str,
        stored: &str,
    ) -> Result<Renewal, SqlDeviceStoreError> {
        if self.reads_as_none(stored) {
            return Ok(match self.crypto {
                Some(_) => Renewal::Legacy,
                None => Renewal::Current,
            });
        }
        let opened = self.open(
            tenant_id,
            device_id,
            stored,
            SessionCrypto::open_bound_or_earlier,
        )?;
        if !opened.proven {
            return Ok(Renewal::Legacy);
        }
        let (bindings, named) = bindings_with_curves(&opened.plaintext)?;
        if !opened.stale && !named {
            return Ok(Renewal::Current);
        }
        self.encode(tenant_id, device_id, &bindings)
            .map(Renewal::Due)
    }
}

/// A bindings column as [`BindingsCodec::open`] opened it.
struct OpenedBindings {
    /// The encoded bindings.
    plaintext: Vec<u8>,
    /// The blob is not in the form a write seals.
    stale: bool,
    /// The seal proves the blob belongs to the row it was read from.
    proven: bool,
}

/// What [`BindingsCodec::renew`] says of a bindings column.
pub(crate) enum Renewal {
    /// It is as a write would store it.
    Current,
    /// It is a legacy blob, or empty, and does not prove which row it
    /// belongs to: it is left for the device's next write.
    Legacy,
    /// It should be replaced with this.
    Due(String),
}
