//! The codecs between a stored row and what it holds, private to the crate:
//! the sealed session row, the sealed bindings column of a device, and the
//! readers the re-seal takes a device key without its curve through. The
//! fuzz crate reaches them here, under fixed keys. Nothing here is for an
//! application.

use std::sync::Arc;

use crate::device::storage::key_curve;
use crate::device::storage::sql_common::BindingsCodec;
use crate::device::types::DeviceBinding;
use crate::session::crypto::SessionCrypto;
use crate::session::data::SessionData;
use crate::session::id::SessionKey;
use crate::session::storage::session_codec::SessionCodec;

/// The codecs of the rows, sealing under one fixed key.
pub struct SealedRows {
    sessions: SessionCodec,
    bindings: BindingsCodec,
}

impl SealedRows {
    /// The codecs, drawing their salts from a generator seeded with `seed`.
    pub fn new(seed: u64) -> Self {
        let crypto =
            SessionCrypto::new_unchecked([7; 32]).with_rng(Arc::new(super::MockRng::new(seed)));
        Self {
            sessions: SessionCodec::encrypted(crypto.clone()),
            bindings: BindingsCodec::encrypted(crypto),
        }
    }

    /// The row a store writes for `data` under `key`; `None` when it does
    /// not encode.
    pub fn seal_session(&self, key: &SessionKey, data: &SessionData) -> Option<Vec<u8>> {
        self.sessions.encode_bytes(key, data).ok()
    }

    /// The session a store reads from `row`, stored under `key`; `None` when
    /// it is refused.
    pub fn open_session(&self, key: &SessionKey, row: &[u8]) -> Option<SessionData> {
        let read = self.sessions.decode_bytes_checked(key, row).ok()?;
        Some(read.data)
    }

    /// The column a store writes for `bindings` of the device `(tenant, id)`;
    /// `None` when they do not encode.
    pub fn seal_bindings(
        &self,
        tenant: &str,
        id: &str,
        bindings: &[DeviceBinding],
    ) -> Option<String> {
        self.bindings.encode(tenant, id, bindings).ok()
    }

    /// The bindings a store reads from `column` of the device `(tenant, id)`;
    /// `None` when it is refused.
    pub fn open_bindings(
        &self,
        tenant: &str,
        id: &str,
        column: &str,
    ) -> Option<Vec<DeviceBinding>> {
        self.bindings.decode(tenant, id, column).ok()
    }
}

/// The bindings the re-seal reads from MessagePack, and whether a device key
/// among them named no curve; `None` when they do not read.
pub fn read_earlier_bindings(stored: &[u8]) -> Option<(Vec<DeviceBinding>, bool)> {
    key_curve::bindings_with_curves(stored).ok()
}
