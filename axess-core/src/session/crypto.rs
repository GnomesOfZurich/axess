//! AES-256-GCM encryption for session data at rest.
//!
//! Shared by the SQLite, Postgres, MySQL and Valkey session stores and by
//! the device stores. A blob a store writes carries a four-byte marker and
//! a random 16-byte salt and is sealed under a key derived for that one
//! record (see "Usage bound" below); only the direct
//! [`SessionCrypto::encrypt_with_aad`] form prefixes a random 12-byte nonce.
//! Neither runs under the configured key itself: each runs under a key of
//! its own, expanded from the configured key with HKDF under a label of its
//! own (see "Key separation" in the `keys` module), so no key is used both
//! as an AES key and as an HMAC key.
//!
//! # Key rotation
//!
//! [`SessionCrypto`] accepts an optional previous key. On decrypt, the current
//! key is tried first; if it fails, the previous key is attempted. Writes always
//! use the current key. A row sealed under the previous key is re-sealed
//! under the current one by the store that reads it (a conditional write of
//! the exact bytes it read) and by its next write, so rows move to the new
//! key as they are used. A row nothing reads stays under the previous key,
//! and a device row outlives every session, so no lapse of time alone says
//! that the key can go. Run the `reseal_earlier_rows` of each session and
//! device store after the rotation, and [`SessionCrypto::reseal_with_aad`]
//! over the blobs an application sealed itself, and retire the key when a run
//! re-seals nothing more and reports no `legacy` row, which can still be
//! under the previous key.
//!
//! # Usage bound
//!
//! The blobs the stores write (session data, device rows, device bindings)
//! are sealed under a key derived for each record from the configured key, a
//! fresh 16-byte salt and the record's row identity, so each derived key
//! encrypts exactly one message and AES-GCM's random-nonce limit (about 2^32
//! seals per key) does not apply to them. Rotate the configured key on the
//! usual schedule all the same; it has no write budget. A device blob in
//! the earlier direct layout (the configured key used directly, a random
//! nonce per seal) is a legacy blob: read only while [`LegacyBlobs`] reads
//! legacy blobs, and then re-sealed in the current layout by the same paths
//! that re-seal any other stale blob. A session blob in that layout is not
//! read at all (see "Sessions are read in the current form only" below).
//! [`SessionCrypto::encrypt_with_aad`] keeps the direct layout for callers
//! that use it themselves, and [`SessionCrypto::seals`] meters those calls.
//!
//! # Sessions are read in the current form only
//!
//! A session blob is sealed under the label `axess.session.v2` and bound to
//! its session's key: the additional authenticated data is the label, a zero
//! byte and the 32 bytes of the key. The session stores open a blob through
//! `SessionCrypto::open_current`, which reads that form (under the current
//! key, then the previous one) and nothing else. No [`LegacyBlobs`] policy
//! changes what is read: a blob without a binding opens under any row, and
//! reading one as a session would let whoever can write the store move a
//! session from one row to another.
//!
//! 0.20.0 sealed the same form with its subkeys derived under the configured
//! key itself, and marked it apart. A session or device blob that carries
//! that marker is refused as [`CryptoError::EarlierForm`] before a key is
//! tried. The stores' `reseal_earlier_rows` reads it, for the row it is
//! bound to, and writes the current form. A session stored in any other
//! form, by an older release, is not carried over; its user signs in again.
//!
//! # Device blobs from before row binding
//!
//! Every blob the stores write names the row it belongs to in its AAD (the
//! additional authenticated data of the AES-GCM seal). A device blob written
//! by an earlier release carries no marker and no binding, so it opens under
//! any row id, which is exactly what an attacker with write access to the store
//! (or a restored backup) needs to move a sealed row from one id to another.
//! The 0.11.0 device formats (`DEVICE_BINDINGS_V1`, `DEVICE_ROW_V1`) join the
//! tenant and device id with a zero byte, so two id pairs can share one AAD.
//! [`LegacyBlobs`] says what to do with both kinds:
//!
//! - [`Reject`](LegacyBlobs::Reject), the default, refuses them. A refused row
//!   reads as a decryption failure and the user signs in again (a refused
//!   device row is a decryption error from the device store).
//! - [`AcceptUntil`](LegacyBlobs::AcceptUntil) reads them until an instant
//!   (checked against the crypto's clock, see
//!   [`with_clock`](SessionCrypto::with_clock)) and refuses them afterwards.
//!   Use it for the upgrade window: the longest device lifetime you care to
//!   keep.
//! - [`Accept`](LegacyBlobs::Accept) reads them with no end date.
//!
//! The stores re-seal an accepted blob in the current format the next time the
//! row is written; a read re-seals a blob that is bound to its row and merely
//! in an older layout or under the previous key, and leaves one with no
//! binding as it is. A Valkey device row carries its own tenant and
//! device id, so one that was read through a legacy blob is also refused when
//! the ids it names differ from the key it was stored under, and it is never
//! re-sealed under the wrong key. SQL device bindings carry no identity of
//! their own, so for them the cutoff is the only protection. An empty
//! bindings column follows the policy too: it proves no row either.

pub use super::legacy_blobs::LegacyBlobs;
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use axess_clock::Clock;
use axess_rng::SecureRng;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::aead::TAG_LEN;

#[cfg(any(
    test,
    feature = "sqlite",
    feature = "sqlite-unbundled",
    feature = "postgres",
    feature = "mysql",
    feature = "valkey"
))]
mod subkey;

#[cfg(any(
    test,
    feature = "sqlite",
    feature = "sqlite-unbundled",
    feature = "postgres",
    feature = "mysql",
    feature = "valkey"
))]
mod earlier;

const NONCE_LEN: usize = 12;

mod public_reseal;

mod keys;
pub use keys::EncryptionKey;
use keys::RingKey;

/// AES-256-GCM encryption configuration with optional key rotation.
#[derive(Clone)]
pub struct SessionCrypto {
    current: Arc<RingKey>,
    previous: Option<Arc<RingKey>>,
    rng: Arc<dyn SecureRng>,
    clock: Arc<dyn Clock>,
    legacy: LegacyBlobs,
    seals: Arc<AtomicU64>,
    metrics: Arc<dyn crate::metrics::RotationMetrics>,
}

pub use super::weak_key::{WeakKeyError, is_constant_key};

/// The key of a ring a blob in the direct layout is tried under.
#[derive(Clone, Copy, PartialEq, Eq)]
enum DirectKeys {
    /// The public seal's own key.
    Public,
    /// A blob only an earlier release wrote (a device blob in the direct
    /// layout, of an earlier bound format or without a binding): the
    /// configured key itself. The public seal's key is not tried, so what
    /// an application seals with [`SessionCrypto::encrypt_with_aad`] never
    /// opens as a row.
    #[cfg(any(
        test,
        all(
            feature = "device",
            any(
                feature = "sqlite",
                feature = "sqlite-unbundled",
                feature = "postgres",
                feature = "mysql",
                feature = "valkey"
            )
        )
    ))]
    Earlier,
}

/// Error from encrypt/decrypt operations.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    /// The seal or the open failed: a wrong key, row or AAD, a damaged blob,
    /// or one in a form that is not read.
    #[error("session encryption/decryption error")]
    Failed,
    /// The stored blob is one an earlier release sealed in a form that is no
    /// longer read. It is not damaged, and the row it sits in is kept: the
    /// store's `reseal_earlier_rows` brings it to the current form, and
    /// [`SessionCrypto::reseal_with_aad`] what an application sealed itself.
    #[error(
        "the blob is in the form an earlier release sealed, which is no longer read: \
         carry it over with the store's `reseal_earlier_rows`, or with \
         `SessionCrypto::reseal_with_aad` where the application sealed it"
    )]
    EarlierForm,
}

impl SessionCrypto {
    /// Choose whether blobs written before row binding are read. See
    /// [`LegacyBlobs`]; the default is [`LegacyBlobs::Reject`].
    pub fn with_legacy_blobs(mut self, policy: LegacyBlobs) -> Self {
        self.legacy = policy;
        self
    }

    /// Report to `sink` each time a blob opens only under the previous key
    /// (see [`RotationMetrics::encryption_key_fallback`](crate::metrics::RotationMetrics::encryption_key_fallback)).
    /// Get the sink from
    /// [`MetricSinks::rotation`](crate::metrics::MetricSinks::rotation).
    pub fn with_metrics(mut self, sink: Arc<dyn crate::metrics::RotationMetrics>) -> Self {
        self.metrics = sink;
        self
    }

    /// Inject the clock that [`LegacyBlobs::AcceptUntil`] is checked against
    /// (default: [`axess_clock::SystemClock`]).
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// True while blobs from before row binding may still be read. Only the
    /// device stores ask: a session is read in the current form only.
    #[cfg(any(
        test,
        all(
            feature = "device",
            any(
                feature = "sqlite",
                feature = "sqlite-unbundled",
                feature = "postgres",
                feature = "mysql",
                feature = "valkey"
            )
        )
    ))]
    pub(crate) fn legacy_blobs_readable(&self) -> bool {
        match self.legacy {
            LegacyBlobs::Reject => false,
            LegacyBlobs::AcceptUntil(until) => self.clock.now() < until,
            LegacyBlobs::Accept => true,
        }
    }

    /// Seals made with [`encrypt_with_aad`](Self::encrypt_with_aad) since this
    /// configuration was created, shared by its clones: the number to meter
    /// against the random-nonce budget described there.
    ///
    /// The stores' own blobs (sessions and device rows) are sealed under a
    /// per-record subkey and are not counted, because the budget does not
    /// apply to them; only a caller that uses `encrypt_with_aad` directly
    /// spends it. Per process: add the counts of every replica sharing the key.
    pub fn seals(&self) -> u64 {
        self.seals.load(Ordering::Relaxed)
    }

    /// Swap the RNG used for nonce generation. Production code keeps the
    /// default [`axess_rng::SystemRng`]; DST suites pass a seeded `MockRng` to drive
    /// nonce sequences deterministically.
    pub fn with_rng(mut self, rng: Arc<dyn SecureRng>) -> Self {
        self.rng = rng;
        self
    }

    /// Seal with an empty AAD under the configured key itself, as a release
    /// before row binding did. Kept for writing pre-binding fixtures; a blob
    /// sealed this way is not bound to its row.
    #[cfg(test)]
    pub(crate) fn encrypt_unbound(&self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.seal_as_earlier_release(&[], plaintext)
    }

    /// `nonce || ciphertext` under the configured key itself: the direct
    /// layout as an earlier release sealed it. For tests that plant what
    /// such a release wrote.
    #[cfg(test)]
    pub(crate) fn seal_as_earlier_release(
        &self,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        seal_under(&self.current.configured.0, &*self.rng, aad, plaintext)
    }

    /// Encrypt plaintext with AES-256-GCM, authenticating `aad` alongside it.
    /// Returns `nonce || ciphertext`. The same `aad` must be supplied to
    /// [`decrypt_with_aad`](Self::decrypt_with_aad); the AAD itself is not
    /// stored in the output.
    ///
    /// The seal runs under a key expanded from the configured key for this
    /// layout alone, never under the configured key itself.
    ///
    /// Each call draws a random 96-bit nonce under the one session key. NIST
    /// SP 800-38D (section 8.3) caps random-nonce AES-GCM at 2^32
    /// invocations per key, where the probability that any two nonces
    /// collide is about 2^-32; a repeated nonce reveals the XOR of two
    /// plaintexts and lets an attacker forge tags. At 1,000 calls a second
    /// the budget lasts about 50 days. Count calls with
    /// [`seals`](Self::seals) and rotate the key (`with_previous_key` keeps
    /// old rows readable) well inside that window; the budget is per key, not
    /// per process, so every replica sharing the key draws on it. The stores
    /// do not spend it: their session and device blobs are sealed under a
    /// per-record subkey (see the module documentation). The `aes-gcm` crate
    /// performs constant-time authentication tag comparison internally during
    /// decryption.
    ///
    /// An empty `aad` is refused: a blob sealed with none opens as a
    /// pre-binding row of any id wherever legacy blobs are read.
    pub fn encrypt_with_aad(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if aad.is_empty() {
            return Err(CryptoError::Failed);
        }
        self.seal_direct(aad, plaintext)
    }

    /// The seal behind [`encrypt_with_aad`](Self::encrypt_with_aad), which
    /// accepts any `aad` including the empty one, for fixtures that write
    /// pre-binding blobs.
    pub(crate) fn seal_direct(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.seals.fetch_add(1, Ordering::Relaxed);
        seal_under(&self.current.direct, &*self.rng, aad, plaintext)
    }

    /// Open a pre-binding blob (empty AAD) under the configured key itself,
    /// the only key a release before row binding sealed one under. Used only
    /// for the legacy read path of the device formats.
    #[cfg(any(
        test,
        all(
            feature = "device",
            any(
                feature = "sqlite",
                feature = "sqlite-unbundled",
                feature = "postgres",
                feature = "mysql",
                feature = "valkey"
            )
        )
    ))]
    pub(crate) fn decrypt_unbound(&self, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.decrypt_with_aad_reporting(&[], data, DirectKeys::Earlier)
            .map(|(plaintext, _)| plaintext)
    }

    /// Decrypt `nonce || ciphertext` that was sealed with the same `aad`.
    /// Tries the current key first, then the previous key. A mismatched
    /// `aad` fails authentication exactly like a wrong key. A blob shorter
    /// than a nonce and a tag (28 bytes, what an empty plaintext seals to)
    /// is refused before either key is tried.
    ///
    /// # Errors
    ///
    /// [`CryptoError::EarlierForm`] for what
    /// [`encrypt_with_aad`](Self::encrypt_with_aad) sealed in 0.20.0 or
    /// before, under the configured key itself: carry it over with
    /// [`reseal_with_aad`](Self::reseal_with_aad).
    /// [`CryptoError::Failed`] for anything else that does not open.
    pub fn decrypt_with_aad(&self, aad: &[u8], data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if let Some((plaintext, _)) = self.open_direct(aad, data, DirectKeys::Public) {
            return Ok(plaintext);
        }
        // Asked before the failure is logged: a blob in the earlier form is
        // neither damaged nor under another key, which the log would say.
        if self.open_public_seal_of_0_20(aad, data).is_some() {
            return Err(CryptoError::EarlierForm);
        }
        Err(self.unopened(data))
    }

    /// [`open_direct`](Self::open_direct), and the failure logged when no
    /// configured key opens the blob.
    fn decrypt_with_aad_reporting(
        &self,
        aad: &[u8],
        data: &[u8],
        keys: DirectKeys,
    ) -> Result<(Vec<u8>, bool), CryptoError> {
        self.open_direct(aad, data, keys)
            .ok_or_else(|| self.unopened(data))
    }

    /// Open a blob in the direct layout under the one of its `keys` each
    /// ring key holds, and say whether the plaintext was opened with the
    /// previous key rather than the current one; `None` when neither opens
    /// it.
    ///
    /// A blob that needed the previous key is not at rest under the current
    /// one; the caller re-seals it, so the previous key can be dropped once
    /// every blob has been read or written.
    fn open_direct(&self, aad: &[u8], data: &[u8], keys: DirectKeys) -> Option<(Vec<u8>, bool)> {
        // The shortest blob a seal produces is a nonce and the tag of an
        // empty plaintext. Anything shorter was never sealed, so it is
        // refused here, before a key is tried or a rotation fallback logged.
        if data.len() < NONCE_LEN + TAG_LEN {
            return None;
        }

        let (nonce, ciphertext) = data.split_at(NONCE_LEN);
        let open = |ring: &RingKey| {
            let key = match keys {
                DirectKeys::Public => &ring.direct,
                #[cfg(any(
                    test,
                    all(
                        feature = "device",
                        any(
                            feature = "sqlite",
                            feature = "sqlite-unbundled",
                            feature = "postgres",
                            feature = "mysql",
                            feature = "valkey"
                        )
                    )
                ))]
                DirectKeys::Earlier => &ring.configured.0,
            };
            open_under(key, nonce, aad, ciphertext)
        };

        if let Some(plaintext) = open(&self.current) {
            return Some((plaintext, false));
        }
        let previous = self.previous.as_ref()?;
        tracing::warn!(
            "session decryption failed with current key; trying previous key (rotation fallback)"
        );
        let plaintext = open(previous)?;
        tracing::debug!("session decrypted with previous (rotated) key");
        self.metrics.encryption_key_fallback();
        Some((plaintext, true))
    }

    /// The error for `data`, a blob in the direct layout that no configured
    /// key opens, logged unless it is too short to have been sealed.
    fn unopened(&self, data: &[u8]) -> CryptoError {
        if data.len() < NONCE_LEN + TAG_LEN {
            return CryptoError::Failed;
        }
        if self.previous.is_some() {
            tracing::warn!(
                "session decryption also failed with previous key; possible data corruption or key mismatch"
            );
        } else {
            tracing::warn!(
                "session decryption failed with current key and no previous key configured"
            );
        }
        CryptoError::Failed
    }
}

/// `nonce || ciphertext`: AES-256-GCM under `key` with a random nonce.
fn seal_under(
    key: &[u8; 32],
    rng: &dyn SecureRng,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = Aes256Gcm::new_from_slice(&key[..]).map_err(|_| CryptoError::Failed)?;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::try_from(&nonce_bytes[..]).map_err(|_| CryptoError::Failed)?;
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Failed)?;
    let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// The AES-256-GCM open of `ciphertext` under `key` and `nonce`, or `None`.
fn open_under(key: &[u8; 32], nonce: &[u8], aad: &[u8], ciphertext: &[u8]) -> Option<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(&key[..]).ok()?;
    let nonce = Nonce::try_from(nonce).ok()?;
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .ok()
}

#[cfg(any(
    test,
    feature = "sqlite",
    feature = "sqlite-unbundled",
    feature = "postgres",
    feature = "mysql",
    feature = "valkey"
))]
/// A storage context whose encrypted blobs are bound to the row they live in.
///
/// A sealed blob is `magic' || salt || ciphertext`, under a key derived for
/// the record (see `subkey`), where `magic'` is the format's marker with the
/// top two bits of its last byte set and the AES-GCM
/// additional authenticated data is `label || 0x00 || row_id`. The same
/// layout with the top bit alone set is the earlier per-record-subkey
/// layout, whose subkeys were derived under the configured key itself: only
/// a re-seal reads it. The earlier direct layout,
/// `magic || nonce || ciphertext` under the configured key itself, is a
/// legacy blob. The row id is
/// not stored in the blob; it is supplied again on open, so a blob copied into
/// a row with a different id fails authentication. A row id made of several
/// parts is length-prefixed (see `device_row_id`) so two different part
/// lists can never concatenate to the same bytes.
#[derive(Clone, Copy)]
pub(crate) struct BoundFormat {
    /// Four-byte format marker. A sealed blob starts with it, with the top
    /// two bits of the last byte set for the per-record-subkey layout and
    /// the top bit alone for that layout as an earlier release wrote it.
    magic: [u8; 4],
    /// Domain-separation label authenticated as part of the AAD.
    label: &'static [u8],
}

#[cfg(any(
    test,
    feature = "sqlite",
    feature = "sqlite-unbundled",
    feature = "postgres",
    feature = "mysql",
    feature = "valkey"
))]
impl BoundFormat {
    /// Session data, bound to the 32 bytes of the session's key.
    ///
    /// The second session format. The first (`AXS\x01`,
    /// `axess.session.v1`) bound a blob to the 16 bytes of the session id;
    /// what the row id is has changed, so the label and the marker moved
    /// with it, as they did for the device formats below. A blob of the
    /// first format is not a session: the stores open sessions through
    /// [`SessionCrypto::open_current`], which reads this format only.
    pub(crate) const SESSION: Self = Self {
        magic: *b"AXS\x02",
        label: b"axess.session.v2",
    };

    /// The first session format, which bound a blob to the 16 bytes of the
    /// session id. No code reads it; tests plant it as an earlier release
    /// wrote it.
    #[cfg(test)]
    pub(crate) const SESSION_V1: Self = Self {
        magic: *b"AXS\x01",
        label: b"axess.session.v1",
    };

    /// Device bindings, bound to the tenant and device id (length-prefixed).
    #[cfg(any(
        test,
        all(
            feature = "device",
            any(
                feature = "sqlite",
                feature = "sqlite-unbundled",
                feature = "postgres",
                feature = "mysql"
            )
        )
    ))]
    pub(crate) const DEVICE_BINDINGS: Self = Self {
        magic: *b"AXD\x02",
        label: b"axess.device-bindings.v2",
    };

    /// The device-bindings format of 0.11.0: the tenant and device id were
    /// joined with a single zero byte. Still read, and replaced by
    /// [`DEVICE_BINDINGS`](Self::DEVICE_BINDINGS) on the next write.
    #[cfg(any(
        test,
        all(
            feature = "device",
            any(
                feature = "sqlite",
                feature = "sqlite-unbundled",
                feature = "postgres",
                feature = "mysql"
            )
        )
    ))]
    pub(crate) const DEVICE_BINDINGS_V1: Self = Self {
        magic: *b"AXD\x01",
        label: b"axess.device-bindings.v1",
    };

    /// A whole device row in the Valkey store, bound to the tenant and
    /// device id (length-prefixed).
    #[cfg(all(feature = "device", feature = "valkey"))]
    pub(crate) const DEVICE_ROW: Self = Self {
        magic: *b"AXR\x02",
        label: b"axess.device-row.v2",
    };

    /// The device-row format of 0.11.0 (zero-byte joined ids). Still read.
    #[cfg(all(feature = "device", feature = "valkey"))]
    pub(crate) const DEVICE_ROW_V1: Self = Self {
        magic: *b"AXR\x01",
        label: b"axess.device-row.v1",
    };

    /// The marker of the per-record-subkey layout: this format's marker with
    /// the top two bits of its last byte set.
    fn subkeyed_magic(&self) -> [u8; 4] {
        let mut magic = self.magic;
        magic[3] |= 0xC0;
        magic
    }

    /// The marker of the per-record-subkey layout as an earlier release
    /// wrote it, its subkeys derived under the configured key itself: this
    /// format's marker with the top bit of its last byte set.
    fn earlier_subkeyed_magic(&self) -> [u8; 4] {
        let mut magic = self.magic;
        magic[3] |= 0x80;
        magic
    }

    /// True when `data` starts with this format's marker, in any layout.
    #[cfg(test)]
    pub(crate) fn marks(&self, data: &[u8]) -> bool {
        data.starts_with(&self.magic)
            || data.starts_with(&self.subkeyed_magic())
            || data.starts_with(&self.earlier_subkeyed_magic())
    }

    /// AAD bytes: `label || 0x00 || row_id`.
    pub(crate) fn aad(&self, row_id: &[u8]) -> Vec<u8> {
        let mut aad = Vec::with_capacity(self.label.len() + 1 + row_id.len());
        aad.extend_from_slice(self.label);
        aad.push(0);
        aad.extend_from_slice(row_id);
        aad
    }
}

/// Row identity of a device row: each of the tenant and device id as a
/// big-endian `u32` length followed by its UTF-8 bytes.
#[cfg(any(
    test,
    all(
        feature = "device",
        any(
            feature = "sqlite",
            feature = "sqlite-unbundled",
            feature = "postgres",
            feature = "mysql",
            feature = "valkey"
        )
    )
))]
pub(crate) fn device_row_id(tenant: &str, device: &str) -> Vec<u8> {
    let mut id = Vec::with_capacity(8 + tenant.len() + device.len());
    for part in [tenant, device] {
        id.extend_from_slice(&crate::length_prefix::length_prefix(part.len()));
        id.extend_from_slice(part.as_bytes());
    }
    id
}

/// The row identity the 0.11.0 device formats bound: tenant and device id
/// joined with one zero byte. Kept only to read those rows.
#[cfg(any(
    test,
    all(
        feature = "device",
        any(
            feature = "sqlite",
            feature = "sqlite-unbundled",
            feature = "postgres",
            feature = "mysql",
            feature = "valkey"
        )
    )
))]
pub(crate) fn device_row_id_v1(tenant: &str, device: &str) -> Vec<u8> {
    let mut id = Vec::with_capacity(tenant.len() + 1 + device.len());
    id.extend_from_slice(tenant.as_bytes());
    id.push(0);
    id.extend_from_slice(device.as_bytes());
    id
}

#[cfg(any(
    test,
    feature = "sqlite",
    feature = "sqlite-unbundled",
    feature = "postgres",
    feature = "mysql",
    feature = "valkey"
))]
/// Result of [`SessionCrypto::open_current`] and
/// [`SessionCrypto::open_bound`].
pub(crate) struct Opened {
    /// The decrypted plaintext.
    pub(crate) plaintext: Vec<u8>,
    /// True when the blob is not at rest in the current form: a
    /// current-format blob that only the previous key opened, and for
    /// `open_bound` also the earlier direct layout, an earlier bound format
    /// or no marker and no binding at all. The caller re-seals it, unless its `binding` is
    /// [`Binding::Unbound`].
    pub(crate) stale: bool,
    /// How the blob was bound to its row when it was sealed. Read by the
    /// device stores, which also read earlier forms.
    #[cfg(any(
        test,
        all(
            feature = "device",
            any(
                feature = "sqlite",
                feature = "sqlite-unbundled",
                feature = "postgres",
                feature = "mysql",
                feature = "valkey"
            )
        )
    ))]
    pub(crate) binding: Binding,
}

/// How a blob [`SessionCrypto::open_bound`] opened was bound to its row.
#[cfg(any(
    test,
    all(
        feature = "device",
        any(
            feature = "sqlite",
            feature = "sqlite-unbundled",
            feature = "postgres",
            feature = "mysql",
            feature = "valkey"
        )
    )
))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Binding {
    /// Sealed under the current format's binding for this row.
    Current,
    /// Sealed under an earlier bound format, whose row ids can be ambiguous.
    /// The blob carries no proof of which row it was sealed for, so a caller
    /// that can read the row's identity out of the plaintext must compare it
    /// with the key the row was stored under.
    Earlier,
    /// Sealed under the empty AAD: no binding at all, so it opens under any
    /// row id. A read must not re-seal it, because that would bind a blob
    /// copied from another row to the row it was found under for good; the
    /// row's next write seals what the application holds. A caller that can
    /// check the row's identity in the plaintext (as for
    /// [`Earlier`](Self::Earlier)) may re-seal after the check.
    Unbound,
}

#[cfg(any(
    test,
    feature = "sqlite",
    feature = "sqlite-unbundled",
    feature = "postgres",
    feature = "mysql",
    feature = "valkey"
))]
mod bound;
#[cfg(all(
    feature = "device",
    any(
        feature = "sqlite",
        feature = "sqlite-unbundled",
        feature = "postgres",
        feature = "mysql",
        feature = "valkey"
    )
))]
pub(crate) use bound::OpenBlob;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod bound_tests;

#[cfg(test)]
mod subkey_tests;

#[cfg(test)]
mod metrics_tests;

#[cfg(test)]
mod key_tests;

#[cfg(test)]
mod short_body_tests;

#[cfg(test)]
mod separation_tests;
