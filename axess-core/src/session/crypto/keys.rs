//! The keys a [`SessionCrypto`] seals under, and the constructors that take
//! one.
//!
//! A key is copied once, into a buffer that is zeroed on drop. A public
//! constructor takes the 32 bytes by value and zeroes the copy it was handed
//! before it returns. The constructors of this crate that build a
//! `SessionCrypto` for a store hand their key on by reference, so no frame
//! between the caller and that buffer keeps a copy. The caller's own copy is
//! the caller's to wipe.
//!
//! # Key separation
//!
//! The configured key is not a key of any new seal. Each configured key
//! (the current one, and the previous one after a rotation) is expanded
//! with HKDF-Expand under two labels into two keys, each held in a buffer
//! zeroed on drop: the AES-256-GCM key of the direct layout
//! ([`SessionCrypto::encrypt_with_aad`]) and the HMAC key the per-record
//! subkeys are derived under. No key is then used both as an AES key and as
//! an HMAC key.
//!
//! The subkey HMAC is kept keyed, once under the derivation key and once
//! under the configured key for the earlier layout, so a derivation clones a
//! keyed state instead of keying a new one. A kept state holds what stands
//! in for its key; hmac's `zeroize` feature, which the workspace turns on,
//! wipes it when the ring key is dropped, as it wipes every clone.
//!
//! The configured key itself is kept only to read what an earlier release
//! sealed under it: the earlier per-record-subkey layout, the direct layout
//! and blobs without a binding, and the output of the public seal.

use super::{LegacyBlobs, SessionCrypto, WeakKeyError, is_constant_key};
use crate::session::hmac::expand_key;
#[cfg(any(
    test,
    feature = "sqlite",
    feature = "sqlite-unbundled",
    feature = "postgres",
    feature = "mysql",
    feature = "valkey"
))]
use crate::session::hmac::{HmacSha256, new_signer};
use crate::session::weak_key::refuse_constant_key;
use axess_clock::SystemClock;
use axess_rng::SystemRng;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use zeroize::{Zeroize, Zeroizing};

/// A configured 32-byte key, held in a buffer that is zeroed when it is
/// dropped.
#[derive(Clone)]
pub struct EncryptionKey(pub(crate) Zeroizing<[u8; 32]>);

impl EncryptionKey {
    /// Reads the key through a reference: the only copy this makes is the
    /// one in the key's own buffer.
    pub(super) fn new(key: &[u8; 32]) -> Self {
        Self(Zeroizing::new(*key))
    }
}

/// The HKDF-Expand label of the AES-256-GCM key of the direct layout.
const DIRECT_LABEL: &[u8] = b"axess.v1.session.crypto.direct";

/// The HKDF-Expand label of the HMAC key the per-record subkeys are derived
/// under.
#[cfg(any(
    test,
    feature = "sqlite",
    feature = "sqlite-unbundled",
    feature = "postgres",
    feature = "mysql",
    feature = "valkey"
))]
const DERIVATION_LABEL: &[u8] = b"axess.v1.session.crypto.subkey";

/// One configured key and the keys it is separated into (see "Key
/// separation" in the module documentation).
pub(super) struct RingKey {
    /// The configured key: read only for what an earlier release sealed
    /// under it.
    pub(super) configured: EncryptionKey,
    /// The AES-256-GCM key of the direct layout.
    pub(super) direct: Zeroizing<[u8; 32]>,
    /// The subkey HMAC, keyed with the derivation key.
    #[cfg(any(
        test,
        feature = "sqlite",
        feature = "sqlite-unbundled",
        feature = "postgres",
        feature = "mysql",
        feature = "valkey"
    ))]
    pub(super) derivation: HmacSha256,
    /// The subkey HMAC keyed with the configured key itself, which an
    /// earlier release derived its subkeys under: read only.
    #[cfg(any(
        test,
        feature = "sqlite",
        feature = "sqlite-unbundled",
        feature = "postgres",
        feature = "mysql",
        feature = "valkey"
    ))]
    pub(super) earlier_derivation: HmacSha256,
}

impl RingKey {
    /// The configured `key` and its two expansions.
    fn new(key: &[u8; 32]) -> Self {
        Self {
            configured: EncryptionKey::new(key),
            direct: expand_key(key, DIRECT_LABEL),
            #[cfg(any(
                test,
                feature = "sqlite",
                feature = "sqlite-unbundled",
                feature = "postgres",
                feature = "mysql",
                feature = "valkey"
            ))]
            derivation: new_signer(&*expand_key(key, DERIVATION_LABEL)),
            #[cfg(any(
                test,
                feature = "sqlite",
                feature = "sqlite-unbundled",
                feature = "postgres",
                feature = "mysql",
                feature = "valkey"
            ))]
            earlier_derivation: new_signer(key),
        }
    }
}

impl SessionCrypto {
    /// Create a new crypto config with the given 32-byte key. Uses
    /// [`SystemRng`] for nonce generation; tests under DST should use
    /// [`SessionCrypto::with_rng`] to inject a deterministic RNG.
    ///
    /// The key is copied into a buffer that is zeroed on drop, and the copy
    /// handed to this call is zeroed before it returns. The caller's own
    /// copy is the caller's to wipe.
    ///
    /// # Panics
    ///
    /// On a key that is a single repeated byte (all zeros, a test
    /// placeholder). Use [`try_new`](Self::try_new) to handle the refusal.
    #[track_caller]
    pub fn new(mut key: [u8; 32]) -> Self {
        let crypto = Self::from_key(&key);
        key.zeroize();
        crypto
    }

    /// [`new`](Self::new) for a key read through a reference, so a
    /// constructor in this crate hands its key on without another copy.
    ///
    /// # Panics
    ///
    /// As [`new`](Self::new).
    #[track_caller]
    pub(crate) fn from_key(key: &[u8; 32]) -> Self {
        refuse_constant_key("session encryption key", key);
        Self::new_unchecked_inner(key)
    }

    /// [`new`](Self::new) without the constant-key check, for tests that use a
    /// placeholder key.
    #[cfg(any(test, feature = "testing"))]
    pub fn new_unchecked(mut key: [u8; 32]) -> Self {
        let crypto = Self::new_unchecked_inner(&key);
        key.zeroize();
        crypto
    }

    fn new_unchecked_inner(key: &[u8; 32]) -> Self {
        Self {
            current: Arc::new(RingKey::new(key)),
            previous: None,
            rng: Arc::new(SystemRng),
            clock: Arc::new(SystemClock),
            legacy: LegacyBlobs::default(),
            seals: Arc::new(AtomicU64::new(0)),
            metrics: Arc::new(crate::metrics::NoopMetrics),
        }
    }

    /// Like [`new`](Self::new), refusing a key that is a single repeated byte.
    ///
    /// # Errors
    ///
    /// [`WeakKeyError`] for such a key.
    pub fn try_new(mut key: [u8; 32]) -> Result<Self, WeakKeyError> {
        if is_constant_key(&key) {
            return Err(WeakKeyError);
        }
        let crypto = Self::new_unchecked_inner(&key);
        key.zeroize();
        Ok(crypto)
    }

    /// Enable key rotation: on decrypt, try the current key first, then this
    /// previous key as a fallback.
    ///
    /// # Panics
    ///
    /// On a previous key that is a single repeated byte, or that equals the
    /// current key (a rotation that takes the old key out of use never
    /// happens).
    #[track_caller]
    pub fn with_previous_key(self, mut key: [u8; 32]) -> Self {
        let crypto = self.with_previous_key_from(&key);
        key.zeroize();
        crypto
    }

    /// [`with_previous_key`](Self::with_previous_key) for a key read through
    /// a reference.
    ///
    /// # Panics
    ///
    /// As [`with_previous_key`](Self::with_previous_key).
    #[track_caller]
    pub(crate) fn with_previous_key_from(mut self, key: &[u8; 32]) -> Self {
        refuse_constant_key("previous session encryption key", key);
        assert!(
            !bool::from(subtle::ConstantTimeEq::ct_eq(
                key.as_slice(),
                self.current.configured.0.as_slice(),
            )),
            "previous session encryption key equals the current key; the rotation protects nothing"
        );
        self.previous = Some(Arc::new(RingKey::new(key)));
        self
    }
}
