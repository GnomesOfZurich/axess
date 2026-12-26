//! Per-record subkeys: the seal that is not bounded by the random-nonce limit.
//!
//! Compiled exactly where [`BoundFormat`](super::BoundFormat) and the bound
//! seal and open are: with a store, and in a test build of the session crypto
//! (which `delegated-stored-encrypted` compiles without a store).
//!
//! AES-GCM under one key with random 96-bit nonces must stay below about 2^32
//! seals (NIST SP 800-38D, section 8.3). A bound blob is instead sealed under
//! a key derived for that one record,
//!
//! ```text
//! subkey = HMAC-SHA256(key, "axess.subkey.v1" || 0x00 || salt || aad)
//! blob   = magic' || salt (16 bytes) || AES-256-GCM(subkey, nonce = 0, aad)
//! ```
//!
//! where `key` is the derivation key expanded from the configured key (see
//! "Key separation" in the `keys` module), never the configured key itself
//! except to re-seal a blob 0.20.0 sealed that way (see the `earlier`
//! module), and
//! where `salt` is drawn fresh for every seal. The subkey encrypts exactly one
//! message, so a fixed nonce is safe and the per-key budget never applies; the
//! only collision that matters is two seals of one row id drawing the same
//! 128-bit salt. The record's AAD (format label and row id) is part of the
//! derivation, so a blob also opens only under the row it was sealed for.
//! The marker `magic'` is the format's marker with the top two bits of its
//! last byte set (the top bit alone for a blob 0.20.0 sealed
//! with subkeys derived under the configured key itself), so a reader tells
//! the layouts apart before decrypting.

use crate::session::hmac::HmacSha256;
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use axess_rng::SecureRng;
use hmac::Mac;
use zeroize::Zeroizing;

/// The seal or open failed: a wrong key, row or salt, or a damaged blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SubkeyError;

/// Length of the per-record salt.
pub(crate) const SALT_LEN: usize = 16;

/// The shortest body a seal produces: the salt and the tag of an empty
/// plaintext.
pub(crate) const MIN_BODY_LEN: usize = SALT_LEN + crate::aead::TAG_LEN;

const DOMAIN: &[u8] = b"axess.subkey.v1";

/// The subkey for the record `(salt, aad)` under the HMAC `keyed` holds the
/// key of: a clone of that keyed state takes the record, so the key is not
/// keyed again for every record. The clone is wiped when it is finished.
pub(crate) fn derive(keyed: &HmacSha256, salt: &[u8], aad: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut mac = keyed.clone();
    mac.update(DOMAIN);
    mac.update(&[0]);
    mac.update(salt);
    mac.update(aad);
    crate::session::hmac::finalize_key(mac)
}

/// Seal `plaintext` as `salt || ciphertext` under a fresh subkey.
pub(crate) fn seal(
    keyed: &HmacSha256,
    rng: &dyn SecureRng,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, SubkeyError> {
    let mut salt = [0u8; SALT_LEN];
    rng.fill_bytes(&mut salt);
    let subkey = derive(keyed, &salt, aad);
    let cipher = Aes256Gcm::new_from_slice(&subkey[..]).map_err(|_| SubkeyError)?;
    let ciphertext = cipher
        .encrypt(
            &Nonce::default(),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| SubkeyError)?;
    let mut out = Vec::with_capacity(SALT_LEN + ciphertext.len());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Open `salt || ciphertext` under the key `keyed` holds, or fail. A body
/// too short for [`MIN_BODY_LEN`] is refused by the caller before any key is
/// tried; here a body that cannot even hold the salt fails like any other
/// that does not authenticate.
pub(crate) fn open(keyed: &HmacSha256, aad: &[u8], body: &[u8]) -> Result<Vec<u8>, SubkeyError> {
    let (salt, ciphertext) = body.split_at_checked(SALT_LEN).ok_or(SubkeyError)?;
    let subkey = derive(keyed, salt, aad);
    let cipher = Aes256Gcm::new_from_slice(&subkey[..]).map_err(|_| SubkeyError)?;
    cipher
        .decrypt(
            &Nonce::default(),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| SubkeyError)
}
