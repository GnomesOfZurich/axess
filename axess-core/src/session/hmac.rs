//! HMAC-SHA256 type alias and constructor shared across session-bound
//! HMAC users:
//!
//! - `crate::session::binding`: fingerprint HMAC over UA / IP material.
//! - `crate::session::layer`: cookie HMAC + HKDF sub-key derivation.
//! - `crate::session::crypto`: the keys a configured encryption key is
//!   separated into (`expand_key`) and the per-record subkeys.
//! - `crate::session::refresh`: refresh-token pepper hashing.
//! - `crate::middleware::csrf`: CSRF token signing.
//! - `crate::device::fingerprint`: device-fingerprint pepper hashing.
//!
//! `new_signer` centralises the `new_from_slice(...).expect(...)` init
//! so the panic message is identical at every site and a future change
//! (e.g. tightening to a typed key newtype) lands in one place.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

/// HMAC-SHA256 instantiated for axess.
pub(crate) type HmacSha256 = Hmac<Sha256>;

/// Initialise an [`HmacSha256`] for the given key.
///
/// HMAC accepts keys of any length, so `new_from_slice` only fails on
/// internal mismatch; the `.expect` is unreachable on every supported
/// platform. Centralising the init guarantees the panic message is
/// identical at every call site.
pub(crate) fn new_signer(key: &[u8]) -> HmacSha256 {
    HmacSha256::new_from_slice(key).expect("HMAC accepts any key length")
}

/// Finish `mac` into a 32-byte key.
///
/// For a derivation whose output is itself a key: the output is written
/// into a buffer that is zeroed on drop, and the HMAC output it is copied
/// from is zeroed before this returns, so the derivation leaves no plain
/// copy of the key where it ran.
pub(crate) fn finalize_key(mac: HmacSha256) -> Zeroizing<[u8; 32]> {
    let mut tag = mac.finalize().into_bytes();
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&tag);
    tag.as_mut_slice().zeroize();
    key
}

/// HKDF-Expand (RFC 5869, section 2.3) of one 32-byte key from `prk` under
/// the label `info`.
///
/// With an output of one hash length the expansion is a single HMAC,
/// `T(1) = HMAC(prk, info || 0x01)`. The extract step is left out, as
/// section 3.3 allows for a `prk` that is already a uniformly random key of
/// the hash's length: a configured 32-byte key. Two labels give two keys
/// that are independent of each other and of `prk`. The key is returned in
/// a buffer that is zeroed on drop.
///
/// Compiled where the session crypto is, whose keys are its only use.
#[cfg(any(
    test,
    feature = "sqlite",
    feature = "sqlite-unbundled",
    feature = "postgres",
    feature = "mysql",
    feature = "valkey",
    feature = "delegated-stored-encrypted"
))]
pub(crate) fn expand_key(prk: &[u8; 32], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut mac = new_signer(prk);
    mac.update(info);
    mac.update(&[0x01]);
    finalize_key(mac)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The key a derivation finishes into is the HMAC output, in a buffer
    /// that wipes itself.
    #[test]
    fn a_derived_key_is_the_hmac_output_in_a_zeroizing_buffer() {
        let mut plain = new_signer(b"a key");
        plain.update(b"a label");
        let expected: [u8; 32] = plain.finalize().into_bytes().into();

        let mut mac = new_signer(b"a key");
        mac.update(b"a label");
        let key: Zeroizing<[u8; 32]> = finalize_key(mac);

        assert_eq!(*key, expected);
    }

    /// RFC 5869, appendix A.1 (test case 1): the expansion of its PRK under
    /// its info, whose first 32 bytes are the first block of its OKM.
    #[test]
    fn an_expanded_key_is_the_first_block_of_rfc_5869_test_case_1() {
        let prk: [u8; 32] = [
            0x07, 0x77, 0x09, 0x36, 0x2c, 0x2e, 0x32, 0xdf, 0x0d, 0xdc, 0x3f, 0x0d, 0xc4, 0x7b,
            0xba, 0x63, 0x90, 0xb6, 0xc7, 0x3b, 0xb5, 0x0f, 0x9c, 0x31, 0x22, 0xec, 0x84, 0x4a,
            0xd7, 0xc2, 0xb3, 0xe5,
        ];
        let info: [u8; 10] = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
        let okm: [u8; 32] = [
            0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36,
            0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56,
            0xec, 0xc4, 0xc5, 0xbf,
        ];
        assert_eq!(*expand_key(&prk, &info), okm);
        assert_ne!(*expand_key(&prk, b"another label"), okm);
    }

    /// The hash states an HMAC keeps its key in, and the output it finishes
    /// into, wipe themselves when dropped: each carries the marker only with
    /// the `zeroize` feature of its crate on.
    #[test]
    fn the_keyed_hash_states_are_zeroed_on_drop() {
        fn zeroed_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        zeroed_on_drop::<sha2::block_api::Sha256VarCore>();
        zeroed_on_drop::<sha1::block_api::Sha1Core>();
        zeroed_on_drop::<hmac::digest::CtOutput<HmacSha256>>();
    }
}
