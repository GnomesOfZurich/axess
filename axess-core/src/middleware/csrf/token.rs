//! Minting and checking of CSRF tokens:
//! `nonce || HMAC(key, "axess.csrf.v2" || 0x00 || nonce || session_key)`.
//!
//! The label before the nonce separates the tag from every other HMAC the
//! same key could compute, so a tag made for another use (an adopter's own
//! MAC under a key it also hands the CSRF layer, or a key derived for
//! something else) is not a CSRF tag. A token minted by an earlier release,
//! whose tag had no label, is refused: a form rendered before an upgrade
//! fails once, and its page reloads.

use super::TOKEN_NONCE_BYTES;
use crate::session::hmac::{HmacSha256, new_signer};
use axess_rng::SecureRng;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::Mac;
use subtle::ConstantTimeEq;

/// The domain label the tag input starts with: a name, a version and a zero
/// byte that ends it.
const TAG_LABEL: &[u8] = b"axess.csrf.v2\0";

/// A token's bytes: the nonce and its tag.
const TOKEN_BYTES: usize = TOKEN_NONCE_BYTES + 32;

/// The CSRF signing key, as the HMAC state keyed with it: a tag then costs
/// the hash of its message and not of its key. The state wipes itself on drop.
pub(super) struct TokenKey(HmacSha256);

impl TokenKey {
    pub(super) fn new(signing_key: &[u8; 32]) -> Self {
        Self(new_signer(signing_key))
    }
}

pub(super) fn mint_token(session_key: &[u8], key: &TokenKey, rng: &dyn SecureRng) -> String {
    let mut nonce = [0u8; TOKEN_NONCE_BYTES];
    rng.fill_bytes(&mut nonce);
    let tag = compute_tag(&nonce, session_key, key);
    let mut combined = [0u8; TOKEN_BYTES];
    combined[..TOKEN_NONCE_BYTES].copy_from_slice(&nonce);
    combined[TOKEN_NONCE_BYTES..].copy_from_slice(&tag);
    URL_SAFE_NO_PAD.encode(combined)
}

fn compute_tag(nonce: &[u8], session_key: &[u8], key: &TokenKey) -> [u8; 32] {
    // MAC over `TAG_LABEL || nonce || session_key`. Binding the session's
    // key into the tag is what makes a token minted under one session fail
    // validation under another: the nonce is echoed in the token but the key is not, so an
    // attacker cannot recompute the tag for a different session without the
    // key. The nonce has a fixed length (`TOKEN_NONCE_BYTES`), so the
    // concatenation is unambiguous and needs no separator; the label ends in
    // a zero byte, which the label itself does not contain.
    let mut mac = key.0.clone();
    mac.update(TAG_LABEL);
    mac.update(nonce);
    mac.update(session_key);
    mac.finalize().into_bytes().into()
}

pub(super) fn validate_token(token: &str, session_key: &[u8], key: &TokenKey) -> bool {
    // The decoder asks for room in whole groups of three; a longer token does
    // not fit and is refused unread.
    let mut bytes = [0u8; TOKEN_BYTES.next_multiple_of(3)];
    if URL_SAFE_NO_PAD.decode_slice(token, &mut bytes) != Ok(TOKEN_BYTES) {
        return false;
    }
    let (nonce, tag) = bytes[..TOKEN_BYTES].split_at(TOKEN_NONCE_BYTES);
    let expected = compute_tag(nonce, session_key, key);
    expected.ct_eq(tag).into()
}

/// The double-submit check: the cookie and the presented token are equal and
/// the token verifies against the signing key and `session_key`.
pub(super) fn validate_pair(
    cookie_token: Option<&str>,
    presented: Option<&str>,
    session_key: &[u8],
    key: &TokenKey,
) -> bool {
    let (Some(c), Some(p)) = (cookie_token, presented) else {
        return false;
    };
    if c.is_empty() || p.is_empty() {
        return false;
    }
    // Cookie and presented must match exactly (double-submit) AND the token
    // must verify against the signing key *and* the current session key (so an
    // attacker who can set cookies cannot inject a self-chosen value, and a
    // token stolen from another session cannot be replayed here).
    bool::from(c.as_bytes().ct_eq(p.as_bytes())) && validate_token(c, session_key, key)
}

#[cfg(test)]
mod tests;
