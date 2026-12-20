//! The token tag is domain-separated: it is an HMAC over a label of its own
//! before the nonce and the session's key, so a tag the same key computed
//! for another use is not a CSRF tag.

use super::*;

const KEY: [u8; 32] = [7u8; 32];
const SESSION_KEY: &[u8] = &[0x51u8; 32];

/// `nonce || HMAC(KEY, prefix || nonce || SESSION_KEY)`, encoded as a token.
fn token_with_prefix(nonce: &[u8; TOKEN_NONCE_BYTES], prefix: &[u8]) -> String {
    let mut mac = crate::hmac::new_signer(&KEY);
    mac.update(prefix);
    mac.update(nonce);
    mac.update(SESSION_KEY);
    let mut bytes = nonce.to_vec();
    bytes.extend_from_slice(&mac.finalize().into_bytes());
    URL_SAFE_NO_PAD.encode(bytes)
}

/// A tag computed over the nonce and the session's key alone, with no
/// label, is refused.
#[test]
fn a_tag_computed_without_the_domain_label_is_refused() {
    let unlabelled = token_with_prefix(&[0x2a; TOKEN_NONCE_BYTES], b"");
    assert!(!validate_token(&unlabelled, SESSION_KEY, &KEY));
    assert!(!validate_pair(
        Some(&unlabelled),
        Some(&unlabelled),
        SESSION_KEY,
        &KEY
    ));
}

/// A minted token is the nonce and the HMAC over `axess.csrf.v2`, a zero
/// byte, the nonce and the session's key, and it validates.
#[test]
fn a_minted_tag_is_the_hmac_over_the_label_the_nonce_and_the_session_key() {
    let rng = crate::testing::mock_random::MockRng::new(3);
    let minted = mint_token(SESSION_KEY, &KEY, &rng);
    let bytes = URL_SAFE_NO_PAD.decode(&minted).expect("a base64url token");
    let nonce: [u8; TOKEN_NONCE_BYTES] = bytes[..TOKEN_NONCE_BYTES].try_into().expect("a nonce");
    assert_eq!(minted, token_with_prefix(&nonce, b"axess.csrf.v2\0"));
    assert!(validate_token(&minted, SESSION_KEY, &KEY));
}
