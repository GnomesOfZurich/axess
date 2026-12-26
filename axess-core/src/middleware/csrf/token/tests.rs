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
    assert!(!validate_token(
        &unlabelled,
        SESSION_KEY,
        &TokenKey::new(&KEY)
    ));
    assert!(!validate_pair(
        Some(&unlabelled),
        Some(&unlabelled),
        SESSION_KEY,
        &TokenKey::new(&KEY)
    ));
}

/// A minted token is the nonce and the HMAC over `axess.csrf.v2`, a zero
/// byte, the nonce and the session's key, and it validates.
#[test]
fn a_minted_tag_is_the_hmac_over_the_label_the_nonce_and_the_session_key() {
    let rng = crate::testing::mock_random::MockRng::new(3);
    let minted = mint_token(SESSION_KEY, &TokenKey::new(&KEY), &rng);
    let bytes = URL_SAFE_NO_PAD.decode(&minted).expect("a base64url token");
    let nonce: [u8; TOKEN_NONCE_BYTES] = bytes[..TOKEN_NONCE_BYTES].try_into().expect("a nonce");
    assert_eq!(minted, token_with_prefix(&nonce, b"axess.csrf.v2\0"));
    assert!(validate_token(&minted, SESSION_KEY, &TokenKey::new(&KEY)));
}

/// A token is exactly its nonce and tag: text of any other length, padded or
/// not base64, is refused. That holds for a valid token with more text after
/// it, whose first bytes are a nonce and its tag.
#[test]
fn a_token_of_any_other_length_is_refused() {
    let key = TokenKey::new(&KEY);
    let rng = crate::testing::mock_random::MockRng::new(4);
    let minted = mint_token(SESSION_KEY, &key, &rng);
    assert!(validate_token(&minted, SESSION_KEY, &key));
    for more in 1..200 {
        let longer = format!("{minted}{}", "A".repeat(more));
        assert!(!validate_token(&longer, SESSION_KEY, &key), "{longer}");
    }
    for length in 0..200 {
        let other = "A".repeat(length);
        assert!(!validate_token(&other, SESSION_KEY, &key), "{length}");
        for longer in [format!("{minted}{other}="), format!("{other}={minted}")] {
            assert!(!validate_token(&longer, SESSION_KEY, &key), "{longer}");
        }
    }
}
