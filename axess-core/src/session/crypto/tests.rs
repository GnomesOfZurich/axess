//! Construction, the key checks, rotation and the direct layout's open.

use super::*;

fn mixed_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    for (i, byte) in key.iter_mut().enumerate() {
        *byte = u8::try_from(i * 7 % 251).unwrap_or(0);
    }
    key
}

#[test]
fn try_new_refuses_a_key_of_one_repeated_byte() {
    assert!(SessionCrypto::try_new([0u8; 32]).is_err());
    assert!(SessionCrypto::try_new([0x42u8; 32]).is_err());
    assert!(SessionCrypto::try_new(mixed_key()).is_ok());
    assert!(is_constant_key(&[9u8; 32]) && !is_constant_key(&mixed_key()));
}

#[test]
#[should_panic(expected = "session encryption key is a single repeated byte")]
fn new_refuses_a_constant_key() {
    let _ = SessionCrypto::new([0u8; 32]);
}

#[test]
#[should_panic(expected = "previous session encryption key is a single repeated byte")]
fn with_previous_key_refuses_a_constant_key() {
    let _ = SessionCrypto::new(mixed_key()).with_previous_key([0u8; 32]);
}

#[test]
#[should_panic(expected = "equals the current key")]
fn with_previous_key_refuses_the_current_key() {
    let _ = SessionCrypto::new(mixed_key()).with_previous_key(mixed_key());
}

#[test]
fn new_unchecked_accepts_a_constant_key_and_new_a_mixed_one() {
    let _ = SessionCrypto::new_unchecked([0u8; 32]);
    let _ = SessionCrypto::new(mixed_key());
}

#[test]
fn encrypt_decrypt_roundtrip() {
    let crypto = SessionCrypto::new(crate::testing::test_key(42));
    let plaintext = b"hello session data";
    let encrypted = crypto.encrypt_unbound(plaintext).unwrap();
    let decrypted = crypto.decrypt_unbound(&encrypted).unwrap();
    assert_eq!(decrypted, plaintext);
}

#[test]
fn decrypt_wrong_key_fails() {
    let crypto1 = SessionCrypto::new(crate::testing::test_key(1));
    let crypto2 = SessionCrypto::new(crate::testing::test_key(2));
    let encrypted = crypto1.encrypt_unbound(b"secret").unwrap();
    assert!(crypto2.decrypt_unbound(&encrypted).is_err());
}

#[test]
fn key_rotation_decrypt_with_previous() {
    let old_key = crate::testing::test_key(1);
    let new_key = crate::testing::test_key(2);

    let old_crypto = SessionCrypto::new(old_key);
    let encrypted = old_crypto.encrypt_unbound(b"rotated data").unwrap();

    // New config with rotation: current = new_key, previous = old_key.
    let new_crypto = SessionCrypto::new(new_key).with_previous_key(old_key);
    let decrypted = new_crypto.decrypt_unbound(&encrypted).unwrap();
    assert_eq!(decrypted, b"rotated data");
}

#[test]
fn short_data_fails() {
    let crypto = SessionCrypto::new(crate::testing::test_key(42));
    assert!(crypto.decrypt_unbound(&[0u8; 5]).is_err());
}

/// `decrypt` with a configured previous key still uses the current
/// key first when current succeeds. Pins against an "always fall
/// through to previous" mutation that would silently re-encrypt
/// everything under the old key on the next write.
#[test]
fn key_rotation_current_key_wins_when_valid() {
    let current = crate::testing::test_key(9);
    let prev = crate::testing::test_key(1);
    let crypto = SessionCrypto::new(current).with_previous_key(prev);
    let encrypted = crypto.encrypt_unbound(b"current-key data").unwrap();
    let decrypted = crypto.decrypt_unbound(&encrypted).unwrap();
    assert_eq!(decrypted, b"current-key data");
}

/// A blob shorter than a nonce and a tag is refused, and one shorter
/// than the nonce alone is refused rather than split at a nonce it does
/// not have (which would panic). Where between those lengths the bound
/// sits, and that the shortest sealed blob opens, is pinned by
/// `tests/session_crypto_short_blob.rs`.
#[test]
fn a_blob_shorter_than_a_nonce_and_a_tag_is_refused_without_a_panic() {
    let crypto = SessionCrypto::new(crate::testing::test_key(7));
    for length in [0, NONCE_LEN - 1, NONCE_LEN, NONCE_LEN + TAG_LEN - 1] {
        assert!(
            crypto.decrypt_unbound(&vec![0u8; length]).is_err(),
            "{length} bytes"
        );
    }
}

/// `with_previous_key` must store the supplied key in `previous`,
/// not overwrite `current`. Pins the assignment direction.
#[test]
fn with_previous_key_does_not_replace_current_key() {
    let current = crate::testing::test_key(3);
    let prev = crate::testing::test_key(4);
    // Configure with prev, then encrypt; encryption uses CURRENT.
    let crypto = SessionCrypto::new(current).with_previous_key(prev);
    let encrypted = crypto.encrypt_unbound(b"under-current").unwrap();

    // A standalone instance keyed by `current` (no rotation) must
    // decrypt the ciphertext, proving encryption used `current`.
    let just_current = SessionCrypto::new(current);
    assert_eq!(
        just_current.decrypt_unbound(&encrypted).unwrap(),
        b"under-current"
    );

    // And an instance keyed only by `prev` must FAIL to decrypt;
    // confirming `with_previous_key` did not move `prev` into the
    // current slot.
    let just_prev = SessionCrypto::new(prev);
    assert!(just_prev.decrypt_unbound(&encrypted).is_err());
}
