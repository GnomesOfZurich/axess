//! HKDF sub-key derivation depends on the master key and on the info
//! label. A `hkdf_expand_subkey` or `derive_subkey` that answered a
//! constant (`[0; 32]`, `[1; 32]`) would give every deployment the same
//! cookie sub-keys and make every session forgeable; these tests fail on
//! either.

use super::*;
use crate::session::layer::Sessions;
use crate::session::store::MemorySessionStore;

/// Different master keys MUST produce different sub-keys for the
/// same info label. Kills the `replace ... -> [0; 32]` and
/// `replace ... -> [1; 32]` mutants on both `hkdf_expand_subkey`
/// and `derive_subkey`.
#[test]
fn different_masters_yield_different_subkeys() {
    let layer_a = Sessions::new(
        MemorySessionStore::new(),
        crate::testing::test_signing_key(0xAA),
        crate::MemorySessionRegistry::new().handle(),
        std::sync::Arc::new(crate::session::UnrecordedSessionEnds::quiet()),
    );
    let layer_b = Sessions::new(
        MemorySessionStore::new(),
        crate::testing::test_signing_key(0xBB),
        crate::MemorySessionRegistry::new().handle(),
        std::sync::Arc::new(crate::session::UnrecordedSessionEnds::quiet()),
    );

    let info = b"axess.test.v1";
    let key_a = layer_a.derive_subkey(info);
    let key_b = layer_b.derive_subkey(info);

    assert_ne!(
        *key_a, *key_b,
        "derive_subkey must depend on the master key; \
         two layers with different masters produced the same sub-key"
    );
    // Each constant is also refused by name, so a derivation that
    // answers one fails on that property alone.
    assert_ne!(
        *key_a, [0u8; 32],
        "derive_subkey returned the [0;32] mutant value"
    );
    assert_ne!(
        *key_a, [1u8; 32],
        "derive_subkey returned the [1;32] mutant value"
    );
    assert_ne!(*key_b, [0u8; 32]);
    assert_ne!(*key_b, [1u8; 32]);
}

/// The labels the session layer itself derives its keys under are not
/// available to an application: asking for one must not return the key
/// that signs cookies or binds fingerprints.
#[test]
fn reserved_labels_do_not_return_the_layers_own_keys() {
    let layer = Sessions::new(
        MemorySessionStore::new(),
        crate::testing::test_signing_key(0x42),
        crate::MemorySessionRegistry::new().handle(),
        std::sync::Arc::new(crate::session::UnrecordedSessionEnds::quiet()),
    );
    let tag = |keyed: &HmacSha256| hmac_bytes(b"message", keyed);
    let cookie_tag = tag(&layer.signing_keys.current.cookie);
    let fingerprint_tag = tag(&layer.signing_keys.current.fingerprint);

    let asked_cookie = layer.derive_subkey(b"axess.v1.session.cookie.hmac");
    let asked_fingerprint = layer.derive_subkey(b"axess.v1.session.fingerprint.hmac");

    assert_ne!(
        tag(&new_signer(&*asked_cookie)),
        cookie_tag,
        "the cookie HMAC key was handed out"
    );
    assert_ne!(tag(&new_signer(&*asked_fingerprint)), fingerprint_tag);
    assert_ne!(*asked_cookie, *asked_fingerprint);
}

/// The reserved labels are remapped into a namespace of their own; a label
/// that starts with that namespace's prefix would collide with the remap
/// of another label, so it is refused.
#[test]
fn a_label_in_the_reserved_namespace_is_refused() {
    let layer = Sessions::new(
        MemorySessionStore::new(),
        crate::testing::test_signing_key(0x42),
        crate::MemorySessionRegistry::new().handle(),
        std::sync::Arc::new(crate::session::UnrecordedSessionEnds::quiet()),
    );
    let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        layer.derive_subkey(b"axess.v1.reserved-label.axess.v1.session.cookie.hmac")
    }));
    assert!(
        refused.is_err(),
        "a label in the reserved namespace shares a key with another label"
    );
    // A label that merely resembles the prefix is still allowed.
    let _ = layer.derive_subkey(b"axess.v1.reserved-label");
    let _ = layer.derive_subkey(b"my-app.axess.v1.reserved-label.x");
}

/// Different info labels MUST produce different sub-keys for the
/// same master. This is the domain-separation property:
/// a side-channel on the cookie path cannot replay against the
/// fingerprint path because the keys are unrelated.
#[test]
fn different_info_labels_yield_different_subkeys() {
    let layer = Sessions::new(
        MemorySessionStore::new(),
        crate::testing::test_signing_key(0x42),
        crate::MemorySessionRegistry::new().handle(),
        std::sync::Arc::new(crate::session::UnrecordedSessionEnds::quiet()),
    );
    let key_cookie = layer.derive_subkey(b"axess.v1.session.cookie.hmac");
    let key_csrf = layer.derive_subkey(b"axess.v1.csrf");
    let key_push = layer.derive_subkey(b"axess.v1.push");

    assert_ne!(key_cookie, key_csrf);
    assert_ne!(key_cookie, key_push);
    assert_ne!(key_csrf, key_push);
}

/// Same master + same info MUST produce a stable sub-key. Kills
/// any future mutant that would inject randomness or a counter
/// into the derivation, and confirms the determinism that a
/// session cookie's HMAC depends on across requests.
#[test]
fn subkey_is_deterministic_under_same_inputs() {
    let layer = Sessions::new(
        MemorySessionStore::new(),
        crate::testing::test_signing_key(0x77),
        crate::MemorySessionRegistry::new().handle(),
        std::sync::Arc::new(crate::session::UnrecordedSessionEnds::quiet()),
    );
    let info = b"axess.v1.session.cookie.hmac";
    let k1 = layer.derive_subkey(info);
    let k2 = layer.derive_subkey(info);
    assert_eq!(
        k1, k2,
        "derive_subkey is not deterministic; \
                        two calls with identical inputs produced different keys"
    );
}

/// The internal `SigningKeys::from_master` MUST produce a non-zero
/// `cookie` sub-key. Kills the `hkdf_expand_subkey -> [0;32]`
/// mutation on the call sites inside `from_master` (the public
/// `derive_subkey` only covers one call site; this asserts the
/// other two).
#[test]
fn signing_keys_cookie_subkey_is_non_constant() {
    // A keyed state does not give its key back: two are the same key
    // when they give one message the same tag.
    let tag = |keyed: &HmacSha256| hmac_bytes(b"message", keyed);
    let keys_a = SigningKeys::from_master(&[0xAA; 32]);
    let keys_b = SigningKeys::from_master(&[0xBB; 32]);
    for constant in [[0u8; 32], [1u8; 32]] {
        let constant = tag(&new_signer(&constant));
        assert_ne!(tag(&keys_a.cookie), constant);
        assert_ne!(tag(&keys_a.fingerprint), constant);
    }
    // Different masters → different cookie sub-keys.
    assert_ne!(
        tag(&keys_a.cookie),
        tag(&keys_b.cookie),
        "two different masters produced the same cookie sub-key"
    );
    assert_ne!(
        tag(&keys_a.fingerprint),
        tag(&keys_b.fingerprint),
        "two different masters produced the same fingerprint sub-key"
    );
    // Cookie and fingerprint sub-keys MUST differ inside one
    // SigningKeys (different info labels, domain separation).
    assert_ne!(
        tag(&keys_a.cookie),
        tag(&keys_a.fingerprint),
        "cookie and fingerprint sub-keys collapsed to the same value"
    );
}

/// The master is a `Zeroizing` buffer and each sub-key a keyed HMAC state
/// (whose hash states wipe themselves, as the tests of `session::hmac`
/// hold), keyed from the buffer its derivation returned. The bundle has no `Drop` of
/// its own to keep in step with its fields: taking them out of it
/// compiles only while it has none, and only while every field is named.
#[test]
fn every_signing_key_is_held_in_a_form_that_wipes_itself() {
    let SigningKeys {
        master,
        cookie,
        fingerprint,
    } = SigningKeys::from_master(&[0xAA; 32]);
    let master: Zeroizing<[u8; 32]> = master;
    assert_eq!(*master, [0xAA; 32]);
    for (keyed, info) in [
        (cookie, HKDF_INFO_COOKIE),
        (fingerprint, HKDF_INFO_FINGERPRINT),
    ] {
        let derived = new_signer(&*hkdf_expand_subkey(&master, info));
        assert_eq!(
            hmac_bytes(b"message", &keyed),
            hmac_bytes(b"message", &derived)
        );
    }
}

/// A sub-key leaves both derivations in a buffer that wipes itself, so
/// no plain copy of it stays behind where the derivation ran. The ring
/// derives an application's label from the current master as it is.
#[test]
fn a_derived_subkey_is_returned_in_a_zeroizing_buffer() {
    let expanded: Zeroizing<[u8; 32]> = hkdf_expand_subkey(&[0xAA; 32], b"axess.test.v1");
    let ring = SigningKeyRing::from_master(&[0xAA; 32]);
    let derived: Zeroizing<[u8; 32]> = ring.derive_subkey(b"axess.test.v1");
    assert_eq!(expanded, derived);
    assert_ne!(*expanded, [0u8; 32]);
}
