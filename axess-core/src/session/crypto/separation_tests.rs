//! The configured key is not used as a key itself: the direct layout and the
//! record-subkey derivation each run under a key of their own, HKDF-Expand
//! outputs of the configured key under distinct labels. A blob sealed by an
//! earlier release under the configured key itself still opens, flagged for
//! a re-seal.

use super::*;
use hmac::Mac;

/// The bytes `0x00` to `0x1f`: the key the known-answer vectors are for.
const KEY: [u8; 32] = crate::testing::test_key(0);
const ROW: &[u8] = b"session-a";

/// `HMAC-SHA256(KEY, "axess.v1.session.crypto.direct" || 0x01)`, computed
/// apart from this crate: the AES-256-GCM key of the direct layout.
const DIRECT_KEY: &str = "b789dd19b376f9f0fa17707b3894ed3f36eb034d067c4e709565ddf683eaece8";

/// `HMAC-SHA256(KEY, "axess.v1.session.crypto.subkey" || 0x01)`, computed
/// apart from this crate: the HMAC key record subkeys are derived under.
const DERIVATION_KEY: &str = "3aa5d8e05ca7afd4c94e5a0d3135f9180960eee1a2ab95a1eb37901c37dc8964";

fn hex(text: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).expect("a hex digit pair");
    }
    out
}

/// AES-256-GCM open of `ciphertext` under `key`, `nonce` and `aad`.
fn aes_open(key: &[u8], nonce: &[u8], aad: &[u8], ciphertext: &[u8]) -> Option<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key).expect("a 32-byte key");
    let nonce = Nonce::try_from(nonce).expect("a 12-byte nonce");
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

/// The record subkey of `salt` and `aad` under the HMAC key `derivation`.
fn record_subkey(derivation: &[u8], salt: &[u8], aad: &[u8]) -> [u8; 32] {
    let mut mac = crate::session::hmac::new_signer(derivation);
    mac.update(b"axess.subkey.v1");
    mac.update(&[0]);
    mac.update(salt);
    mac.update(aad);
    mac.finalize().into_bytes().into()
}

/// What an earlier release sealed for `row` in the per-record-subkey layout:
/// the marker `AXS 0x82`, then a salt and a seal under a subkey derived with
/// the configured key itself.
fn earlier_subkeyed_session(row: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let aad = BoundFormat::SESSION.aad(row);
    let salt = [0x5au8; subkey::SALT_LEN];
    let subkey = record_subkey(&KEY, &salt, &aad);
    let cipher = Aes256Gcm::new_from_slice(&subkey).expect("a 32-byte key");
    let sealed = cipher
        .encrypt(
            &Nonce::default(),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .expect("a seal");
    let mut blob = b"AXS\x82".to_vec();
    blob.extend_from_slice(&salt);
    blob.extend_from_slice(&sealed);
    blob
}

/// The public seal is not under the configured key: AES-256-GCM keyed with
/// the configured key refuses it, and keyed with the direct-layout key of
/// the vector opens it.
#[test]
fn the_public_seal_runs_under_a_key_derived_for_it() {
    let sealed = SessionCrypto::new(KEY)
        .encrypt_with_aad(b"app.v1", b"payload")
        .unwrap();
    let (nonce, ciphertext) = sealed.split_at(NONCE_LEN);
    assert_eq!(
        aes_open(&KEY, nonce, b"app.v1", ciphertext),
        None,
        "the public seal opened under the configured key itself"
    );
    assert_eq!(
        aes_open(&hex(DIRECT_KEY), nonce, b"app.v1", ciphertext).as_deref(),
        Some(&b"payload"[..])
    );
}

/// A record subkey is not derived under the configured key: the subkey HMAC
/// keyed with the configured key does not open a bound blob, and keyed with
/// the derivation key of the vector it does.
#[test]
fn a_record_subkey_is_derived_under_a_key_derived_for_it() {
    let sealed = SessionCrypto::new(KEY)
        .seal_bound(BoundFormat::SESSION, ROW, b"a session")
        .unwrap();
    let aad = BoundFormat::SESSION.aad(ROW);
    let (salt, ciphertext) = sealed[4..].split_at(subkey::SALT_LEN);
    let nonce = [0u8; NONCE_LEN];
    assert_eq!(
        aes_open(&record_subkey(&KEY, salt, &aad), &nonce, &aad, ciphertext),
        None,
        "the subkey was derived under the configured key itself"
    );
    assert_eq!(
        aes_open(
            &record_subkey(&hex(DERIVATION_KEY), salt, &aad),
            &nonce,
            &aad,
            ciphertext
        )
        .as_deref(),
        Some(&b"a session"[..])
    );
}

/// A bound blob is written under a marker of its own, so a reader tells it
/// from a blob an earlier release sealed with the configured key itself.
#[test]
fn a_bound_blob_is_marked_apart_from_the_earlier_subkeyed_layout() {
    let sealed = SessionCrypto::new(KEY)
        .seal_bound(BoundFormat::SESSION, ROW, b"a session")
        .unwrap();
    assert_ne!(sealed[..4], *b"AXS\x82");
    assert_eq!(sealed[..3], *b"AXS");
}

/// A session an earlier release sealed in the per-record-subkey layout opens
/// for its row, under every legacy policy, and is flagged for a re-seal;
/// under another row it does not open.
#[test]
fn a_row_sealed_in_the_earlier_subkeyed_layout_opens_and_is_stale() {
    let blob = earlier_subkeyed_session(ROW, b"from an earlier release");
    let far = axess_clock::Timestamp::from_unix_seconds(4_000_000_000).expect("a valid instant");
    for policy in [
        LegacyBlobs::Reject,
        LegacyBlobs::AcceptUntil(far),
        LegacyBlobs::Accept,
    ] {
        let crypto = SessionCrypto::new(KEY).with_legacy_blobs(policy);
        let opened = crypto
            .open_current(BoundFormat::SESSION, ROW, &blob)
            .expect("the earlier subkeyed layout opens");
        assert_eq!(opened.plaintext, b"from an earlier release");
        assert!(
            opened.stale,
            "the earlier layout is re-sealed under {policy:?}"
        );
        let through_legacy_open = crypto
            .open_bound(BoundFormat::SESSION, ROW, &[], &blob)
            .expect("the device open reads it too");
        assert!(through_legacy_open.stale);
        assert_eq!(through_legacy_open.binding, Binding::Current);
        assert!(
            crypto
                .open_current(BoundFormat::SESSION, b"session-b", &blob)
                .is_err()
        );
    }
}

/// The same blob opens under the previous key after a rotation, and is
/// stale there too.
#[test]
fn a_row_sealed_in_the_earlier_subkeyed_layout_opens_under_the_previous_key() {
    let blob = earlier_subkeyed_session(ROW, b"rotated");
    let rotated = SessionCrypto::new(crate::testing::test_key(9)).with_previous_key(KEY);
    let opened = rotated
        .open_current(BoundFormat::SESSION, ROW, &blob)
        .expect("the previous key opens it");
    assert_eq!(opened.plaintext, b"rotated");
    assert!(opened.stale);
}

/// What an earlier release sealed with the public seal, under the configured
/// key itself, still opens through the public open.
#[test]
fn a_public_seal_of_an_earlier_release_still_opens() {
    let cipher = Aes256Gcm::new_from_slice(&KEY).expect("a 32-byte key");
    let nonce = [0x24u8; NONCE_LEN];
    let mut blob = nonce.to_vec();
    blob.extend_from_slice(
        &cipher
            .encrypt(
                &Nonce::try_from(&nonce[..]).expect("a 12-byte nonce"),
                Payload {
                    msg: b"an application's data",
                    aad: b"app.v1",
                },
            )
            .expect("a seal"),
    );
    assert_eq!(
        SessionCrypto::new(KEY)
            .decrypt_with_aad(b"app.v1", &blob)
            .unwrap(),
        b"an application's data"
    );
}
