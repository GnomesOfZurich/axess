//! The configured key is not used as a key itself: the direct layout and the
//! record-subkey derivation each run under a key of their own, HKDF-Expand
//! outputs of the configured key under distinct labels. A blob sealed by an
//! earlier release under the configured key itself is refused with an error
//! that says so, and only a re-seal reads it.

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

/// Whether `error` says the blob is in a form an earlier release sealed, and
/// what carries it over.
fn says_how_to_carry_it_over(error: &CryptoError) -> bool {
    let text = error.to_string();
    text.contains("an earlier release") && text.contains("reseal_earlier_rows")
}

/// A row an earlier release sealed in the per-record-subkey layout is refused
/// by both opens, under every legacy policy, with an error of its own; so is
/// a copy of it under another row.
#[test]
fn a_row_sealed_in_the_earlier_subkeyed_layout_is_refused_by_name() {
    let blob = earlier_subkeyed_session(ROW, b"from an earlier release");
    let far = axess_clock::Timestamp::from_unix_seconds(4_000_000_000).expect("a valid instant");
    for policy in [
        LegacyBlobs::Reject,
        LegacyBlobs::AcceptUntil(far),
        LegacyBlobs::Accept,
    ] {
        let crypto = SessionCrypto::new(KEY).with_legacy_blobs(policy);
        for row in [ROW, b"session-b"] {
            let answers = [
                crypto.open_current(BoundFormat::SESSION, row, &blob),
                crypto.open_bound(BoundFormat::SESSION, row, &[], &blob),
            ];
            for answer in answers {
                let Err(error) = answer else {
                    panic!("the earlier layout opened under {policy:?}");
                };
                assert!(says_how_to_carry_it_over(&error), "{error} ({policy:?})");
            }
        }
    }
}

/// The re-seal reads that row for its own id alone, under the current key
/// and after a rotation under the previous one, and gives the current form.
#[test]
fn a_row_sealed_in_the_earlier_subkeyed_layout_is_resealed_for_its_row() {
    let blob = earlier_subkeyed_session(ROW, b"carried over");
    let rotated = SessionCrypto::new(crate::testing::test_key(9)).with_previous_key(KEY);
    for crypto in [SessionCrypto::new(KEY), rotated] {
        let resealed = crypto
            .reseal_bound(BoundFormat::SESSION, ROW, &blob)
            .expect("it opens for its row")
            .expect("it is not in the current form");
        let opened = crypto
            .open_current(BoundFormat::SESSION, ROW, &resealed)
            .expect("the current form opens");
        assert_eq!(opened.plaintext, b"carried over");
        assert!(!opened.stale);
        assert_eq!(
            crypto
                .reseal_bound(BoundFormat::SESSION, ROW, &resealed)
                .expect("reads"),
            None,
            "a second run leaves it"
        );
        assert!(
            crypto
                .reseal_bound(BoundFormat::SESSION, b"session-b", &blob)
                .is_err(),
            "a copy under another row is not bound to it"
        );
    }
}

/// `payload` as the public seal of 0.20.0 sealed it: under the configured key
/// itself.
fn public_seal_of_0_20(payload: &[u8]) -> Vec<u8> {
    SessionCrypto::new(KEY)
        .seal_as_earlier_release(b"app.v1", payload)
        .expect("a seal")
}

/// What the public seal of an earlier release sealed, under the configured
/// key itself, is refused by the public open with an error of its own, also
/// where the configured key is the previous one. A blob that opens under
/// neither key, or under another AAD, is refused as any other.
#[test]
fn a_public_seal_of_an_earlier_release_is_refused_by_name() {
    let blob = public_seal_of_0_20(b"an application's data");
    let rotated = SessionCrypto::new(crate::testing::test_key(9)).with_previous_key(KEY);
    for crypto in [SessionCrypto::new(KEY), rotated] {
        let error = crypto
            .decrypt_with_aad(b"app.v1", &blob)
            .expect_err("refused");
        assert!(says_how_to_carry_it_over(&error), "{error}");
        let other = crypto
            .decrypt_with_aad(b"app.v2", &blob)
            .expect_err("refused");
        assert!(!says_how_to_carry_it_over(&other), "{other}");
    }
    let stranger = SessionCrypto::new(crate::testing::test_key(3));
    let error = stranger
        .decrypt_with_aad(b"app.v1", &blob)
        .expect_err("refused");
    assert!(!says_how_to_carry_it_over(&error), "{error}");
}

/// The re-seal reads such a blob under its own AAD alone and gives what the
/// public open reads; what that gives, run again, is left as it is.
#[test]
fn a_public_seal_of_an_earlier_release_is_resealed_once() {
    let blob = public_seal_of_0_20(b"an application's data");
    let rotated = SessionCrypto::new(crate::testing::test_key(9)).with_previous_key(KEY);
    for crypto in [SessionCrypto::new(KEY), rotated] {
        let resealed = crypto
            .reseal_with_aad(b"app.v1", &blob)
            .expect("opens")
            .expect("is not at rest under the seal's own key");
        assert_eq!(
            crypto
                .decrypt_with_aad(b"app.v1", &resealed)
                .expect("opens"),
            b"an application's data"
        );
        assert_eq!(
            crypto.reseal_with_aad(b"app.v1", &resealed).expect("opens"),
            None
        );
        for (aad, data) in [
            (&b"app.v2"[..], &blob[..]),
            (b"", &blob),
            (b"app.v1", b"short"),
        ] {
            assert_eq!(
                crypto.reseal_with_aad(aad, data),
                Err(CryptoError::Failed),
                "{aad:?}"
            );
        }
    }
}

/// A blob the public seal of this release made under the previous key is
/// moved to the current one, so the previous key can be dropped.
#[test]
fn a_public_seal_under_the_previous_key_is_resealed_under_the_current_one() {
    let old = SessionCrypto::new(KEY)
        .encrypt_with_aad(b"app.v1", b"payload")
        .expect("seals");
    let current = crate::testing::test_key(9);
    let moved = SessionCrypto::new(current)
        .with_previous_key(KEY)
        .reseal_with_aad(b"app.v1", &old)
        .expect("opens")
        .expect("is under the previous key");
    let opened = SessionCrypto::new(current).decrypt_with_aad(b"app.v1", &moved);
    assert_eq!(opened.expect("the current key alone opens it"), b"payload");
}

/// A row sealed before row binding, with an empty AAD, is no blob of the
/// application's: the public open refuses it as any other that fails.
#[test]
fn a_row_sealed_without_a_binding_is_no_public_seal() {
    let row = SessionCrypto::new(KEY)
        .encrypt_unbound(b"a device row")
        .expect("seals");
    let crypto = SessionCrypto::new(KEY);
    assert_eq!(
        crypto.decrypt_with_aad(b"app.v1", &row),
        Err(CryptoError::Failed)
    );
}

/// A blob in a form 0.20.0 sealed is refused for its form, and nothing is
/// logged of damage or of a wrong key, which an operator would look for: not
/// by the public open, and not by the open of a device row that reads legacy
/// blobs. One that no key opens is logged so by both.
#[test]
fn a_refusal_for_the_form_is_not_logged_as_damage() {
    let rotated = SessionCrypto::new(crate::testing::test_key(9))
        .with_previous_key(KEY)
        .with_legacy_blobs(LegacyBlobs::Accept);
    let alone = SessionCrypto::new(KEY).with_legacy_blobs(LegacyBlobs::Accept);
    let failures = |crypto: &SessionCrypto, blob: &[u8], row: &[u8]| {
        let capture = axess_testing::mock_tracing::TracingCapture::install();
        let errors = [
            crypto.decrypt_with_aad(b"app.v1", blob).err(),
            crypto.open_bound(BoundFormat::SESSION, ROW, &[], row).err(),
        ];
        let logged = ["possible data corruption", "no previous key configured"]
            .map(|line| capture.contains(line));
        (errors, logged.contains(&true))
    };
    let (blob, row) = (
        public_seal_of_0_20(b"an application's data"),
        earlier_subkeyed_session(ROW, b"a row"),
    );
    let earlier = || Some(CryptoError::EarlierForm);
    let failed = || Some(CryptoError::Failed);
    for crypto in [&rotated, &alone] {
        assert_eq!(
            failures(crypto, &blob, &row),
            ([earlier(), earlier()], false)
        );
        let damaged = [0x5a; 64];
        assert_eq!(
            failures(crypto, &damaged, &damaged),
            ([failed(), failed()], true)
        );
    }
}
