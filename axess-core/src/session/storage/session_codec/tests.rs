//! Id binding of the encrypted session codec.

use super::*;
use crate::session::crypto::{BoundFormat, LegacyBlobs};
use crate::session::id::{SessionId, SessionKey};

/// The key of the fixed session id that ends in `n`.
fn id(n: u8) -> SessionKey {
    let id: SessionId = format!("00000000-0000-4000-8000-0000000000{n:02x}")
        .parse()
        .expect("fixed test id");
    SessionKey::of(&id)
}

fn sample() -> SessionData {
    SessionData {
        custom: serde_json::json!({"role": "admin"}),
        ..SessionData::default()
    }
}

fn codec() -> SessionCodec {
    SessionCodec::encrypted(SessionCrypto::new(crate::testing::test_key(8)))
}

#[test]
fn blob_encrypted_under_one_id_fails_under_another() {
    let blob = codec().encode_bytes(&id(1), &sample()).unwrap();
    assert!(codec().decode_bytes(&id(2), &blob).is_err());
    let back = codec().decode_bytes(&id(1), &blob).unwrap();
    assert_eq!(back.custom, sample().custom);
}

/// A sealed session starts with the marker of the second session format,
/// in its per-record-subkey layout.
#[test]
fn a_sealed_session_starts_with_the_second_format_marker() {
    let blob = codec().encode_bytes(&id(1), &sample()).unwrap();
    assert!(BoundFormat::SESSION.marks(&blob));
    assert_eq!(blob[..4], [0x41, 0x58, 0x53, 0xC2]);
}

/// Every legacy policy a `SessionCrypto` can carry.
fn policies() -> [LegacyBlobs; 3] {
    let far = axess_clock::Timestamp::from_unix_seconds(4_000_000_000).expect("a valid instant");
    [
        LegacyBlobs::Reject,
        LegacyBlobs::AcceptUntil(far),
        LegacyBlobs::Accept,
    ]
}

fn codec_under(policy: LegacyBlobs) -> SessionCodec {
    SessionCodec::encrypted(
        SessionCrypto::new(crate::testing::test_key(8)).with_legacy_blobs(policy),
    )
}

/// The session id whose key is `id(n)`.
fn session_id(n: u8) -> SessionId {
    format!("00000000-0000-4000-8000-0000000000{n:02x}")
        .parse()
        .expect("fixed test id")
}

/// What an earlier release could have left in a session's row, each a
/// sealed, readable session: none of it is the current sealed form.
fn earlier_blobs(n: u8) -> Vec<(&'static str, Vec<u8>)> {
    let crypto = SessionCrypto::new(crate::testing::test_key(8));
    let plain = rmp_serde::to_vec_named(&sample()).unwrap();
    let (key, session) = (id(n), session_id(n));
    let unbound = crypto.encrypt_unbound(&plain).unwrap();
    let mut marked = b"AXS\xc2".to_vec();
    marked.extend_from_slice(&unbound);
    let mut marked_as_earlier = b"AXS\x82".to_vec();
    marked_as_earlier.extend_from_slice(&unbound);
    let mut marked_as_first = b"AXS\x81".to_vec();
    marked_as_first.extend_from_slice(&unbound);
    vec![
        ("a blob with no binding", unbound),
        (
            "the first session format, bound to the session id",
            crypto
                .seal_bound_as_earlier_release(BoundFormat::SESSION_V1, session.as_bytes(), &plain)
                .unwrap(),
        ),
        (
            "the first session format, bound to the key",
            crypto
                .seal_bound_as_earlier_release(BoundFormat::SESSION_V1, key.as_bytes(), &plain)
                .unwrap(),
        ),
        (
            "the direct layout of the first format",
            crypto
                .seal_direct_layout(BoundFormat::SESSION_V1, session.as_bytes(), &plain)
                .unwrap(),
        ),
        (
            "the direct layout of the current format",
            crypto
                .seal_direct_layout(BoundFormat::SESSION, key.as_bytes(), &plain)
                .unwrap(),
        ),
        ("the current marker before an unbound body", marked),
        (
            "the earlier subkeyed marker before an unbound body",
            marked_as_earlier,
        ),
        ("the first marker before an unbound body", marked_as_first),
    ]
}

/// A session is read from the current sealed form only: under `Reject`,
/// `AcceptUntil` and `Accept` alike, a blob with no binding, in the first
/// session format or in a direct layout is refused, and a blob in the
/// current form loads.
#[test]
fn no_legacy_blob_is_a_session_under_any_policy() {
    for policy in policies() {
        for (what, blob) in earlier_blobs(1) {
            let refused = codec_under(policy).decode_bytes_checked(&id(1), &blob);
            assert!(
                matches!(refused, Err(SqlStoreError::Crypto(_))),
                "{what} was read as a session under {policy:?}"
            );
        }
        let current = codec().encode_bytes(&id(1), &sample()).unwrap();
        let Decoded { data, reseal } = codec_under(policy)
            .decode_bytes_checked(&id(1), &current)
            .expect("the current form loads under every policy");
        assert_eq!(data.custom, sample().custom);
        assert!(!reseal);
    }
}

/// A blob of the first session format carries the marker `81` and is not a
/// session, whichever name of the session it was bound to: the id, as an
/// earlier release bound it, or the key.
#[test]
fn the_first_session_format_is_marked_81_and_refused() {
    let plain = rmp_serde::to_vec_named(&sample()).unwrap();
    for row_id in [session_id(1).as_bytes().as_slice(), id(1).as_bytes()] {
        let blob = SessionCrypto::new(crate::testing::test_key(8))
            .seal_bound_as_earlier_release(BoundFormat::SESSION_V1, row_id, &plain)
            .unwrap();
        assert_eq!(blob[..4], [0x41, 0x58, 0x53, 0x81]);
        for policy in policies() {
            assert!(
                codec_under(policy).decode_bytes(&id(1), &blob).is_err(),
                "a blob of the first session format was read under {policy:?}"
            );
        }
    }
}

/// A session whose row holds a legacy blob is written afresh by its next
/// save: the encode seals the current form whatever the row held.
#[test]
fn an_encode_seals_the_current_form_over_a_legacy_blob() {
    let crypto = SessionCrypto::new(crate::testing::test_key(8));
    let legacy = crypto
        .encrypt_unbound(&rmp_serde::to_vec_named(&sample()).unwrap())
        .unwrap();
    assert!(!BoundFormat::SESSION.marks(&legacy));
    assert!(
        codec_under(LegacyBlobs::Accept)
            .decode_bytes(&id(1), &legacy)
            .is_err()
    );

    let sealed = codec().encode_bytes(&id(1), &sample()).unwrap();
    assert!(BoundFormat::SESSION.marks(&sealed));
    assert!(codec().decode_bytes(&id(2), &sealed).is_err());
    assert!(codec().decode_bytes(&id(1), &sealed).is_ok());
}

/// A SQL row with no value in its binary column is not a session, whatever
/// its text column holds: the text is not read.
#[cfg(any(
    feature = "sqlite",
    feature = "sqlite-unbundled",
    feature = "postgres",
    feature = "mysql"
))]
#[test]
fn a_row_without_a_binary_value_is_not_a_session() {
    assert!(matches!(
        SessionCodec::binary_column(None),
        Err(SqlStoreError::Decode(_))
    ));
    let blob = codec().encode_bytes(&id(1), &sample()).unwrap();
    assert_eq!(
        SessionCodec::binary_column(Some(blob.clone())).unwrap(),
        blob
    );
}

/// A bound blob that only the previous key opens is marked for a re-seal
/// under the current key.
#[test]
fn a_blob_under_the_previous_key_is_marked_for_reseal() {
    let blob = codec().encode_bytes(&id(1), &sample()).unwrap();
    let rotated = SessionCodec::encrypted(
        SessionCrypto::new(crate::testing::test_key(9))
            .with_previous_key(crate::testing::test_key(8)),
    );
    let Decoded {
        data: loaded,
        reseal,
    } = rotated.decode_bytes_checked(&id(1), &blob).unwrap();
    assert_eq!(loaded.custom, sample().custom);
    assert!(reseal);
}

#[test]
fn a_marked_blob_with_an_unbound_body_is_refused() {
    let crypto = SessionCrypto::new(crate::testing::test_key(8));
    let body = crypto
        .encrypt_unbound(&rmp_serde::to_vec_named(&sample()).unwrap())
        .unwrap();
    for marker in [
        b"AXS\x01", b"AXS\x02", b"AXS\x81", b"AXS\x82", b"AXS\xc1", b"AXS\xc2",
    ] {
        let mut blob = marker.to_vec();
        blob.extend_from_slice(&body);
        assert!(codec().decode_bytes(&id(1), &blob).is_err());
        assert!(
            codec_under(LegacyBlobs::Accept)
                .decode_bytes(&id(1), &blob)
                .is_err()
        );
    }
}

#[test]
fn plaintext_codec_is_unchanged() {
    let plain = SessionCodec::plaintext();
    let blob = plain.encode_bytes(&id(1), &sample()).unwrap();
    assert_eq!(
        plain.decode_bytes(&id(2), &blob).unwrap().custom,
        sample().custom
    );
}

#[test]
fn an_encrypted_session_carrying_assurance_round_trips() {
    let data = crate::session::data::assured_fixture::assured_session();
    let blob = codec().encode_bytes(&id(3), &data).unwrap();
    let back = codec().decode_bytes(&id(3), &blob).unwrap();
    assert_eq!(back.auth_state, data.auth_state);
}

/// The session as JSON, the encoding of the 0.1.x line: the bytes a
/// pre-MessagePack row held.
fn json_session() -> Vec<u8> {
    serde_json::to_vec(&sample()).expect("a session encodes as JSON")
}

#[test]
fn a_json_blob_is_refused_by_the_plaintext_codec() {
    let refused = SessionCodec::plaintext().decode_bytes(&id(1), &json_session());
    assert!(
        matches!(refused, Err(SqlStoreError::Decode(_))),
        "a JSON session is not read: {refused:?}"
    );
}

#[test]
fn a_sealed_json_blob_is_refused_by_the_encrypted_codec() {
    let crypto = SessionCrypto::new(crate::testing::test_key(8));
    let sealed = crypto
        .seal_bound(BoundFormat::SESSION, id(1).as_bytes(), &json_session())
        .unwrap();
    let refused = codec().decode_bytes(&id(1), &sealed);
    assert!(
        matches!(refused, Err(SqlStoreError::Decode(_))),
        "a sealed JSON session opens but is not read: {refused:?}"
    );
}

#[test]
fn a_messagepack_session_round_trips_under_each_codec() {
    for codec in [SessionCodec::plaintext(), codec()] {
        let blob = codec.encode_bytes(&id(4), &sample()).unwrap();
        let Decoded { data, reseal } = codec.decode_bytes_checked(&id(4), &blob).unwrap();
        assert_eq!(data.custom, sample().custom);
        assert!(!reseal, "a blob in the current form needs no re-seal");
    }
}

/// What an earlier release sealed for the session of `key`, in the
/// per-record-subkey layout: the marker `AXS 0x82`, then a salt and a seal
/// under a subkey derived with the configured key itself.
fn earlier_subkeyed(key: &SessionKey, plaintext: &[u8]) -> Vec<u8> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use hmac::Mac;
    let aad = BoundFormat::SESSION.aad(key.as_bytes());
    let salt = [0x33u8; 16];
    let mut mac = crate::session::hmac::new_signer(&crate::testing::test_key(8));
    mac.update(b"axess.subkey.v1");
    mac.update(&[0]);
    mac.update(&salt);
    mac.update(&aad);
    let subkey: [u8; 32] = mac.finalize().into_bytes().into();
    let sealed = aes_gcm::Aes256Gcm::new_from_slice(&subkey)
        .expect("a 32-byte key")
        .encrypt(
            &aes_gcm::Nonce::default(),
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

/// A session an earlier release stored in that layout is refused by a load
/// with an error that names the sweep, and the sweep's re-seal gives the
/// current form for its own row alone.
#[test]
fn a_session_sealed_in_the_earlier_subkeyed_layout_is_refused_and_resealed() {
    let blob = earlier_subkeyed(&id(1), &rmp_serde::to_vec_named(&sample()).unwrap());
    let Err(error) = codec().decode_bytes_checked(&id(1), &blob) else {
        panic!("a session of the earlier layout loaded");
    };
    assert!(matches!(error, SqlStoreError::Crypto(_)), "{error:?}");
    assert!(error.to_string().contains("reseal_earlier_rows"), "{error}");

    assert!(codec().reseal_bytes(&id(2), &blob).is_err());
    let resealed = codec().reseal_bytes(&id(1), &blob).unwrap().expect("due");
    assert_ne!(resealed[..4], *b"AXS\x82");
    let Decoded { data, reseal } = codec().decode_bytes_checked(&id(1), &resealed).unwrap();
    assert_eq!(data.custom, sample().custom);
    assert!(!reseal);
}

/// A row a newer release wrote carries that release's version; saved by
/// this release, in this release's shape, it carries this release's.
#[test]
fn a_row_from_a_newer_release_is_saved_with_this_releases_version() {
    let newer = SessionData {
        version: SESSION_DATA_VERSION + 1,
        ..sample()
    };
    let plain = SessionCodec::plaintext()
        .encode_bytes(&id(1), &newer)
        .unwrap();
    assert_eq!(stored_version(&plain).unwrap(), SESSION_DATA_VERSION);
    let sealed = codec().encode_bytes(&id(1), &newer).unwrap();
    assert_eq!(
        codec().decode_bytes(&id(1), &sealed).unwrap().version,
        SESSION_DATA_VERSION
    );
}

/// A row below the version is handed up as its version, whether or not the
/// rest of it decodes in this release's shape; a row at the version whose
/// shape does not decode is a decode error.
#[test]
fn a_row_below_the_version_is_refused_for_its_version_whatever_its_shape() {
    let packed = |row: serde_json::Value| rmp_serde::to_vec_named(&row).unwrap();
    let below = SESSION_DATA_VERSION - 1;
    let rows = [
        packed(serde_json::json!({ "version": below, "auth_state": 7 })),
        rmp_serde::to_vec_named(&SessionData {
            version: below,
            ..sample()
        })
        .unwrap(),
    ];
    for row in rows {
        let sealed = SessionCrypto::new(crate::testing::test_key(8))
            .seal_bound(BoundFormat::SESSION, id(1).as_bytes(), &row)
            .unwrap();
        for (codec, blob) in [(SessionCodec::plaintext(), row.clone()), (codec(), sealed)] {
            let Decoded { data, reseal } = codec.decode_bytes_checked(&id(1), &blob).unwrap();
            assert_eq!(data.version, below);
            assert!(data.auth_state.is_guest() && data.custom.is_null());
            assert!(!reseal);
        }
    }
    let broken = packed(serde_json::json!({ "version": SESSION_DATA_VERSION, "auth_state": 7 }));
    assert!(matches!(
        SessionCodec::plaintext().decode_bytes(&id(1), &broken),
        Err(SqlStoreError::Decode(_))
    ));
}

/// A row a newer release wrote is served, and a read never re-seals it,
/// even when only the previous key opens it: a re-seal writes this
/// release's shape under this release's version, which the newer nodes
/// would refuse as below the version.
#[test]
fn a_read_never_reseals_a_row_from_a_newer_release() {
    let newer = rmp_serde::to_vec_named(&SessionData {
        version: SESSION_DATA_VERSION + 1,
        ..sample()
    })
    .unwrap();
    let blob = SessionCrypto::new(crate::testing::test_key(8))
        .seal_bound(BoundFormat::SESSION, id(1).as_bytes(), &newer)
        .unwrap();
    let rotated = SessionCodec::encrypted(
        SessionCrypto::new(crate::testing::test_key(9))
            .with_previous_key(crate::testing::test_key(8)),
    );
    let Decoded { data, reseal } = rotated.decode_bytes_checked(&id(1), &blob).unwrap();
    assert_eq!(data.version, SESSION_DATA_VERSION + 1);
    assert_eq!(data.custom, sample().custom);
    assert!(!reseal, "a read re-sealed a row a newer release wrote");

    // The sweep carries the session byte for byte, so it moves such a row
    // without giving it this release's version.
    let earlier = earlier_subkeyed(&id(1), &newer);
    let carried = codec()
        .reseal_bytes(&id(1), &earlier)
        .unwrap()
        .expect("due");
    let data = codec().decode_bytes(&id(1), &carried).unwrap();
    assert_eq!(data.version, SESSION_DATA_VERSION + 1);
}

/// Every error of a store's codec that is of the one row it read, and those
/// that are not.
fn errors() -> (Vec<SqlStoreError>, Vec<SqlStoreError>) {
    use crate::session::crypto::CryptoError;
    let undecodable = rmp_serde::from_slice::<SessionData>(b"\xc1").unwrap_err();
    (
        vec![
            SqlStoreError::Decode(undecodable),
            SqlStoreError::Crypto(CryptoError::Failed),
            SqlStoreError::Crypto(CryptoError::EarlierForm),
        ],
        vec![
            SqlStoreError::PayloadTooLarge { size: 2, max: 1 },
            SqlStoreError::Unsupported("a method"),
        ],
    )
}

/// Holds the SQL store `S` to the rule the session layer reads: an error of
/// one row signs its user out, and every other one is an outage.
#[cfg(any(
    feature = "sqlite",
    feature = "sqlite-unbundled",
    feature = "postgres",
    feature = "mysql"
))]
fn tells_a_row_from_the_store<S: crate::session::store::SessionStore<Error = SqlStoreError>>() {
    let (of_a_row, others) = errors();
    for error in of_a_row {
        assert!(S::is_unreadable_row(&error), "{error:?}");
    }
    let silent = SqlStoreError::Db(sqlx::Error::PoolTimedOut);
    for error in others.into_iter().chain([silent]) {
        assert!(!S::is_unreadable_row(&error), "{error:?}");
    }
}

#[cfg(any(feature = "sqlite", feature = "sqlite-unbundled"))]
#[test]
fn the_sqlite_store_tells_an_unreadable_row_from_an_outage() {
    tells_a_row_from_the_store::<crate::session::storage::sqlite::SqliteSessionStore>();
}

#[cfg(feature = "postgres")]
#[test]
fn the_postgres_store_tells_an_unreadable_row_from_an_outage() {
    tells_a_row_from_the_store::<crate::session::storage::postgres::PostgresSessionStore>();
}

#[cfg(feature = "mysql")]
#[test]
fn the_mysql_store_tells_an_unreadable_row_from_an_outage() {
    tells_a_row_from_the_store::<crate::session::storage::mysql::MysqlSessionStore>();
}

#[cfg(feature = "valkey")]
#[test]
fn the_valkey_store_tells_an_unreadable_row_from_an_outage() {
    use crate::session::storage::valkey::{ValkeySessionStore, ValkeyStoreError};
    use crate::session::store::SessionStore;

    let (of_a_row, others) = errors();
    for error in of_a_row.into_iter().map(ValkeyStoreError::Codec) {
        assert!(ValkeySessionStore::is_unreadable_row(&error), "{error:?}");
    }
    let silent = fred::error::Error::new(fred::error::ErrorKind::Timeout, "no answer");
    let others = others.into_iter().map(ValkeyStoreError::Codec);
    for error in others.chain([
        ValkeyStoreError::Connection(silent),
        ValkeyStoreError::PayloadTooLarge { size: 2, max: 1 },
        ValkeyStoreError::Unsupported("a method"),
    ]) {
        assert!(!ValkeySessionStore::is_unreadable_row(&error), "{error:?}");
    }
}
