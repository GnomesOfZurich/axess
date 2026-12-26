//! Row binding of the encrypted bindings blob, and the miss rule of guarded
//! trust changes.

use super::*;
use crate::device::types::{DeviceBinding, FingerprintHash};
use crate::session::crypto::{BoundFormat, SessionCrypto, device_row_id_v1};
use axess_clock::Timestamp;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};

fn bindings() -> Vec<DeviceBinding> {
    let now = Timestamp::from_unix_seconds(1_700_000_000).unwrap();
    vec![DeviceBinding::Cookie {
        token_hash: FingerprintHash::from_bytes([0xAB; 32]),
        issued_at: now,
        last_used_at: now,
    }]
}

fn codec() -> BindingsCodec {
    BindingsCodec::encrypted(SessionCrypto::new(crate::testing::test_key(6)))
}

#[test]
fn blob_from_one_device_does_not_decode_under_another() {
    let blob = codec().encode("t1", "device-a", &bindings()).unwrap();
    assert!(codec().decode("t1", "device-b", &blob).is_err());
    assert!(codec().decode("t2", "device-a", &blob).is_err());
    assert_eq!(codec().decode("t1", "device-a", &blob).unwrap(), bindings());
}

#[test]
fn tenant_and_device_ids_cannot_be_shifted_across_the_separator() {
    let blob = codec().encode("ab", "c", &bindings()).unwrap();
    assert!(codec().decode("a", "bc", &blob).is_err());
}

fn accepting_codec() -> BindingsCodec {
    use crate::session::crypto::LegacyBlobs;
    BindingsCodec::encrypted(
        SessionCrypto::new(crate::testing::test_key(6)).with_legacy_blobs(LegacyBlobs::Accept),
    )
}

#[test]
fn a_legacy_blob_is_refused_by_default_and_read_when_accepted() {
    let legacy = BASE64.encode(
        SessionCrypto::new(crate::testing::test_key(6))
            .encrypt_unbound(&rmp_serde::to_vec_named(&bindings()).unwrap())
            .unwrap(),
    );
    assert!(codec().decode("t1", "d", &legacy).is_err());
    assert!(accepting_codec().decode("t1", "d", &legacy).is_ok());
}

#[test]
fn legacy_blob_decodes_and_the_next_encode_is_bound() {
    let legacy = BASE64.encode(
        SessionCrypto::new(crate::testing::test_key(6))
            .encrypt_unbound(&rmp_serde::to_vec_named(&bindings()).unwrap())
            .unwrap(),
    );
    assert_eq!(
        accepting_codec().decode("t1", "d", &legacy).unwrap(),
        bindings()
    );

    let resealed = codec().encode("t1", "d", &bindings()).unwrap();
    assert_ne!(resealed, legacy);
    assert!(codec().decode("t1", "other", &resealed).is_err());
}

/// A blob that names a row-bound format opens only under the AAD of its row,
/// also while legacy blobs are read: a body with no binding behind the marker
/// is refused, not opened as a legacy blob.
#[test]
fn marked_blob_with_empty_aad_body_is_refused() {
    let crypto = SessionCrypto::new(crate::testing::test_key(6));
    let plaintext = rmp_serde::to_vec_named(&bindings()).unwrap();
    let marked = |body: &[u8]| {
        let mut blob = b"AXD\x01".to_vec();
        blob.extend_from_slice(body);
        BASE64.encode(blob)
    };
    let unbound = marked(&crypto.encrypt_unbound(&plaintext).unwrap());
    for reader in [codec(), accepting_codec()] {
        let decoded = reader.decode("t1", "d", &unbound);
        assert!(
            matches!(decoded, Err(SqlDeviceStoreError::Crypto(_))),
            "{decoded:?}"
        );
    }

    // Sealed under the AAD of its row, the same body opens.
    let aad = BoundFormat::DEVICE_BINDINGS_V1.aad(&device_row_id_v1("t1", "d"));
    let bound = marked(&crypto.seal_as_earlier_release(&aad, &plaintext).unwrap());
    assert_eq!(
        accepting_codec().decode("t1", "d", &bound).unwrap(),
        bindings()
    );
}

/// A guarded trust change that matched no row and finds the row at the
/// level it expected has not been applied: the caller writes again rather
/// than being told the transition happened.
#[test]
fn a_miss_that_finds_the_expected_level_is_retried_not_reported_applied() {
    use crate::device::store::TrustTransition;
    use crate::device::types::DeviceTrustLevel::{Revoked, Seen, Trusted};
    assert_eq!(super::transition_after_miss(Some(Trusted), Trusted), None);
    assert_eq!(
        super::transition_after_miss(Some(Revoked), Trusted),
        Some(TrustTransition::Refused { current: Revoked })
    );
    assert_eq!(
        super::transition_after_miss(None, Seen),
        Some(TrustTransition::Missing)
    );
}

/// A bindings blob sealed by 0.11.0 (`AXD 0x01`, ids joined by a zero byte)
/// still decodes under its own ids and not under another pair, and the next
/// encode writes the current format.
#[test]
fn a_blob_of_the_previous_format_decodes_and_is_replaced_on_encode() {
    let crypto = SessionCrypto::new(crate::testing::test_key(6));
    let body = crypto
        .seal_as_earlier_release(
            &BoundFormat::DEVICE_BINDINGS_V1.aad(&device_row_id_v1("t1", "d")),
            &rmp_serde::to_vec_named(&bindings()).unwrap(),
        )
        .unwrap();
    let mut blob = b"AXD\x01".to_vec();
    blob.extend_from_slice(&body);
    let stored = BASE64.encode(blob);

    assert!(
        codec().decode("t1", "d", &stored).is_err(),
        "default refuses"
    );
    assert_eq!(
        accepting_codec().decode("t1", "d", &stored).unwrap(),
        bindings()
    );
    assert!(accepting_codec().decode("t1", "other", &stored).is_err());
    let current = BASE64
        .decode(codec().encode("t1", "d", &bindings()).unwrap())
        .unwrap();
    assert!(current.starts_with(b"AXD\xc2"));
}

/// Ids that differ only in where a zero byte falls do not share a blob.
#[test]
fn ids_that_differ_only_by_a_zero_byte_split_do_not_share_a_blob() {
    let blob = codec().encode("a\0b", "c", &bindings()).unwrap();
    assert!(codec().decode("a", "b\0c", &blob).is_err());
    assert_eq!(codec().decode("a\0b", "c", &blob).unwrap(), bindings());
}

/// With legacy blobs rejected, an unmarked blob is refused.
#[test]
fn rejecting_legacy_blobs_refuses_an_unmarked_bindings_blob() {
    use crate::session::crypto::LegacyBlobs;
    let strict = BindingsCodec::encrypted(
        SessionCrypto::new(crate::testing::test_key(6)).with_legacy_blobs(LegacyBlobs::Reject),
    );
    let legacy = BASE64.encode(
        SessionCrypto::new(crate::testing::test_key(6))
            .encrypt_unbound(&rmp_serde::to_vec_named(&bindings()).unwrap())
            .unwrap(),
    );
    assert!(strict.decode("t1", "d", &legacy).is_err());
    // The 0.11.0 marked format is refused as well, not only the unmarked one.
    let body = SessionCrypto::new(crate::testing::test_key(6))
        .seal_as_earlier_release(
            &BoundFormat::DEVICE_BINDINGS_V1.aad(&device_row_id_v1("t1", "d")),
            &rmp_serde::to_vec_named(&bindings()).unwrap(),
        )
        .unwrap();
    let mut v1 = b"AXD\x01".to_vec();
    v1.extend_from_slice(&body);
    assert!(strict.decode("t1", "d", &BASE64.encode(&v1)).is_err());
    assert!(
        accepting_codec()
            .decode("t1", "d", &BASE64.encode(&v1))
            .is_ok()
    );
    let bound = strict.encode("t1", "d", &bindings()).unwrap();
    assert_eq!(strict.decode("t1", "d", &bound).unwrap(), bindings());
}

/// A blob of the previous format opened under a row id that holds a zero
/// byte is not re-sealed by a read: the joined id is ambiguous (another pair
/// of ids joins to the same bytes) and the bindings name no device or tenant,
/// so a re-seal could bind a copy from another row to this one for good. The
/// next write seals what the application holds. Unambiguous ids are
/// re-sealed, as before.
#[test]
fn a_previous_format_blob_under_an_ambiguous_row_id_is_not_resealed_by_a_read() {
    let crypto = SessionCrypto::new(crate::testing::test_key(6));
    let stored_under = |tenant: &str, device: &str| {
        let body = crypto
            .seal_as_earlier_release(
                &BoundFormat::DEVICE_BINDINGS_V1.aad(&device_row_id_v1(tenant, device)),
                &rmp_serde::to_vec_named(&bindings()).unwrap(),
            )
            .unwrap();
        let mut blob = b"AXD\x01".to_vec();
        blob.extend_from_slice(&body);
        BASE64.encode(blob)
    };

    // Sealed for ("a", "b\0c"), read as ("a\0b", "c"): the same joined bytes.
    let copied = stored_under("a", "b\0c");
    let (decoded, reseal) = accepting_codec()
        .decode_checked("a\0b", "c", &copied)
        .unwrap();
    assert_eq!(decoded, bindings());
    assert!(
        !reseal,
        "an ambiguous row id must not be re-sealed by a read"
    );

    let plain = stored_under("t1", "d");
    let (_, reseal) = accepting_codec().decode_checked("t1", "d", &plain).unwrap();
    assert!(
        reseal,
        "an unambiguous earlier-format blob is still migrated"
    );
}

/// No write leaves the column empty, so an empty one was emptied by someone
/// else or predates the column. A sealed store reads it as it does any blob
/// that proves no row: only while legacy blobs are read.
#[test]
fn an_empty_column_is_refused_like_a_blob_without_a_binding() {
    let sealed = codec();
    assert!(matches!(
        sealed.decode_checked("t1", "d", ""),
        Err(SqlDeviceStoreError::Crypto(CryptoError::Failed))
    ));
    assert!(matches!(
        sealed.renew("t1", "d", ""),
        Err(SqlDeviceStoreError::Crypto(CryptoError::Failed))
    ));

    let accepting = accepting_codec();
    let read = accepting.decode_checked("t1", "d", "").unwrap();
    assert_eq!(read, (Vec::new(), false), "read, and left as it is");
    assert!(matches!(
        accepting.renew("t1", "d", ""),
        Ok(Renewal::Legacy)
    ));

    let plaintext = BindingsCodec::plaintext();
    let read = plaintext.decode_checked("t1", "d", "").unwrap();
    assert_eq!(read, (Vec::new(), false));
    assert!(matches!(
        plaintext.renew("t1", "d", ""),
        Ok(Renewal::Current)
    ));

    // A device without bindings is sealed as one.
    let none = sealed.encode("t1", "d", &[]).unwrap();
    assert_eq!(sealed.decode("t1", "d", &none).unwrap(), Vec::new());
    assert!(sealed.decode("t1", "other", &none).is_err());
}
