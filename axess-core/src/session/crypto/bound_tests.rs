//! Row-bound encryption: a blob only opens for the row id it was sealed for.

use super::*;
use axess_clock::testing::Shift;

const KEY: [u8; 32] = crate::testing::test_key(5);
const A: &[u8] = b"session-a";
const B: &[u8] = b"session-b";

fn accepting() -> SessionCrypto {
    SessionCrypto::new(KEY).with_legacy_blobs(LegacyBlobs::Accept)
}

#[test]
fn blob_sealed_for_one_row_does_not_open_under_another() {
    let crypto = SessionCrypto::new(KEY);
    let sealed = crypto
        .seal_bound(BoundFormat::SESSION, A, b"admin data")
        .unwrap();
    assert!(
        crypto
            .open_bound(BoundFormat::SESSION, B, &[], &sealed)
            .is_err()
    );
    let opened = crypto
        .open_bound(BoundFormat::SESSION, A, &[], &sealed)
        .unwrap();
    assert_eq!(opened.plaintext, b"admin data");
    assert!(!opened.stale);
}

#[test]
fn a_different_domain_label_does_not_open() {
    let crypto = SessionCrypto::new(KEY);
    let sealed = crypto.seal_bound(BoundFormat::SESSION, A, b"data").unwrap();
    // Same marker, different label: the AAD differs, so authentication fails.
    let forged = BoundFormat {
        magic: BoundFormat::SESSION.magic,
        label: BoundFormat::DEVICE_BINDINGS.label,
    };
    assert!(crypto.open_bound(forged, A, &[], &sealed).is_err());
}

#[test]
fn tampered_aad_bytes_fail_authentication() {
    let crypto = SessionCrypto::new(KEY);
    let body = crypto
        .encrypt_with_aad(&BoundFormat::SESSION.aad(A), b"data")
        .unwrap();
    assert!(
        crypto
            .decrypt_with_aad(&BoundFormat::SESSION.aad(A), &body)
            .is_ok()
    );
    let mut aad = BoundFormat::SESSION.aad(A);
    *aad.last_mut().unwrap() ^= 1;
    assert!(crypto.decrypt_with_aad(&aad, &body).is_err());
    assert!(
        crypto.decrypt_unbound(&body).is_err(),
        "empty AAD must not open it"
    );
}

#[test]
fn legacy_blob_opens_and_is_flagged() {
    let crypto = accepting();
    let legacy = crypto.encrypt_unbound(b"old row").unwrap();
    assert!(!BoundFormat::SESSION.marks(&legacy));
    let opened = crypto
        .open_bound(BoundFormat::SESSION, A, &[], &legacy)
        .unwrap();
    assert_eq!(opened.plaintext, b"old row");
    assert!(opened.stale && opened.binding != Binding::Current);
    // Legacy blobs carry no id, so they open under any id: the fallback the
    // next save removes.
    assert!(
        crypto
            .open_bound(BoundFormat::SESSION, B, &[], &legacy)
            .is_ok()
    );
}

#[test]
fn marked_blob_never_falls_back_to_empty_aad() {
    // Legacy blobs are read, so the body alone opens under the EMPTY AAD.
    let crypto = accepting();
    let body = crypto.encrypt_unbound(b"smuggled").unwrap();
    let opened = crypto
        .open_bound(BoundFormat::SESSION, A, &[], &body)
        .unwrap();
    assert_eq!(opened.plaintext, b"smuggled");

    // An attacker-built blob: the marker in front of that body. It must be
    // refused, not accepted via the legacy path.
    let mut blob = BoundFormat::SESSION.magic.to_vec();
    blob.extend_from_slice(&body);
    assert!(matches!(
        crypto.open_bound(BoundFormat::SESSION, A, &[], &blob),
        Err(CryptoError::Failed)
    ));
}

#[test]
fn key_rotation_still_opens_bound_blobs() {
    let old = SessionCrypto::new(crate::testing::test_key(1));
    let sealed = old.seal_bound(BoundFormat::SESSION, A, b"rotated").unwrap();
    let rotated = SessionCrypto::new(crate::testing::test_key(2))
        .with_previous_key(crate::testing::test_key(1));
    let opened = rotated
        .open_bound(BoundFormat::SESSION, A, &[], &sealed)
        .unwrap();
    assert_eq!(opened.plaintext, b"rotated");
    assert!(
        rotated
            .open_bound(BoundFormat::SESSION, B, &[], &sealed)
            .is_err()
    );
}

fn v1_device_blob(crypto: &SessionCrypto, tenant: &str, device: &str, plaintext: &[u8]) -> Vec<u8> {
    let body = crypto
        .seal_as_earlier_release(
            &BoundFormat::DEVICE_BINDINGS_V1.aad(&device_row_id_v1(tenant, device)),
            plaintext,
        )
        .unwrap();
    let mut blob = BoundFormat::DEVICE_BINDINGS_V1.magic.to_vec();
    blob.extend_from_slice(&body);
    blob
}

fn open_device(
    crypto: &SessionCrypto,
    tenant: &str,
    device: &str,
    blob: &[u8],
) -> Result<Opened, CryptoError> {
    crypto.open_bound(
        BoundFormat::DEVICE_BINDINGS,
        &device_row_id(tenant, device),
        &[(
            BoundFormat::DEVICE_BINDINGS_V1,
            device_row_id_v1(tenant, device),
        )],
        blob,
    )
}

/// Ids that differ only in where a zero byte falls joined to the same bytes
/// under the 0.11.0 row id, so a blob sealed for one pair opened for the
/// other. The length-prefixed id keeps them apart.
#[test]
fn length_prefixed_row_ids_do_not_collide_where_zero_joined_ones_did() {
    assert_eq!(device_row_id_v1("a\0b", "c"), device_row_id_v1("a", "b\0c"));
    assert_ne!(device_row_id("a\0b", "c"), device_row_id("a", "b\0c"));

    let crypto = SessionCrypto::new(KEY);
    let sealed = crypto
        .seal_bound(
            BoundFormat::DEVICE_BINDINGS,
            &device_row_id("a\0b", "c"),
            b"x",
        )
        .unwrap();
    assert!(open_device(&crypto, "a\0b", "c", &sealed).is_ok());
    assert!(open_device(&crypto, "a", "b\0c", &sealed).is_err());
}

/// A blob written by 0.11.0 still opens, is flagged stale, and is sealed
/// afresh in the current format.
#[test]
fn a_device_blob_of_the_previous_format_opens_and_is_stale() {
    let crypto = accepting();
    let old = v1_device_blob(&crypto, "t", "d", b"bindings");
    let opened = open_device(&crypto, "t", "d", &old).unwrap();
    assert_eq!(opened.plaintext, b"bindings");
    assert!(opened.stale && opened.binding != Binding::Current);
    assert!(open_device(&crypto, "t", "other", &old).is_err());

    let fresh = crypto
        .seal_bound(
            BoundFormat::DEVICE_BINDINGS,
            &device_row_id("t", "d"),
            b"bindings",
        )
        .unwrap();
    assert!(!open_device(&crypto, "t", "d", &fresh).unwrap().stale);
}

/// With legacy blobs rejected, a blob without a marker is refused (it opens
/// under any row id, so it cannot be told from a moved one), while bound
/// blobs of every format still open.
#[test]
fn rejecting_legacy_blobs_refuses_unmarked_blobs_only() {
    let open = accepting();
    let strict = SessionCrypto::new(KEY).with_legacy_blobs(LegacyBlobs::Reject);
    let legacy = open.encrypt_unbound(b"old row").unwrap();

    assert!(
        open.open_bound(BoundFormat::SESSION, A, &[], &legacy)
            .is_ok()
    );
    assert!(
        strict
            .open_bound(BoundFormat::SESSION, A, &[], &legacy)
            .is_err()
    );
    assert!(
        strict
            .open_bound(BoundFormat::SESSION, B, &[], &legacy)
            .is_err()
    );

    let bound = strict
        .seal_bound(BoundFormat::SESSION, A, b"new row")
        .unwrap();
    assert!(
        strict
            .open_bound(BoundFormat::SESSION, A, &[], &bound)
            .is_ok()
    );
    // The 0.11.0 marked format is refused too; only the policy that reads
    // legacy blobs opens it.
    let old_device = v1_device_blob(&strict, "t", "d", b"bindings");
    assert!(open_device(&strict, "t", "d", &old_device).is_err());
    assert!(open_device(&open, "t", "d", &old_device).is_ok());
}

/// Reject is the default: a deployment must opt in to reading blobs that are
/// not bound to their row.
#[test]
fn legacy_blobs_are_refused_by_default() {
    let crypto = SessionCrypto::new(KEY);
    let legacy = crypto.encrypt_unbound(b"old row").unwrap();
    assert!(
        crypto
            .open_bound(BoundFormat::SESSION, A, &[], &legacy)
            .is_err()
    );
    let v1 = v1_device_blob(&crypto, "t", "d", b"bindings");
    assert!(open_device(&crypto, "t", "d", &v1).is_err());
}

/// Acceptance ends at the cutoff, read from the injected clock.
#[test]
fn legacy_blobs_are_accepted_only_until_the_cutoff() {
    use axess_clock::testing::MockClock;
    let t0 = axess_clock::Timestamp::from_unix_seconds(1_700_000_000).unwrap();
    let clock = Arc::new(MockClock::at(t0));
    let crypto = SessionCrypto::new(KEY)
        .with_legacy_blobs(LegacyBlobs::AcceptUntil(
            t0.plus(axess_clock::SignedDuration::hours(1)),
        ))
        .with_clock(clock.clone());
    let legacy = crypto.encrypt_unbound(b"old row").unwrap();
    let v1 = v1_device_blob(&crypto, "t", "d", b"bindings");

    assert!(
        crypto
            .open_bound(BoundFormat::SESSION, A, &[], &legacy)
            .is_ok()
    );
    assert!(open_device(&crypto, "t", "d", &v1).is_ok());
    clock.set(t0.plus(axess_clock::SignedDuration::hours(1)));
    assert!(
        crypto
            .open_bound(BoundFormat::SESSION, A, &[], &legacy)
            .is_err()
    );
    assert!(open_device(&crypto, "t", "d", &v1).is_err());
    // Blobs in the current format are unaffected by the cutoff.
    let bound = crypto.seal_bound(BoundFormat::SESSION, A, b"new").unwrap();
    assert!(
        crypto
            .open_bound(BoundFormat::SESSION, A, &[], &bound)
            .is_ok()
    );
}

/// A pre-binding nonce is random, so about one legacy blob in 2^32 starts
/// with the four marker bytes. A policy that reads legacy blobs opens it
/// all the same, and the default refuses it.
#[test]
fn a_legacy_blob_whose_nonce_starts_with_the_marker_still_opens() {
    struct MarkerNonce;
    impl axess_rng::SecureRng for MarkerNonce {
        fn fill_bytes(&self, dest: &mut [u8]) {
            for (i, byte) in dest.iter_mut().enumerate() {
                *byte = BoundFormat::SESSION.magic.get(i).copied().unwrap_or(0x5a);
            }
        }
    }
    let sealer = SessionCrypto::new(KEY).with_rng(Arc::new(MarkerNonce));
    let legacy = sealer.encrypt_unbound(b"old row").unwrap();
    assert!(
        BoundFormat::SESSION.marks(&legacy),
        "the nonce reads as a marker"
    );

    let opened = accepting()
        .open_bound(BoundFormat::SESSION, A, &[], &legacy)
        .unwrap();
    assert_eq!(opened.plaintext, b"old row");
    assert!(opened.binding != Binding::Current);
    assert!(
        SessionCrypto::new(KEY)
            .open_bound(BoundFormat::SESSION, A, &[], &legacy)
            .is_err()
    );
}

/// A blob in the current format that only the previous key opens is
/// reported stale, so the caller re-seals it; once re-sealed it opens with
/// the new key alone.
#[test]
fn a_blob_opened_with_the_previous_key_is_stale() {
    let old = SessionCrypto::new(crate::testing::test_key(1));
    let sealed = old
        .seal_bound(
            BoundFormat::DEVICE_BINDINGS,
            &device_row_id("t", "d"),
            b"bindings",
        )
        .unwrap();

    let rotated = SessionCrypto::new(crate::testing::test_key(2))
        .with_previous_key(crate::testing::test_key(1));
    let opened = open_device(&rotated, "t", "d", &sealed).unwrap();
    assert_eq!(opened.plaintext, b"bindings");
    assert!(opened.stale, "the previous key opened it");

    let resealed = rotated
        .seal_bound(
            BoundFormat::DEVICE_BINDINGS,
            &device_row_id("t", "d"),
            &opened.plaintext,
        )
        .unwrap();
    let new_only = SessionCrypto::new(crate::testing::test_key(2));
    let again = open_device(&new_only, "t", "d", &resealed).unwrap();
    assert!(!again.stale);
    assert!(open_device(&new_only, "t", "d", &sealed).is_err());
}

/// The same holds for the marker of the per-record-subkey layout: a legacy
/// blob whose nonce happens to start with it opens under a policy that reads
/// legacy blobs, and is refused by the default.
#[test]
fn a_legacy_blob_whose_nonce_starts_with_the_subkeyed_marker_still_opens() {
    struct SubkeyedMarkerNonce;
    impl axess_rng::SecureRng for SubkeyedMarkerNonce {
        fn fill_bytes(&self, dest: &mut [u8]) {
            let marker = BoundFormat::SESSION.subkeyed_magic();
            for (i, byte) in dest.iter_mut().enumerate() {
                *byte = marker.get(i).copied().unwrap_or(0x5a);
            }
        }
    }
    let sealer = SessionCrypto::new(KEY).with_rng(Arc::new(SubkeyedMarkerNonce));
    let legacy = sealer.encrypt_unbound(b"old row").unwrap();
    assert!(legacy.starts_with(&BoundFormat::SESSION.subkeyed_magic()));

    let opened = accepting()
        .open_bound(BoundFormat::SESSION, A, &[], &legacy)
        .expect("a readable legacy blob opens whatever its nonce looks like");
    assert_eq!(opened.plaintext, b"old row");
    assert!(opened.binding != Binding::Current);
    assert!(
        SessionCrypto::new(KEY)
            .open_bound(BoundFormat::SESSION, A, &[], &legacy)
            .is_err()
    );
}

/// An application that seals its own data with the public `encrypt_with_aad`
/// under the session key must not be able to forge a row: output made with
/// an AAD that names the format and a row id, marked as the direct layout,
/// is refused under every policy, because the public seal runs under a key
/// of its own and a legacy blob is read under the configured key alone. The
/// direct layout as an earlier release sealed it is still read where legacy
/// blobs are.
#[test]
fn the_public_seal_never_opens_as_a_row() {
    let crypto = SessionCrypto::new(KEY);
    let body = crypto
        .encrypt_with_aad(&BoundFormat::SESSION.aad(A), b"forged")
        .unwrap();
    let mut blob = BoundFormat::SESSION.magic.to_vec();
    blob.extend_from_slice(&body);
    for reader in [SessionCrypto::new(KEY), accepting()] {
        assert!(
            reader
                .open_bound(BoundFormat::SESSION, A, &[], &blob)
                .is_err(),
            "a blob made with encrypt_with_aad opened as a row"
        );
    }
    let earlier = crypto
        .seal_direct_layout(BoundFormat::SESSION, A, b"from an earlier release")
        .unwrap();
    assert!(
        crypto
            .open_bound(BoundFormat::SESSION, A, &[], &earlier)
            .is_err()
    );
    assert!(
        accepting()
            .open_bound(BoundFormat::SESSION, A, &[], &earlier)
            .is_ok(),
        "a policy that reads legacy blobs still reads the direct layout"
    );
}

/// Output of the public `encrypt_with_aad`, made with the AAD of a row and
/// marked as the direct layout, opens as no row under a policy that reads
/// legacy blobs: not as a session, and not as either device format.
#[test]
fn the_public_seal_opens_as_no_row_where_legacy_blobs_are_read() {
    assert_the_public_seal_opens_as_no_row(BoundFormat::SESSION);
    assert_the_public_seal_opens_as_no_row(BoundFormat::DEVICE_BINDINGS);
    #[cfg(all(feature = "device", feature = "valkey"))]
    assert_the_public_seal_opens_as_no_row(BoundFormat::DEVICE_ROW);
}

fn assert_the_public_seal_opens_as_no_row(format: BoundFormat) {
    let body = SessionCrypto::new(KEY)
        .encrypt_with_aad(&format.aad(A), b"forged")
        .unwrap();
    let mut blob = format.magic.to_vec();
    blob.extend_from_slice(&body);
    assert!(
        accepting().open_bound(format, A, &[], &blob).is_err(),
        "a blob made with encrypt_with_aad opened as the row of {:?}",
        format.magic
    );
}

/// An empty AAD would make the blob open as a pre-binding row of any id.
#[test]
fn the_public_seal_refuses_an_empty_aad() {
    let crypto = SessionCrypto::new(KEY);
    assert!(
        crypto.encrypt_with_aad(&[], b"x").is_err(),
        "a blob sealed with no AAD opens as an unbound row"
    );
    assert!(crypto.encrypt_with_aad(b"app.v1", b"x").is_ok());
}

/// The strict open reads the current sealed form of a format, bound to the
/// row it is asked for, and nothing else, under every legacy policy.
mod open_current {
    use super::*;

    fn policies() -> [LegacyBlobs; 3] {
        let far =
            axess_clock::Timestamp::from_unix_seconds(4_000_000_000).expect("a valid instant");
        [
            LegacyBlobs::Reject,
            LegacyBlobs::AcceptUntil(far),
            LegacyBlobs::Accept,
        ]
    }

    fn crypto(policy: LegacyBlobs) -> SessionCrypto {
        SessionCrypto::new(crate::testing::test_key(1)).with_legacy_blobs(policy)
    }

    #[test]
    fn the_current_form_opens_for_its_row_only() {
        for policy in policies() {
            let crypto = crypto(policy);
            let sealed = crypto
                .seal_bound(BoundFormat::SESSION, A, b"a session")
                .unwrap();
            assert_eq!(sealed[..4], [0x41, 0x58, 0x53, 0xC2]);
            let opened = crypto
                .open_current(BoundFormat::SESSION, A, &sealed)
                .expect("the row it was sealed for");
            assert_eq!(opened.plaintext, b"a session");
            assert!(!opened.stale);
            assert!(
                crypto
                    .open_current(BoundFormat::SESSION, B, &sealed)
                    .is_err()
            );
        }
    }

    #[test]
    fn a_blob_only_the_previous_key_opens_is_stale() {
        let old = SessionCrypto::new(crate::testing::test_key(2));
        let sealed = old.seal_bound(BoundFormat::SESSION, A, b"rotated").unwrap();
        let rotated = SessionCrypto::new(crate::testing::test_key(1))
            .with_previous_key(crate::testing::test_key(2));
        let opened = rotated
            .open_current(BoundFormat::SESSION, A, &sealed)
            .expect("the previous key opens it");
        assert_eq!(opened.plaintext, b"rotated");
        assert!(opened.stale);
    }

    /// Every blob that is not the current form of the session format: the
    /// first session format (marker `81`), the direct layout of either
    /// format, no marker and no binding, and the current marker put before
    /// a body that was sealed without a binding.
    #[test]
    fn nothing_but_the_current_form_opens_under_any_policy() {
        for policy in policies() {
            let crypto = crypto(policy);
            let first_format = crypto
                .seal_bound_as_earlier_release(BoundFormat::SESSION_V1, A, b"earlier")
                .unwrap();
            assert_eq!(first_format[..4], [0x41, 0x58, 0x53, 0x81]);
            let unbound = crypto.encrypt_unbound(b"earlier").unwrap();
            let mut marked_unbound = BoundFormat::SESSION.subkeyed_magic().to_vec();
            marked_unbound.extend_from_slice(&unbound);
            let refused = [
                ("the first session format", first_format),
                (
                    "the direct layout of the first format",
                    crypto
                        .seal_direct_layout(BoundFormat::SESSION_V1, A, b"earlier")
                        .unwrap(),
                ),
                (
                    "the direct layout of the current format",
                    crypto
                        .seal_direct_layout(BoundFormat::SESSION, A, b"earlier")
                        .unwrap(),
                ),
                ("a blob with no binding", unbound),
                ("the current marker before an unbound body", marked_unbound),
                ("an empty blob", Vec::new()),
                (
                    "the marker alone",
                    BoundFormat::SESSION.subkeyed_magic().to_vec(),
                ),
            ];
            for (what, blob) in refused {
                assert!(
                    crypto.open_current(BoundFormat::SESSION, A, &blob).is_err(),
                    "{what} opened under {policy:?}"
                );
            }
        }
    }

    /// The policy still governs the open the device stores use: the same
    /// unbound blob that the strict open refuses is read there under
    /// `Accept`.
    #[test]
    fn the_legacy_open_still_reads_an_unbound_blob_under_accept() {
        let crypto = crypto(LegacyBlobs::Accept);
        let unbound = crypto.encrypt_unbound(b"a device row").unwrap();
        assert!(
            crypto
                .open_current(BoundFormat::SESSION, A, &unbound)
                .is_err()
        );
        let opened = crypto
            .open_bound(BoundFormat::SESSION, A, &[], &unbound)
            .expect("the legacy open reads it");
        assert_eq!(opened.binding, Binding::Unbound);
    }
}

/// A blob in the current format that does not open is refused once, for that
/// reason: the log does not also call it a blob without a row binding, which
/// would send an operator looking for rows of an old release.
#[test]
fn a_blob_of_the_current_format_that_does_not_open_is_not_called_unbound() {
    let crypto = SessionCrypto::new(KEY);
    let sealed = crypto.seal_bound(BoundFormat::SESSION, A, b"data").unwrap();
    let capture = axess_testing::mock_tracing::TracingCapture::install();
    assert!(
        crypto
            .open_bound(BoundFormat::SESSION, B, &[], &sealed)
            .is_err()
    );
    assert!(capture.contains("blob decryption failed"));
    assert!(!capture.contains("without a row binding"));
}
