//! Pure tests (script text, argument assembly, status mapping, TTL and sweep
//! decisions) plus `#[ignore]` integration tests that need a live server:
//! `VALKEY_URL=redis://127.0.0.1:6399 cargo test -p axess-core --features valkey -- --ignored valkey_device`.

use axess_clock::testing::Shift;
use axess_clock::{SignedDuration, Timestamp};
use fred::bytes::Bytes;

use super::policy::{SweepStep, plan_sweep, ttl_seconds};
use super::row::{fingerprint_hex, fingerprint_key, fingerprint_set_key, fingerprint_zset_key};
use super::scripts::{
    DROP_ABSENT_FINGERPRINT, DROP_STALE_FINGERPRINT, PRUNE_ABSENT, PRUNE_MISMATCH, REMOVE_DEVICE,
    ScriptStatus, WRITE_ROW, pair_replies, parse_status, prune_args, prune_mismatch_args,
    remove_args, row_keys, write_row_args,
};
use super::*;
use crate::testing::valkey_sweep::Swept;

fn t0() -> Timestamp {
    Timestamp::from_utc(2026, 1, 1, 0, 0, 0).unwrap()
}

fn device(level: DeviceTrustLevel, last_seen: Timestamp) -> Device {
    Device {
        id: axess_identity::testing::device("dev-1"),
        tenant_id: axess_identity::testing::tenant("tenant-1"),
        user_id: Some(axess_identity::testing::user("user-1")),
        trust_level: level,
        fingerprint_hash: FingerprintHash::from_bytes([0xaa; 32]),
        first_seen_at: last_seen,
        last_seen_at: last_seen,
        revoked_at: (level == DeviceTrustLevel::Revoked).then_some(last_seen),
        demoted_at: None,
        bindings: Vec::new(),
    }
}

const DAY: i64 = 86_400;

#[test]
fn ttl_covers_the_whole_ladder_per_level() {
    let cfg = SweepConfig::default(); // 90 / 30 / 7
    let now = t0();
    let idle = |days: i64| now.minus(SignedDuration::days(i32::try_from(days).unwrap()));
    // (level, last_seen, expected ttl seconds)
    let mut revoked = device(DeviceTrustLevel::Revoked, idle(1));
    revoked.revoked_at = Some(idle(2));
    let mut demoted_seen = device(DeviceTrustLevel::Seen, idle(100));
    demoted_seen.demoted_at = Some(idle(2));
    let mut sighted_after_demotion = device(DeviceTrustLevel::Seen, now);
    sighted_after_demotion.demoted_at = Some(idle(40));
    let cases = [
        // Trusted lives 90 + 30 + 7 days past the last sighting.
        (device(DeviceTrustLevel::Trusted, now), Some(127 * DAY)),
        (device(DeviceTrustLevel::Trusted, idle(100)), Some(27 * DAY)),
        // Never-Trusted Seen lives seen_idle + grace past the last sighting.
        (device(DeviceTrustLevel::Seen, now), Some(37 * DAY)),
        (demoted_seen, Some(35 * DAY)),
        // A sighting after the demotion restarts the window.
        (sighted_after_demotion, Some(37 * DAY)),
        // Unknown is never removed by retention.
        (device(DeviceTrustLevel::Unknown, idle(400)), None),
        // Revoked: grace from revoked_at.
        (revoked, Some(5 * DAY)),
        // Past due floors at one second.
        (device(DeviceTrustLevel::Seen, idle(500)), Some(1)),
    ];
    for (d, want) in cases {
        assert_eq!(ttl_seconds(&cfg, &d, now), want, "{:?}", d.trust_level);
    }
}

/// A window near the top of the range cannot be added to a sighting: the row
/// then simply has no expiry, and the save that computes it does not panic.
#[test]
fn a_window_too_long_to_add_means_no_expiry() {
    let huge = std::time::Duration::from_secs(i64::MAX.unsigned_abs() / 1000);
    let cfg = SweepConfig::builder()
        .trusted_idle(huge)
        .seen_idle(huge)
        .revoked_grace(huge)
        .build()
        .unwrap();
    let mut revoked = device(DeviceTrustLevel::Revoked, t0());
    revoked.revoked_at = Some(t0());
    for d in [
        device(DeviceTrustLevel::Trusted, t0()),
        device(DeviceTrustLevel::Seen, t0()),
        revoked,
    ] {
        assert_eq!(ttl_seconds(&cfg, &d, t0()), None, "{:?}", d.trust_level);
    }
    // A long but representable window still yields a TTL.
    let long = SweepConfig::builder()
        .trusted_idle(std::time::Duration::from_hours(365 * 50 * 24))
        .build()
        .unwrap();
    assert!(ttl_seconds(&long, &device(DeviceTrustLevel::Trusted, t0()), t0()).is_some());
}

#[test]
fn trusted_ttl_outlives_the_demotion_and_its_seen_window() {
    let cfg = SweepConfig::default();
    let d = device(DeviceTrustLevel::Trusted, t0());
    let ttl = ttl_seconds(&cfg, &d, t0()).unwrap();
    // A Trusted key must not expire at 90 days, before the sweep can demote
    // it, nor before the Seen window that follows the demotion.
    let two_windows = cfg.trusted_idle.checked_add(cfg.seen_idle).unwrap();
    assert!(ttl > i64::try_from(two_windows.as_secs()).unwrap());
}

/// The shared ladder, through the Valkey planner and the stamp the sweep
/// writes: the level each row settles at matches the other backends.
#[test]
fn sweep_plan_follows_the_ladder_table() {
    use crate::device::store::{demotion_stamp, ladder::LADDER};
    let cfg = SweepConfig::default();
    let now = t0();
    for r in LADDER {
        let mut d = device(r.level, r.last_seen(now));
        d.demoted_at = r.demoted_at(now);
        let (level, stamp) = match plan_sweep(&d, &cfg, now) {
            SweepStep::Demote { level, .. } => (
                level,
                demotion_stamp(d.trust_level, level, d.demoted_at, now),
            ),
            _ => (d.trust_level, d.demoted_at),
        };
        let what = (r.level, r.idle_days, r.demoted_days_ago);
        assert_eq!(level, r.want, "{what:?}");
        // A Trusted row demoted by this pass is stamped with `now`; nothing
        // else gains a stamp.
        let demoted_now = r.level == DeviceTrustLevel::Trusted && level == DeviceTrustLevel::Seen;
        assert_eq!(stamp == Some(now), demoted_now, "{what:?}");
    }
}

#[test]
fn sweep_plan_table() {
    let cfg = SweepConfig::default();
    let now = t0();
    let ago = |days: i64| now.minus(SignedDuration::days(i32::try_from(days).unwrap()));
    let demote = |level, t2s, s2r| SweepStep::Demote {
        level,
        trusted_to_seen: t2s,
        seen_to_revoked: s2r,
    };
    let mut old_revoked = device(DeviceTrustLevel::Revoked, ago(40));
    old_revoked.revoked_at = Some(ago(8));
    let mut fresh_revoked = device(DeviceTrustLevel::Revoked, ago(40));
    fresh_revoked.revoked_at = Some(ago(2));
    let cases = [
        (device(DeviceTrustLevel::Trusted, ago(89)), SweepStep::Keep),
        (
            device(DeviceTrustLevel::Trusted, ago(100)),
            demote(DeviceTrustLevel::Seen, true, false),
        ),
        // Idle past both windows still stops at Seen: one step per pass.
        (
            device(DeviceTrustLevel::Trusted, ago(400)),
            demote(DeviceTrustLevel::Seen, true, false),
        ),
        (device(DeviceTrustLevel::Seen, ago(29)), SweepStep::Keep),
        (
            device(DeviceTrustLevel::Seen, ago(31)),
            demote(DeviceTrustLevel::Revoked, false, true),
        ),
        (device(DeviceTrustLevel::Unknown, ago(900)), SweepStep::Keep),
        (old_revoked, SweepStep::Purge),
        (fresh_revoked, SweepStep::Keep),
    ];
    for (d, want) in cases {
        assert_eq!(plan_sweep(&d, &cfg, now), want, "{:?}", d.trust_level);
    }
}

#[test]
fn sweep_never_plans_a_revoked_row_to_a_less_revoked_level() {
    let cfg = SweepConfig::default();
    for days in [0, 5, 31, 121, 1000] {
        let d = device(
            DeviceTrustLevel::Revoked,
            t0().minus(SignedDuration::days(days)),
        );
        let step = plan_sweep(&d, &cfg, t0());
        assert!(
            matches!(step, SweepStep::Keep | SweepStep::Purge),
            "{step:?}"
        );
    }
}

#[test]
fn status_mapping() {
    assert_eq!(parse_status("ok"), Some(ScriptStatus::Ok));
    assert_eq!(parse_status("missing"), Some(ScriptStatus::Missing));
    assert_eq!(parse_status("conflict"), Some(ScriptStatus::Conflict));
    assert_eq!(parse_status("OK"), None);
    assert_eq!(parse_status(""), None);
}

#[test]
fn write_row_args_are_ordered_and_binary_safe() {
    let args = write_row_args(
        Some(&[0, 255, 1]),
        &[9, 0],
        Some(42),
        "dev-1",
        1_700_000_000,
        &["A", "R"],
    );
    assert_eq!(
        args,
        vec![
            Value::Bytes(Bytes::from_static(&[0, 255, 1])),
            Value::Bytes(Bytes::from_static(&[9, 0])),
            Value::Integer(42),
            Value::Bytes(Bytes::from_static(b"dev-1")),
            Value::Integer(1_700_000_000),
            Value::Bytes(Bytes::from_static(b"A")),
            Value::Bytes(Bytes::from_static(b"R")),
        ]
    );
    // No expiry is encoded as 0, which the script treats as "persist"; no
    // expectation is encoded as empty, which the script reads as "absent".
    let bare = write_row_args(None, b"b", None, "d", 0, &[]);
    assert_eq!(bare[0], Value::Bytes(Bytes::new()));
    assert_eq!(bare[2], Value::Integer(0));
    assert_eq!(bare.len(), 5);
}

#[test]
fn remove_args_encode_unconditional_as_empty() {
    assert_eq!(
        remove_args(None, "d", &[]),
        vec![
            Value::Bytes(Bytes::new()),
            Value::Bytes(Bytes::from_static(b"d"))
        ]
    );
    assert_eq!(
        remove_args(Some(b"row"), "d", &["R"])[0],
        Value::Bytes(Bytes::from_static(b"row"))
    );
    assert_eq!(
        remove_args(None, "d", &["R", "F"])[2..],
        [
            Value::Bytes(Bytes::from_static(b"R")),
            Value::Bytes(Bytes::from_static(b"F"))
        ]
    );
}

#[test]
fn scripts_compare_before_they_write_or_delete() {
    let pos = |s: &str, needle: &str| s.find(needle).unwrap_or_else(|| panic!("{needle}"));
    // The row swap compares the stored bytes to the expectation before SET.
    assert!(pos(WRITE_ROW, "current ~= ARGV[1]") < pos(WRITE_ROW, "'SET'"));
    // The index changes ride after the row write, in the same script.
    assert!(pos(WRITE_ROW, "'SET', KEYS[1]") < pos(WRITE_ROW, "'SADD'"));
    // The fingerprint index is written after the row, with the sighting as
    // the score, the plain set of the earlier layout is emptied of this
    // device, and the single-id key of an earlier release goes only while it
    // points at this device.
    assert!(pos(WRITE_ROW, "'SET', KEYS[1]") < pos(WRITE_ROW, "'ZADD', KEYS[2], ARGV[5], ARGV[4]"));
    assert!(pos(WRITE_ROW, "'ZADD', KEYS[2]") < pos(WRITE_ROW, "'SREM', KEYS[3], ARGV[4]"));
    assert!(pos(WRITE_ROW, "GET', KEYS[4]) == ARGV[4]") < pos(WRITE_ROW, "'DEL', KEYS[4]"));
    assert!(pos(REMOVE_DEVICE, "current ~= ARGV[1]") < pos(REMOVE_DEVICE, "'DEL', KEYS[1]"));
    assert!(pos(REMOVE_DEVICE, "unlist(KEYS[2], ARGV[2])") > pos(REMOVE_DEVICE, "'DEL', KEYS[1]"));
    assert!(pos(REMOVE_DEVICE, "'SREM', KEYS[3], ARGV[2]") > pos(REMOVE_DEVICE, "'DEL', KEYS[1]"));
    assert!(pos(REMOVE_DEVICE, "GET', KEYS[4]) == ARGV[2]") < pos(REMOVE_DEVICE, "'DEL', KEYS[4]"));
    // A stale fingerprint entry goes only if it points here AND the row is
    // still the bytes that were judged.
    assert!(
        pos(DROP_STALE_FINGERPRINT, "GET', KEYS[1]) == ARGV[1]")
            < pos(DROP_STALE_FINGERPRINT, "'DEL'")
    );
    assert!(
        pos(DROP_STALE_FINGERPRINT, "GET', KEYS[2]) == ARGV[2]")
            < pos(DROP_STALE_FINGERPRINT, "'DEL'")
    );
    // A mismatched member is removed only while its row is the judged bytes.
    assert!(
        pos(PRUNE_MISMATCH, "GET', KEYS[i + 1]) == ARGV[n + i]")
            < pos(PRUNE_MISMATCH, "unlist(KEYS[1], ARGV[i])")
    );
    assert_eq!(
        prune_mismatch_args(&[("a".into(), b"ra".to_vec()), ("b".into(), b"rb".to_vec())]).len(),
        4
    );
}

// ── row binding (no server needed: encode/decode never touch the client) ──

fn offline_store() -> ValkeyDeviceStore {
    let client = Client::new(Config::default(), None, None, None);
    ValkeyDeviceStore::new(client, crate::testing::test_key(7))
}

/// A sealed row moved to another device's key must not open there.
#[test]
fn a_sealed_row_does_not_open_under_another_device_id() {
    let s = offline_store();
    let a = device(DeviceTrustLevel::Trusted, t0());
    let sealed = s.encode_row(&a).unwrap();
    assert!(sealed.starts_with(b"AXR\xc2"));
    let (tenant, id) = (a.tenant_id.to_string(), a.id.to_string());
    assert_eq!(s.decode_row(&tenant, &id, &sealed).unwrap(), a);
    assert!(s.decode_row(&tenant, "dev-2", &sealed).is_err());
    assert!(s.decode_row("tenant-2", &id, &sealed).is_err());
}

/// A row written before binding (plain AES-GCM, no marker) still reads, and
/// the next encode seals it in the bound form.
#[test]
fn a_legacy_row_reads_and_is_resealed_bound() {
    let s = offline_store().with_legacy_blobs(crate::session::crypto::LegacyBlobs::Accept);
    let a = device(DeviceTrustLevel::Seen, t0());
    let legacy = s
        .crypto
        .as_ref()
        .unwrap()
        .encrypt_unbound(&rmp_serde::to_vec_named(&a).unwrap())
        .unwrap();
    assert!(!legacy.starts_with(b"AXR\xc2"));
    let (tenant, id) = (a.tenant_id.to_string(), a.id.to_string());
    let read = s.decode_row(&tenant, &id, &legacy).unwrap();
    assert_eq!(read, a);
    let resealed = s.encode_row(&read).unwrap();
    assert!(resealed.starts_with(b"AXR\xc2"));
    assert!(s.decode_row(&tenant, "dev-2", &resealed).is_err());
}

/// A row sealed by 0.11.0 (`AXR 0x01`, ids joined by a zero byte) still
/// reads under its own device, not under another, and the next encode seals
/// the current format.
#[test]
fn a_row_of_the_previous_sealed_format_reads_and_is_resealed() {
    use crate::session::crypto::{BoundFormat, LegacyBlobs, device_row_id_v1};
    let s = offline_store().with_legacy_blobs(LegacyBlobs::Accept);
    let a = device(DeviceTrustLevel::Seen, t0());
    let (tenant, id) = (a.tenant_id.to_string(), a.id.to_string());
    let body = s
        .crypto
        .as_ref()
        .unwrap()
        .seal_as_earlier_release(
            &BoundFormat::DEVICE_ROW_V1.aad(&device_row_id_v1(&tenant, &id)),
            &rmp_serde::to_vec_named(&a).unwrap(),
        )
        .unwrap();
    let mut old = b"AXR\x01".to_vec();
    old.extend_from_slice(&body);

    assert_eq!(s.decode_row(&tenant, &id, &old).unwrap(), a);
    assert!(s.decode_row(&tenant, "dev-2", &old).is_err());
    assert!(s.encode_row(&a).unwrap().starts_with(b"AXR\xc2"));

    // Under the default policy (and under Reject) the 0.11.0 format is
    // refused too, ambiguous zero-joined ids and all.
    let strict = offline_store();
    assert!(strict.decode_row(&tenant, &id, &old).is_err());
}

/// A legacy row sealed for one device and stored under another device's key
/// is refused whatever the policy, and nothing seals it under the new key.
#[test]
fn a_legacy_row_moved_to_another_key_is_refused_and_not_resealed() {
    use crate::session::crypto::LegacyBlobs;
    let a = device(DeviceTrustLevel::Trusted, t0());
    let legacy = offline_store()
        .crypto
        .as_ref()
        .unwrap()
        .encrypt_unbound(&rmp_serde::to_vec_named(&a).unwrap())
        .unwrap();
    let (tenant, id) = (a.tenant_id.to_string(), a.id.to_string());

    // The default refuses every legacy blob.
    assert!(
        offline_store()
            .decode_row_checked("tenant-2", "dev-2", &legacy)
            .is_err()
    );

    // Accepting legacy blobs still checks the row's own ids against the key.
    let accepting = offline_store().with_legacy_blobs(LegacyBlobs::Accept);
    assert!(
        accepting
            .decode_row_checked("tenant-2", "dev-2", &legacy)
            .is_err()
    );
    assert!(
        accepting
            .decode_row_checked(&tenant, "dev-2", &legacy)
            .is_err()
    );
    // The tenant alone is enough to refuse it: the device id matches here.
    let other_tenant = axess_identity::testing::tenant("tenant-2").to_string();
    let moved = accepting.decode_row_checked(&other_tenant, &id, &legacy);
    assert!(
        matches!(moved, Err(ValkeyDeviceStoreError::Crypto(_))),
        "{moved:?}"
    );
    let (read, stale) = accepting.decode_row_checked(&tenant, &id, &legacy).unwrap();
    assert_eq!(read, a);
    assert!(stale, "the row under its own key is still re-sealed");
}

/// A cutoff on the injected clock ends the acceptance of legacy rows.
#[test]
fn legacy_rows_are_accepted_only_until_the_cutoff() {
    use crate::session::crypto::{LegacyBlobs, SessionCrypto};
    use axess_clock::testing::MockClock;
    let a = device(DeviceTrustLevel::Seen, t0());
    let (tenant, id) = (a.tenant_id.to_string(), a.id.to_string());
    let clock = std::sync::Arc::new(MockClock::at(t0()));
    let crypto = SessionCrypto::new(crate::testing::test_key(7))
        .with_legacy_blobs(LegacyBlobs::AcceptUntil(t0().plus(SignedDuration::days(1))))
        .with_clock(clock.clone());
    let legacy = crypto
        .encrypt_unbound(&rmp_serde::to_vec_named(&a).unwrap())
        .unwrap();
    let s =
        ValkeyDeviceStore::with_crypto(Client::new(Config::default(), None, None, None), crypto);

    assert!(s.decode_row_checked(&tenant, &id, &legacy).is_ok());
    clock.set(t0().plus(SignedDuration::days(1)));
    assert!(s.decode_row_checked(&tenant, &id, &legacy).is_err());
}

/// With legacy blobs rejected, an unmarked row is refused and a marked one
/// reads.
#[test]
fn rejecting_legacy_blobs_refuses_an_unmarked_row() {
    use crate::session::crypto::LegacyBlobs;
    let s = offline_store().with_legacy_blobs(LegacyBlobs::Reject);
    let a = device(DeviceTrustLevel::Seen, t0());
    let (tenant, id) = (a.tenant_id.to_string(), a.id.to_string());
    let legacy = s
        .crypto
        .as_ref()
        .unwrap()
        .encrypt_unbound(&rmp_serde::to_vec_named(&a).unwrap())
        .unwrap();
    assert!(s.decode_row(&tenant, &id, &legacy).is_err());
    let sealed = s.encode_row(&a).unwrap();
    assert_eq!(s.decode_row(&tenant, &id, &sealed).unwrap(), a);
}

/// A row from before `demoted_at` existed reads with no demotion.
#[test]
fn a_row_without_demoted_at_reads_as_never_trusted() {
    #[derive(serde::Serialize)]
    struct OldRow {
        id: crate::authn::ids::DeviceId,
        tenant_id: crate::authn::ids::TenantId,
        user_id: Option<crate::authn::ids::UserId>,
        trust_level: DeviceTrustLevel,
        fingerprint_hash: FingerprintHash,
        first_seen_at: Timestamp,
        last_seen_at: Timestamp,
        revoked_at: Option<Timestamp>,
        bindings: Vec<DeviceBinding>,
    }
    let d = device(DeviceTrustLevel::Seen, t0());
    let old = OldRow {
        id: d.id,
        tenant_id: d.tenant_id,
        user_id: d.user_id,
        trust_level: d.trust_level,
        fingerprint_hash: d.fingerprint_hash,
        first_seen_at: d.first_seen_at,
        last_seen_at: d.last_seen_at,
        revoked_at: None,
        bindings: Vec::new(),
    };
    let bytes = rmp_serde::to_vec_named(&old).unwrap();
    let got: Device = rmp_serde::from_slice(&bytes).unwrap();
    assert_eq!(got.demoted_at, None);
}

/// Tenant, device, user and family components of every key are ids that are
/// UUIDs (or, for the family, sit under a fixed segment after a UUID), so a
/// row key `dev:{tenant}:{id}` can never equal an index key such as
/// `dev:tenant:{tenant}` or `dev:user:{tenant}:{user}`: a tenant named like
/// an index segment is refused by the id type before any key is built.
#[test]
fn ids_cannot_alias_an_index_segment_in_a_key() {
    use crate::authn::ids::{DeviceId, TenantId};
    for segment in ["tenant", "user", "fam", "fp", "fps", "fpz", "a:b", ""] {
        assert!(TenantId::try_new(segment).is_err(), "tenant {segment:?}");
        assert!(DeviceId::try_new(segment).is_err(), "device {segment:?}");
    }
    let (tenant, id) = (
        axess_identity::testing::tenant("tenant-1").to_string(),
        axess_identity::testing::device("dev-1").to_string(),
    );
    let row = device_key("axess", &tenant, &id);
    assert_ne!(row, tenant_index_key("axess", &id));
    assert_ne!(row, row::user_index_key("axess", &tenant, &id));
    assert!(!tenant.contains(':') && !id.contains(':'));
}

/// The cleanup of a single-id fingerprint key of an earlier release removes
/// it only while its row is gone.
#[test]
fn the_absent_row_cleanup_checks_the_row_before_deleting() {
    assert!(DROP_ABSENT_FINGERPRINT.contains("EXISTS"));
    assert!(DROP_ABSENT_FINGERPRINT.contains("== 0"));
    assert!(DROP_ABSENT_FINGERPRINT.contains("DEL"));
}

// ── live-server tests (ignored by default) ──────────────────────────────
//
// Every live test writes under a prefix of its own and removes what it
// wrote when it ends, also when it fails: its store is held with the sweep
// of that prefix.

/// A connected client on the live node.
async fn live_client() -> Client {
    let url = crate::testing::valkey_sweep::node_url();
    let client = Client::new(Config::from_url(&url).expect("url"), None, None, None);
    client.init().await.expect("connect");
    client
}

/// A plaintext store on the live node under `prefix`.
async fn live_store_under(prefix: String) -> ValkeyDeviceStore {
    ValkeyDeviceStore::plaintext_insecure(live_client().await).with_prefix(prefix)
}

/// A plaintext store on the live node under a fresh prefix named by `tag`,
/// held with the sweep that removes its keys.
async fn live_store(tag: &str) -> Swept<ValkeyDeviceStore> {
    let sweep = crate::testing::valkey_sweep::on_node(tag);
    let store = live_store_under(sweep.prefix().to_owned()).await;
    sweep.hold(store)
}

fn named(id: &str, fp: u8, level: DeviceTrustLevel, last_seen: Timestamp) -> Device {
    let mut d = device(level, last_seen);
    d.id = axess_identity::testing::device(id);
    d.fingerprint_hash = FingerprintHash::from_bytes([fp; 32]);
    d
}

#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_device_missing_row_is_not_found() {
    let s = live_store("missing").await;
    let (t, i) = (
        axess_identity::testing::tenant("tenant-1"),
        axess_identity::testing::device("nope"),
    );
    assert!(matches!(
        s.record_sighting(
            &t,
            &i,
            crate::device::store::whole_second(axess_clock::testing::MockClock::reference_time())
        )
        .await,
        Err(ValkeyDeviceStoreError::NotFound { .. })
    ));
    assert!(matches!(
        s.set_trust_level(
            &t,
            &i,
            DeviceTrustLevel::Seen,
            crate::device::store::whole_second(axess_clock::testing::MockClock::reference_time())
        )
        .await,
        Err(ValkeyDeviceStoreError::NotFound { .. })
    ));
}

#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_device_stale_swap_conflicts_and_revocation_survives() {
    let s = live_store("cas").await;
    let now = crate::device::store::whole_second(axess_clock::testing::MockClock::reference_time());
    let d = named("dev-1", 0xaa, DeviceTrustLevel::Seen, now);
    s.save(
        &d,
        crate::device::store::whole_second(axess_clock::testing::MockClock::reference_time()),
    )
    .await
    .unwrap();
    let (tenant, id) = (d.tenant_id.to_string(), d.id.to_string());
    let row_key = device_key(&s.prefix, &tenant, &id);
    // A writer read the row ...
    let stale: Vec<u8> = s.client.get(&row_key).await.unwrap();
    // ... then a revocation lands.
    s.set_trust_level(&d.tenant_id, &d.id, DeviceTrustLevel::Revoked, now)
        .await
        .unwrap();
    // The stale swap must be refused rather than resurrect the row.
    let mut resurrected = d.clone();
    resurrected.last_seen_at = now.plus(SignedDuration::seconds(5));
    let args = write_row_args(
        Some(&stale),
        &s.encode_row(&resurrected).unwrap(),
        Some(600),
        &id,
        resurrected.last_seen_at.unix_seconds(),
        &[],
    );
    let hex = fingerprint_hex(&d.fingerprint_hash);
    let fp_zset = fingerprint_zset_key(&s.prefix, &tenant, &hex);
    let fp_set = fingerprint_set_key(&s.prefix, &tenant, &hex);
    let fp = fingerprint_key(&s.prefix, &tenant, &hex);
    let status = s
        .run_script(WRITE_ROW, vec![row_key, fp_zset, fp_set, fp], args)
        .await
        .unwrap();
    assert_eq!(status, ScriptStatus::Conflict);
    // A sighting after revocation changes nothing.
    s.record_sighting(&d.tenant_id, &d.id, now.plus(SignedDuration::seconds(9)))
        .await
        .unwrap();
    let got = s.load(&d.tenant_id, &d.id).await.unwrap().unwrap();
    assert_eq!(got.trust_level, DeviceTrustLevel::Revoked);
    assert_eq!(got.last_seen_at, now);
    s.delete(&d.tenant_id, &d.id).await.unwrap();
}

#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_device_delete_keeps_a_shared_fingerprint_lookup() {
    let s = live_store("fp").await;
    let now = crate::device::store::whole_second(axess_clock::testing::MockClock::reference_time());
    let a = named("dev-a", 0xbb, DeviceTrustLevel::Seen, now);
    let b = named("dev-b", 0xbb, DeviceTrustLevel::Seen, now);
    s.save(
        &a,
        crate::device::store::whole_second(axess_clock::testing::MockClock::reference_time()),
    )
    .await
    .unwrap();
    s.save(
        &b,
        crate::device::store::whole_second(axess_clock::testing::MockClock::reference_time()),
    )
    .await
    .unwrap(); // b saved last: the index points at b
    s.delete(&a.tenant_id, &a.id).await.unwrap();
    let found = s
        .find_by_fingerprint(&b.tenant_id, &b.fingerprint_hash)
        .await
        .unwrap();
    assert_eq!(found.map(|d| d.id), Some(b.id));
    s.delete(&b.tenant_id, &b.id).await.unwrap();
    let gone = s
        .find_by_fingerprint(&b.tenant_id, &b.fingerprint_hash)
        .await
        .unwrap();
    assert!(gone.is_none());
}

#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_device_ttls_follow_the_ladder_and_sweep_uses_120_days() {
    let s = live_store("ttl").await;
    let now = crate::device::store::whole_second(axess_clock::testing::MockClock::reference_time());
    let tenant = axess_identity::testing::tenant("tenant-1");
    let trusted = named("dev-t", 1, DeviceTrustLevel::Trusted, now);
    let unknown = named("dev-u", 2, DeviceTrustLevel::Unknown, now);
    s.save(
        &trusted,
        crate::device::store::whole_second(axess_clock::testing::MockClock::reference_time()),
    )
    .await
    .unwrap();
    s.save(
        &unknown,
        crate::device::store::whole_second(axess_clock::testing::MockClock::reference_time()),
    )
    .await
    .unwrap();
    let ttl = |d: &Device| device_key(&s.prefix, &d.tenant_id.to_string(), &d.id.to_string());
    let t: i64 = s.client.ttl(ttl(&trusted)).await.unwrap();
    let u: i64 = s.client.ttl(ttl(&unknown)).await.unwrap();
    assert!(t > 126 * DAY && t <= 127 * DAY, "trusted ttl {t}");
    assert_eq!(u, -1, "unknown must not expire");
    // 100 days idle: demoted to Seen, not Revoked.
    let old = named(
        "dev-o",
        3,
        DeviceTrustLevel::Trusted,
        now.minus(SignedDuration::days(100)),
    );
    s.save(
        &old,
        crate::device::store::whole_second(axess_clock::testing::MockClock::reference_time()),
    )
    .await
    .unwrap();
    let counts = s.sweep(&tenant, now).await.unwrap();
    assert_eq!((counts.trusted_to_seen, counts.seen_to_revoked), (1, 0));
    let got = s.load(&tenant, &old.id).await.unwrap().unwrap();
    assert_eq!(got.trust_level, DeviceTrustLevel::Seen);
    for d in [&trusted, &unknown, &old] {
        s.delete(&d.tenant_id, &d.id).await.unwrap();
    }
}

#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_device_conditional_writes_refuse_a_revoked_row() {
    use crate::device::store::{BindingsUpdate, TrustTransition};
    let s = live_store("cond").await;
    let now = crate::device::store::whole_second(axess_clock::testing::MockClock::reference_time());
    let d = named("dev-1", 0xc1, DeviceTrustLevel::Seen, now);
    s.save(
        &d,
        crate::device::store::whole_second(axess_clock::testing::MockClock::reference_time()),
    )
    .await
    .unwrap();
    s.set_trust_level(&d.tenant_id, &d.id, DeviceTrustLevel::Revoked, now)
        .await
        .unwrap();

    let got = s
        .set_trust_level_if(
            &d.tenant_id,
            &d.id,
            DeviceTrustLevel::Seen,
            DeviceTrustLevel::Trusted,
            now,
        )
        .await
        .unwrap();
    assert_eq!(
        got,
        TrustTransition::Refused {
            current: DeviceTrustLevel::Revoked
        }
    );
    let binding = DeviceBinding::Refresh {
        family_id: "fam-x".into(),
        issued_at: now,
        last_used_at: now,
    };
    assert_eq!(
        s.replace_bindings(
            &d.tenant_id,
            &d.id,
            &[],
            &[binding],
            crate::device::store::whole_second(axess_clock::testing::MockClock::reference_time())
        )
        .await
        .unwrap(),
        BindingsUpdate::Revoked
    );
    let row = s.load(&d.tenant_id, &d.id).await.unwrap().unwrap();
    assert_eq!(row.trust_level, DeviceTrustLevel::Revoked);
    assert!(row.bindings.is_empty());

    let ghost = axess_identity::testing::device("ghost");
    assert_eq!(
        s.set_trust_level_if(
            &d.tenant_id,
            &ghost,
            DeviceTrustLevel::Seen,
            DeviceTrustLevel::Trusted,
            now
        )
        .await
        .unwrap(),
        TrustTransition::Missing
    );
    s.delete(&d.tenant_id, &d.id).await.unwrap();
}

/// A promotion decided from an earlier read races a revocation on the same
/// row. Whatever the interleaving, the revocation is never undone.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_device_a_racing_promotion_never_undoes_a_revocation() {
    let s = live_store("race").await;
    for round in 0..25u8 {
        let now =
            crate::device::store::whole_second(axess_clock::testing::MockClock::reference_time());
        let d = named("dev-1", 0xc2 ^ round, DeviceTrustLevel::Seen, now);
        s.save(
            &d,
            crate::device::store::whole_second(axess_clock::testing::MockClock::reference_time()),
        )
        .await
        .unwrap();
        let (a, b) = tokio::join!(
            s.set_trust_level_if(
                &d.tenant_id,
                &d.id,
                DeviceTrustLevel::Seen,
                DeviceTrustLevel::Trusted,
                now
            ),
            s.set_trust_level(&d.tenant_id, &d.id, DeviceTrustLevel::Revoked, now),
        );
        // The promotion either landed before the revocation or found it.
        let promotion = a.unwrap();
        assert!(
            matches!(
                promotion,
                crate::device::store::TrustTransition::Applied
                    | crate::device::store::TrustTransition::Refused {
                        current: DeviceTrustLevel::Revoked
                    }
            ),
            "round {round}: {promotion:?}"
        );
        b.unwrap();
        let row = s.load(&d.tenant_id, &d.id).await.unwrap().unwrap();
        assert_eq!(row.trust_level, DeviceTrustLevel::Revoked, "round {round}");
        s.delete(&d.tenant_id, &d.id).await.unwrap();
    }
}

#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_device_replace_bindings_moves_the_family_index() {
    use crate::device::store::BindingsUpdate;
    let s = live_store("fam").await;
    let now = crate::device::store::whole_second(axess_clock::testing::MockClock::reference_time());
    let refresh = |f: &str| DeviceBinding::Refresh {
        family_id: f.into(),
        issued_at: now,
        last_used_at: now,
    };
    let mut d = named("dev-1", 0xc3, DeviceTrustLevel::Seen, now);
    d.bindings = vec![refresh("fam-a")];
    s.save(
        &d,
        crate::device::store::whole_second(axess_clock::testing::MockClock::reference_time()),
    )
    .await
    .unwrap();
    let written = s
        .replace_bindings(
            &d.tenant_id,
            &d.id,
            &[refresh("fam-a")],
            &[refresh("fam-b")],
            crate::device::store::whole_second(axess_clock::testing::MockClock::reference_time()),
        )
        .await
        .unwrap();
    assert_eq!(written, BindingsUpdate::Written);
    let by = |f: &'static str| {
        let (s, t) = (s.clone(), d.tenant_id);
        async move { s.find_by_refresh_family(&t, f).await.unwrap().len() }
    };
    assert_eq!(by("fam-a").await, 0, "dropped family leaves the index");
    assert_eq!(by("fam-b").await, 1, "new family enters the index");
    s.delete(&d.tenant_id, &d.id).await.unwrap();
}

/// The shared ladder, end to end against a live server.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_device_sweep_follows_the_ladder_table() {
    use crate::device::store::ladder::LADDER;
    let s = live_store("ladder").await;
    let now = crate::device::store::whole_second(axess_clock::testing::MockClock::reference_time());
    let tenant = axess_identity::testing::tenant("tenant-1");
    for (i, r) in LADDER.iter().enumerate() {
        let mut d = named(&format!("row-{i}"), i as u8, r.level, r.last_seen(now));
        d.demoted_at = r.demoted_at(now);
        s.save(
            &d,
            crate::device::store::whole_second(axess_clock::testing::MockClock::reference_time()),
        )
        .await
        .unwrap();
    }
    s.sweep(&tenant, now).await.unwrap();
    for (i, r) in LADDER.iter().enumerate() {
        let id = axess_identity::testing::device(&format!("row-{i}"));
        let got = s.load(&tenant, &id).await.unwrap().unwrap();
        let what = (r.level, r.idle_days, r.demoted_days_ago);
        assert_eq!(got.trust_level, r.want, "{what:?}");
        s.delete(&tenant, &id).await.unwrap();
    }
}

#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_device_racing_claims_have_one_winner() {
    use crate::device::store::OwnerClaim;
    let s = live_store("claim").await;
    let now = crate::device::store::whole_second(axess_clock::testing::MockClock::reference_time());
    for round in 0..15u8 {
        let mut d = named("dev-1", 0xd0 ^ round, DeviceTrustLevel::Unknown, now);
        d.user_id = None;
        s.save(
            &d,
            crate::device::store::whole_second(axess_clock::testing::MockClock::reference_time()),
        )
        .await
        .unwrap();
        let (a, b) = (
            axess_identity::testing::user("a"),
            axess_identity::testing::user("b"),
        );
        let (ra, rb) = tokio::join!(
            s.claim_owner(
                &d.tenant_id,
                &d.id,
                &a,
                crate::device::store::whole_second(
                    axess_clock::testing::MockClock::reference_time()
                )
            ),
            s.claim_owner(
                &d.tenant_id,
                &d.id,
                &b,
                crate::device::store::whole_second(
                    axess_clock::testing::MockClock::reference_time()
                )
            )
        );
        let (ra, rb) = (ra.unwrap(), rb.unwrap());
        let wins = [ra, rb]
            .iter()
            .filter(|c| **c == OwnerClaim::Claimed)
            .count();
        assert_eq!(wins, 1, "round {round}: {ra:?} {rb:?}");
        let winner = if ra == OwnerClaim::Claimed { a } else { b };
        let row = s.load(&d.tenant_id, &d.id).await.unwrap().unwrap();
        assert_eq!(row.user_id, Some(winner));
        let listed = s.find_for_user(&d.tenant_id, &winner, 10).await.unwrap();
        assert!(listed.iter().any(|x| x.id == d.id), "owner index updated");
        let loser = if winner == a { b } else { a };
        assert_eq!(
            s.claim_owner(&d.tenant_id, &d.id, &winner, now)
                .await
                .unwrap(),
            OwnerClaim::Claimed,
            "claiming again as the owner is idempotent"
        );
        assert_eq!(
            s.claim_owner(&d.tenant_id, &d.id, &loser, now)
                .await
                .unwrap(),
            OwnerClaim::OwnedByOther
        );
        s.delete(&d.tenant_id, &d.id).await.unwrap();
    }
}

#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_device_a_stale_bindings_write_conflicts() {
    use crate::device::store::BindingsUpdate;
    let s = live_store("bindcas").await;
    let now = crate::device::store::whole_second(axess_clock::testing::MockClock::reference_time());
    let refresh = |f: &str| DeviceBinding::Refresh {
        family_id: f.into(),
        issued_at: now,
        last_used_at: now,
    };
    let d = named("dev-1", 0xd1, DeviceTrustLevel::Seen, now);
    s.save(
        &d,
        crate::device::store::whole_second(axess_clock::testing::MockClock::reference_time()),
    )
    .await
    .unwrap();
    let first = s
        .replace_bindings(
            &d.tenant_id,
            &d.id,
            &[],
            &[refresh("fam-1")],
            crate::device::store::whole_second(axess_clock::testing::MockClock::reference_time()),
        )
        .await
        .unwrap();
    assert_eq!(first, BindingsUpdate::Written);
    let second = s
        .replace_bindings(
            &d.tenant_id,
            &d.id,
            &[],
            &[refresh("fam-2")],
            crate::device::store::whole_second(axess_clock::testing::MockClock::reference_time()),
        )
        .await
        .unwrap();
    assert_eq!(second, BindingsUpdate::Conflict);
    let row = s.load(&d.tenant_id, &d.id).await.unwrap().unwrap();
    assert_eq!(row.bindings, vec![refresh("fam-1")]);
    s.delete(&d.tenant_id, &d.id).await.unwrap();
}

fn ids(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("dev-{i}")).collect()
}

/// A batched read addresses every member's row key, in member order, in a
/// single key list: one command however many members the index holds.
#[test]
fn a_batched_read_names_every_row_key_once_in_order() {
    let members = ids(50);
    let keys = row_keys("axess", "t1", &members);
    assert_eq!(keys.len(), 50);
    assert_eq!(keys[0], "axess:dev:t1:dev-0");
    assert_eq!(keys[49], "axess:dev:t1:dev-49");
}

#[test]
fn replies_pair_with_members_and_nil_means_gone() {
    let members = ids(3);
    let replies = vec![
        Value::Bytes(Bytes::from_static(b"row-0")),
        Value::Null,
        Value::Bytes(Bytes::from_static(b"row-2")),
    ];
    let paired = pair_replies(&members, replies).expect("paired");
    assert_eq!(paired[0], ("dev-0".to_string(), Some(b"row-0".to_vec())));
    assert_eq!(paired[1], ("dev-1".to_string(), None));
    assert_eq!(paired[2].1.as_deref(), Some(&b"row-2"[..]));
}

#[test]
fn a_short_or_malformed_batch_reply_is_an_error_not_a_silent_gap() {
    assert!(pair_replies(&ids(2), vec![Value::Null]).is_err());
    assert!(pair_replies(&ids(1), vec![Value::Integer(7)]).is_err());
}

/// The prune removes a member only while its row key is absent, in the same
/// script, and its arguments line up with the row keys.
#[test]
fn pruning_rechecks_absence_inside_the_script() {
    let exists = PRUNE_ABSENT.find("EXISTS").expect("checks existence");
    let unlist = PRUNE_ABSENT
        .find("unlist(KEYS[1], ARGV[i - 1])")
        .expect("removes members");
    assert!(exists < unlist, "existence is checked before the removal");
    let members = ids(3);
    assert_eq!(
        prune_args(&members).len(),
        row_keys("p", "t", &members).len()
    );
}

mod consistency;
mod owner_index;
mod renew;
mod reseal;
mod rights;
mod twins;
mod valkey_cluster;

/// A row moving between families, owners and fingerprints plans exactly the
/// index changes that follow, and a removal plans only removals.
#[test]
fn index_plans_follow_the_row_change() {
    use super::index::{IndexOp, plan_indexes};
    let now = t0();
    let refresh = |f: &str| DeviceBinding::Refresh {
        family_id: f.into(),
        issued_at: now,
        last_used_at: now,
    };
    let mut before = device(DeviceTrustLevel::Seen, now);
    before.bindings = vec![refresh("fam-a"), refresh("fam-keep")];
    let mut after = before.clone();
    after.bindings = vec![refresh("fam-keep"), refresh("fam-b")];
    after.user_id = None;
    after.fingerprint_hash = FingerprintHash::from_bytes([0xbb; 32]);

    let t = before.tenant_id.to_string();
    let u = before.user_id.unwrap().to_string();
    let plan = plan_indexes("p", Some(&before), Some(&after));
    let op = |key: String| plan.op_for(&key);
    assert_eq!(
        op(row::family_index_key("p", &t, "fam-a")),
        Some(IndexOp::Remove)
    );
    assert_eq!(
        op(row::family_index_key("p", &t, "fam-b")),
        Some(IndexOp::Add)
    );
    assert_eq!(
        op(row::family_index_key("p", &t, "fam-keep")),
        Some(IndexOp::Add)
    );
    assert_eq!(op(row::user_index_key("p", &t, &u)), Some(IndexOp::Remove));
    assert_eq!(op(row::tenant_index_key("p", &t)), Some(IndexOp::Add));
    assert_eq!(
        op(row::fingerprint_key(
            "p",
            &t,
            &row::fingerprint_hex(&before.fingerprint_hash)
        )),
        Some(IndexOp::DropFingerprint)
    );
    assert_eq!(
        op(row::fingerprint_set_key(
            "p",
            &t,
            &row::fingerprint_hex(&before.fingerprint_hash)
        )),
        Some(IndexOp::Remove)
    );
    assert_eq!(
        op(row::fingerprint_zset_key(
            "p",
            &t,
            &row::fingerprint_hex(&before.fingerprint_hash)
        )),
        Some(IndexOp::Remove)
    );

    let gone = plan_indexes("p", Some(&before), None);
    assert_eq!(
        gone.op_for(&row::tenant_index_key("p", &t)),
        Some(IndexOp::Remove)
    );
    assert_eq!(
        gone.op_for(&row::user_index_key("p", &t, &u)),
        Some(IndexOp::Remove)
    );
    assert!(gone.ops().iter().all(|op| *op == "R"));
}

/// A revoked row with no revocation time is stamped, not kept forever.
#[test]
fn a_revoked_row_without_a_time_is_planned_for_stamping() {
    let mut d = device(DeviceTrustLevel::Revoked, t0());
    d.revoked_at = None;
    assert_eq!(
        plan_sweep(&d, &SweepConfig::default(), t0()),
        SweepStep::StampRevoked
    );
}

/// Concurrent first sightings of one key end on one device: every creator
/// returns the same id and exactly one live row of the key is left, for an
/// owned key and for an unowned one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_device_concurrent_creators_end_on_one_device() {
    const CREATORS: u8 = 6;
    let s = live_store("create").await;
    let now = crate::device::store::whole_second(axess_clock::testing::MockClock::reference_time());
    for owned in [true, false] {
        for round in 0..20u8 {
            let fp = round ^ if owned { 0x40 } else { 0x80 };
            let mut tasks = Vec::new();
            for i in 0..CREATORS {
                // Ids that sort against creation order as often as with it.
                let id = format!("c{owned}-{round}-{}", (i * 7 + round) % CREATORS);
                let mut d = named(&id, fp, DeviceTrustLevel::Unknown, now);
                if !owned {
                    d.user_id = None;
                }
                let s = s.clone();
                tasks.push(tokio::spawn(async move { s.create_or_find(&d, now).await }));
            }
            let mut ids = Vec::new();
            for t in tasks {
                ids.push(t.await.expect("join").expect("create_or_find").id);
            }
            let tenant = axess_identity::testing::tenant("tenant-1");
            let hex = row::fingerprint_hex(&FingerprintHash::from_bytes([fp; 32]));
            let listed: Vec<String> = s
                .client
                .zrange(
                    row::fingerprint_zset_key(&s.prefix, &tenant.to_string(), &hex),
                    0,
                    -1,
                    None,
                    false,
                    None,
                    false,
                )
                .await
                .unwrap();
            let mut rows = 0;
            for m in &listed {
                let id: DeviceId = m.parse().expect("device id");
                if let Some(d) = s.load(&tenant, &id).await.unwrap() {
                    rows += 1;
                    s.delete(&tenant, &d.id).await.unwrap();
                }
            }
            ids.sort();
            ids.dedup();
            assert_eq!(
                ids.len(),
                1,
                "owned={owned} round {round}: creators returned {ids:?}"
            );
            assert_eq!(rows, 1, "owned={owned} round {round}: {rows} rows left");
        }
    }
}

/// A new row is in no index yet, so the plan `create_or_find` sends with
/// `CREATE_ROW` (which adds the device to every key it is given) only adds.
#[test]
fn a_new_rows_index_plan_only_adds() {
    let mut d = device(DeviceTrustLevel::Unknown, t0());
    d.bindings = vec![DeviceBinding::Refresh {
        family_id: "fam-1".into(),
        issued_at: t0(),
        last_used_at: t0(),
    }];
    let plan = super::index::plan_indexes("p", None, Some(&d));
    let ops = plan.ops();
    assert!(
        ops.len() >= 4,
        "tenant, user, owner-fingerprint, family: {ops:?}"
    );
    assert!(ops.iter().all(|op| *op == "A"), "{ops:?}");
}

#[test]
fn create_row_checks_the_guard_and_the_row_before_writing() {
    use super::scripts::CREATE_ROW;
    let guard_check = CREATE_ROW.find("held ~= ARGV[1]").expect("guard check");
    let first_write = CREATE_ROW.find("redis.call('SET'").expect("a write");
    assert!(guard_check < first_write);
    assert!(CREATE_ROW.contains("EXISTS', KEYS[2]"));
    assert!(CREATE_ROW.contains("redis.call('SET', KEYS[1], generation .. ':' .. ARGV[5], 'EX'"));
}

#[test]
fn a_create_guard_names_the_device_after_its_generation() {
    use super::scripts::guarded_device;
    assert_eq!(guarded_device("7:dev-1"), Some("dev-1"));
    assert_eq!(guarded_device("legacy"), None);
}
