//! The run that re-seals every device row, against a live server
//! (`VALKEY_URL`) and a live cluster (`VALKEY_CLUSTER_URL`), ignored by
//! default. Every test works under a prefix of its own and removes what it
//! wrote, also when it fails.

use super::*;
use crate::authn::ids::testing;
use crate::device::storage::key_curve::device_stored_by_0_20;
use crate::device::store::consistency::{self as shared, at};
use crate::device::store::key_contract::key_binding;
use crate::session::crypto::{BoundFormat, LegacyBlobs, SessionCrypto, device_row_id};
use crate::session::storage::row_reseal::RowResealReport;

const KEY: [u8; 32] = crate::testing::test_key(0x61);
const PREVIOUS: [u8; 32] = crate::testing::test_key(0x62);

fn store_under(client: Client, prefix: &str) -> ValkeyDeviceStore {
    ValkeyDeviceStore::with_parts(
        client,
        Some(
            SessionCrypto::new(KEY)
                .with_previous_key(PREVIOUS)
                .with_legacy_blobs(LegacyBlobs::Accept),
        ),
    )
    .with_prefix(prefix.to_owned())
}

/// A device with a key and a refresh family, in the tenant named `tenant`.
fn keyed(label: &str, tenant: &str) -> Device {
    let mut device = shared::device(label, 1, DeviceTrustLevel::Seen, at(0));
    device.tenant_id = testing::tenant(tenant);
    device.bindings = vec![
        key_binding(7, 2),
        DeviceBinding::Refresh {
            family_id: format!("family of {label}"),
            issued_at: at(0),
            last_used_at: at(0),
        },
    ];
    device
}

fn row_id(device: &Device) -> Vec<u8> {
    device_row_id(&device.tenant_id.to_string(), &device.id.to_string())
}

/// `device` as 0.20 stored it: its key without a curve, sealed in the layout
/// of that release.
fn sealed_by_0_20(sealing: [u8; 32], device: &Device) -> Vec<u8> {
    SessionCrypto::new(sealing)
        .seal_bound_as_earlier_release(
            BoundFormat::DEVICE_ROW,
            &row_id(device),
            &device_stored_by_0_20(device),
        )
        .expect("seals")
}

fn row_key(store: &ValkeyDeviceStore, device: &Device) -> String {
    device_key(
        &store.prefix,
        &device.tenant_id.to_string(),
        &device.id.to_string(),
    )
}

async fn stored(store: &ValkeyDeviceStore, device: &Device) -> (Vec<u8>, i64) {
    let key = row_key(store, device);
    let bytes = store.client.get(&key).await.expect("a row");
    (bytes, store.client.ttl(&key).await.expect("a TTL"))
}

/// Save `device`, indexes and expiry with it, then put `bytes` in its row.
async fn plant(store: &ValkeyDeviceStore, device: &Device, bytes: Vec<u8>) {
    store.save(device, at(0)).await.expect("saved");
    let status: String = store
        .client
        .eval(
            "return redis.call('SET', KEYS[1], ARGV[1], 'KEEPTTL')",
            vec![row_key(store, device)],
            vec![Value::Bytes(Bytes::from(bytes))],
        )
        .await
        .expect("planted");
    assert_eq!(status, "OK");
}

/// Every row of every tenant that opens is moved to the current form with
/// its curve named and its expiry kept, a row copied from another device is
/// refused and left, and a second run moves none. Until the run, a load
/// refuses a row of the earlier form with an error that names the sweep, and
/// leaves it as it is.
async fn moves_every_row_once(store: &ValkeyDeviceStore) {
    let moved = [
        keyed("first", "north"),
        keyed("older", "north"),
        keyed("first", "south"),
        keyed("unbound", "south"),
    ];
    plant(store, &moved[0], sealed_by_0_20(KEY, &moved[0])).await;
    plant(store, &moved[1], sealed_by_0_20(PREVIOUS, &moved[1])).await;
    plant(store, &moved[2], sealed_by_0_20(KEY, &moved[2])).await;
    let unbound = SessionCrypto::new(KEY)
        .encrypt_unbound(&rmp_serde::to_vec_named(&moved[3]).expect("MessagePack"))
        .expect("seals");
    plant(store, &moved[3], unbound).await;
    let current = keyed("current", "north");
    store.save(&current, at(0)).await.expect("saved");
    let copied = keyed("copied", "north");
    plant(store, &copied, sealed_by_0_20(KEY, &moved[0])).await;
    let (current_row, copied_row) = (stored(store, &current).await, stored(store, &copied).await);

    for device in &moved[..3] {
        let planted = stored(store, device).await.0;
        let answer = store.load(&device.tenant_id, &device.id).await;
        let error = answer.expect_err("refused").to_string();
        assert!(
            error.contains("the form an earlier release sealed"),
            "{error}"
        );
        assert_eq!(stored(store, device).await.0, planted, "it is kept");
    }

    let report = store.reseal_earlier_rows().await.expect("runs");
    report.assert_met(RowResealReport {
        resealed: 4,
        current: 1,
        refused: 1,
        ..RowResealReport::default()
    });
    for device in &moved {
        let (bytes, ttl) = stored(store, device).await;
        assert!(ttl > 0, "the expiry is kept");
        let opened = SessionCrypto::new(KEY)
            .open_bound(BoundFormat::DEVICE_ROW, &row_id(device), &[], &bytes)
            .expect("the current key alone opens it");
        assert!(!opened.stale, "at rest in the current form");
        assert_eq!(
            opened.plaintext,
            rmp_serde::to_vec_named(device).expect("MessagePack"),
            "as a write stores it, the curve named"
        );
        let loaded = store.load(&device.tenant_id, &device.id).await;
        assert_eq!(loaded.expect("loads").as_ref(), Some(device));
    }
    assert_eq!(stored(store, &current).await.0, current_row.0);
    assert_eq!(stored(store, &copied).await.0, copied_row.0);

    let again = store.reseal_earlier_rows().await.expect("runs again");
    again.assert_met(RowResealReport {
        current: 5,
        refused: 1,
        ..RowResealReport::default()
    });
}

#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn every_row_is_moved_once() {
    let sweep = crate::testing::valkey_sweep::on_node("renew");
    moves_every_row_once(&store_under(live_client().await, sweep.prefix())).await;
}

/// A run stopped part of the way leaves the rows it did not reach as they
/// were, and the next run moves them. The first is dropped at its first
/// wait after it has moved a row.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn the_run_goes_on_after_an_interruption() {
    let sweep = crate::testing::valkey_sweep::on_node("renew_stop");
    let store = store_under(live_client().await, sweep.prefix());
    let devices: Vec<Device> = (0..100)
        .map(|n| keyed(&format!("device-{n}"), "north"))
        .collect();
    for device in &devices {
        plant(&store, device, sealed_by_0_20(KEY, device)).await;
    }

    let moved = async || {
        let mut moved = 0;
        for device in &devices {
            moved += u64::from(stored(&store, device).await.0.starts_with(b"AXR\xc2"));
        }
        moved
    };
    tokio::select! {
        biased;
        () = async { while moved().await == 0 {} } => {}
        report = store.reseal_earlier_rows() => panic!("ran to its end: {report:?}"),
    }
    let before = moved().await;
    assert!(before > 0 && before < 100, "stopped at {before} of 100");

    let report = store.reseal_earlier_rows().await.expect("runs again");
    report.assert_met(RowResealReport {
        resealed: 100 - before,
        current: before,
        ..RowResealReport::default()
    });
    for device in &devices {
        let loaded = store.load(&device.tenant_id, &device.id).await;
        assert_eq!(loaded.expect("loads").as_ref(), Some(device));
    }
}

/// A plaintext store has its device keys named all the same. Until then the
/// row is refused by every read, with an error that says why: a device that
/// is there is never reported as absent.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn a_plaintext_store_has_its_keys_named() {
    let sweep = crate::testing::valkey_sweep::on_node("renew_plain");
    let store = ValkeyDeviceStore::plaintext_insecure(live_client().await)
        .with_prefix(sweep.prefix().to_owned());
    let device = keyed("plain", "north");
    plant(&store, &device, device_stored_by_0_20(&device)).await;
    let refused = [
        store.load(&device.tenant_id, &device.id).await.map(|_| ()),
        store
            .find_by_fingerprint(&device.tenant_id, &device.fingerprint_hash)
            .await
            .map(|_| ()),
    ];
    for answer in refused {
        let error = answer.expect_err("the row is refused").to_string();
        assert!(error.contains("names no curve"), "{error}");
    }
    assert_eq!(
        stored(&store, &device).await.0,
        device_stored_by_0_20(&device),
        "a refused row is kept"
    );
    let report = store.reseal_earlier_rows().await.expect("runs");
    assert_eq!(report.resealed, 1);
    assert_eq!(
        stored(&store, &device).await.0,
        rmp_serde::to_vec_named(&device).expect("MessagePack")
    );
    let again = store.reseal_earlier_rows().await.expect("runs again");
    again.assert_met(RowResealReport {
        current: 1,
        ..RowResealReport::default()
    });
}

/// A row 0.20 sealed is read for a revocation and for the re-seal, with its
/// curve named, and by nothing else; and only for the key it is stored under.
#[test]
fn a_row_0_20_sealed_is_read_in_any_form_and_not_served() {
    let store = store_under(Client::default(), "offline");
    let device = keyed("first", "north");
    let (tenant, id) = (device.tenant_id.to_string(), device.id.to_string());
    let sealed = sealed_by_0_20(KEY, &device);
    assert!(store.decode_row(&tenant, &id, &sealed).is_err());
    assert_eq!(
        store.decode_any_form(&tenant, &id, &sealed).expect("reads"),
        (device.clone(), true)
    );
    let other = keyed("other", "north").id.to_string();
    assert!(store.decode_any_form(&tenant, &other, &sealed).is_err());
    let current = store.encode_row(&device).expect("seals");
    assert_eq!(
        store
            .decode_any_form(&tenant, &id, &current)
            .expect("reads"),
        (device, false)
    );
}

/// The row the Valkey store of axess 0.20.0 itself wrote, from
/// `tests/fixtures/rows-0.20`, is refused to a request, read for the re-seal
/// with its curve named, and written back as this release writes it.
#[test]
fn a_row_the_released_0_20_wrote_is_carried_over() {
    let rows: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/rows-0.20/rows.json"
    ))
    .expect("the fixture is JSON");
    let bytes = |name: &str| {
        let hex = rows[name].as_str().expect("a text");
        let mut out = vec![0; hex.len() / 2];
        axess_rng::hex::decode_to_slice(hex, &mut out).expect("hex");
        out
    };
    let key: [u8; 32] = bytes("configured_key").try_into().expect("32 bytes");
    let store = ValkeyDeviceStore::with_parts(Client::default(), Some(SessionCrypto::new(key)));
    let [tenant, id] = ["tenant", "device"].map(|name| rows[name].as_str().expect("a text"));
    let row = bytes("device_row_valkey");

    let refused = store.decode_row(tenant, id, &row).expect_err("refused");
    let refused = refused.to_string();
    assert!(refused.contains("an earlier release sealed"), "{refused}");
    let renewed = store.renew_row(tenant, id, &row).expect("reads");
    let renewed = renewed.expect("is not as this release writes it");
    let device = store.decode_row(tenant, id, &renewed).expect("reads");
    assert_eq!(device.trust_level, DeviceTrustLevel::Trusted);
    assert_eq!(
        device.user_id.map(|u| u.to_string()).as_deref(),
        rows["user"].as_str()
    );
    let [
        DeviceBinding::Key { public_key, .. },
        DeviceBinding::Refresh { family_id, .. },
    ] = device.bindings.as_slice()
    else {
        panic!("a key and a family: {:?}", device.bindings);
    };
    let (x, y) = ([0x22; 32], [0x33; 32]);
    assert_eq!(
        *public_key,
        crate::device_key::DevicePublicKey::P256 { x, y }
    );
    assert_eq!(family_id, "family-1");
    assert_eq!(store.renew_row(tenant, id, &renewed).expect("reads"), None);
}

/// A device 0.20 stored is revoked before its row is carried over: the write
/// stores it in the current form, as revoked, and the run that carries the
/// others over leaves it so. No other change of its level is made. A refresh
/// family's cascade reaches every device of the family that opens in some
/// form, beside one that opens in none, which it does not count.
async fn revokes_a_row_waiting_for_the_reseal(store: &ValkeyDeviceStore) {
    let in_family = |label: &str| {
        let mut device = keyed(label, "north");
        device.bindings.push(DeviceBinding::Refresh {
            family_id: "shared".to_owned(),
            issued_at: at(0),
            last_used_at: at(0),
        });
        device
    };
    let [direct, conditional] = ["direct", "conditional"].map(|label| keyed(label, "north"));
    let [earlier, damaged, readable] = ["earlier", "damaged", "readable"].map(in_family);
    for device in [&direct, &conditional, &earlier] {
        plant(store, device, sealed_by_0_20(KEY, device)).await;
    }
    plant(store, &damaged, b"AXR\xc2 damaged".to_vec()).await;
    store.save(&readable, at(0)).await.expect("saved");
    let t = direct.tenant_id;

    let promoted = store
        .set_trust_level(&t, &direct.id, DeviceTrustLevel::Trusted, at(5))
        .await;
    assert!(promoted.is_err(), "only a revocation reads the row");
    store
        .set_trust_level(&t, &direct.id, DeviceTrustLevel::Revoked, at(9))
        .await
        .expect("revoked");
    let (seen, revoked) = (DeviceTrustLevel::Seen, DeviceTrustLevel::Revoked);
    let outcome = store
        .set_trust_level_if(&t, &conditional.id, seen, revoked, at(9))
        .await;
    assert_eq!(outcome.expect("revoked"), TrustTransition::Applied);
    let refresh = crate::testing::MemoryRefreshTokenStore::new();
    let count = crate::device::cascade::cascade_revoke_by_refresh_family_and_tokens(
        store,
        &refresh,
        &t,
        "shared",
        at(9),
    )
    .await;
    assert_eq!(count.expect("the family is named"), 2);

    let check = async || {
        for device in [&direct, &conditional, &earlier, &readable] {
            assert!(stored(store, device).await.0.starts_with(b"AXR\xc2"));
            let found = store.load(&t, &device.id).await;
            let found = found.expect("reads").expect("a device");
            assert_eq!(found.trust_level, DeviceTrustLevel::Revoked);
            assert_eq!(found.revoked_at, Some(at(9)));
            assert_eq!(found.bindings, device.bindings);
        }
        assert!(store.load(&t, &damaged.id).await.is_err());
    };
    check().await;
    let report = store.reseal_earlier_rows().await.expect("runs");
    report.assert_met(RowResealReport {
        current: 4,
        refused: 1,
        ..RowResealReport::default()
    });
    check().await;

    // The row that opens in no form: both calls say that the device is not
    // revoked and what to do, and what they say to do ends it.
    let before = stored(store, &damaged).await.0;
    let refused = [
        store
            .set_trust_level(&t, &damaged.id, revoked, at(9))
            .await
            .expect_err("not revoked"),
        store
            .set_trust_level_if(&t, &damaged.id, seen, revoked, at(9))
            .await
            .expect_err("not revoked"),
    ];
    for error in refused {
        assert!(matches!(error, ValkeyDeviceStoreError::NotRevoked { .. }));
        let error = error.to_string();
        assert!(error.contains("NOT revoked"), "{error}");
        assert!(error.contains("save a revoked copy"), "{error}");
        assert!(error.contains(&damaged.id.to_string()), "{error}");
    }
    assert_eq!(
        stored(store, &damaged).await.0,
        before,
        "nothing is written"
    );
    let mut copy = damaged.clone();
    copy.trust_level = revoked;
    store.save(&copy, at(10)).await.expect("replaces the row");
    let ended = store.load(&t, &damaged.id).await.expect("reads");
    assert_eq!(ended.expect("a device").trust_level, revoked);
}

#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn a_device_is_revoked_before_its_row_is_carried_over() {
    let sweep = crate::testing::valkey_sweep::on_node("renew_revoke");
    revokes_a_row_waiting_for_the_reseal(&store_under(live_client().await, sweep.prefix())).await;
}

/// A row that does not read is left out of its user's devices, named in a
/// warning, and hides none of the others.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn an_unreadable_row_hides_no_other_device_of_its_user() {
    let sweep = crate::testing::valkey_sweep::on_node("renew_list");
    let store = store_under(live_client().await, sweep.prefix());
    let [readable, earlier, damaged] =
        ["readable", "earlier", "damaged"].map(|label| keyed(label, "north"));
    store.save(&readable, at(0)).await.expect("saved");
    plant(&store, &earlier, sealed_by_0_20(KEY, &earlier)).await;
    plant(&store, &damaged, b"AXR\xc2 damaged".to_vec()).await;

    let capture = axess_testing::mock_tracing::TracingCapture::install();
    let user = readable.user_id.expect("an owner");
    let listed = store.find_for_user(&readable.tenant_id, &user, 10).await;
    assert_eq!(listed.expect("lists"), [readable]);
    for device in [&earlier, &damaged] {
        let named = capture.contains_at_level(tracing::Level::WARN, &device.id.to_string());
        assert!(named, "each row left out is named: {:?}", capture.events());
    }
}

mod valkey_cluster {
    use super::*;
    use crate::testing::valkey_cluster::cluster_client;

    #[tokio::test]
    #[ignore = "requires a running Valkey cluster (VALKEY_CLUSTER_URL)"]
    async fn every_row_is_moved_once() {
        let sweep = crate::testing::valkey_sweep::on_cluster("renew").hash_tagged();
        moves_every_row_once(&store_under(cluster_client().await, sweep.prefix())).await;
    }

    #[tokio::test]
    #[ignore = "requires a running Valkey cluster (VALKEY_CLUSTER_URL)"]
    async fn a_device_is_revoked_before_its_row_is_carried_over() {
        let sweep = crate::testing::valkey_sweep::on_cluster("renew_revoke").hash_tagged();
        let store = store_under(cluster_client().await, sweep.prefix());
        revokes_a_row_waiting_for_the_reseal(&store).await;
    }
}
