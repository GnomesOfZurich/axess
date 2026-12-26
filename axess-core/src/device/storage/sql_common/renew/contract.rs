//! What `reseal_earlier_rows` does for the rows of a SQL device store, run
//! against each engine.

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};

use super::PAGE;
use crate::authn::ids::{DeviceId, testing};
use crate::device::cascade::cascade_revoke_by_refresh_family_and_tokens;
use crate::device::lifecycle::{DeviceLifecycleService, DeviceRequest, ResolvedOrKept};
use crate::device::proof::{DeviceToken, PresentedDevice};
use crate::device::storage::key_curve::bindings_stored_by_0_20;
use crate::device::storage::sql_common::SqlDeviceStoreError;
use crate::device::store::DeviceStore;
use crate::device::store::consistency::{at, dev_id, device, tenant, user};
use crate::device::store::key_contract::key_binding;
use crate::device::types::{Device, DeviceBinding, DeviceTrustLevel};
use crate::device_key::KeyEnforcement;
use crate::session::crypto::{BoundFormat, LegacyBlobs, SessionCrypto, device_row_id};
use crate::session::storage::row_reseal::RowResealReport;

const KEY: [u8; 32] = crate::testing::test_key(0x51);
const PREVIOUS: [u8; 32] = crate::testing::test_key(0x52);

/// The crypto of the stores under test: rotated from [`PREVIOUS`] to
/// [`KEY`], and reading `legacy` blobs or not.
pub(crate) fn crypto(legacy: LegacyBlobs) -> SessionCrypto {
    SessionCrypto::new(KEY)
        .with_previous_key(PREVIOUS)
        .with_legacy_blobs(legacy)
}

/// An engine's store and the raw statements the contract needs of it.
pub(crate) trait Rows: DeviceStore<Error = SqlDeviceStoreError> {
    /// Put `blob` in the bindings column of `device`, a row already saved.
    async fn overwrite(&self, device: &DeviceId, blob: &str);
    /// Every row's tenant, id and bindings column, in the order of the key.
    async fn rows(&self) -> Vec<(String, String, String)>;
    /// The store's `reseal_earlier_rows`.
    async fn renew(&self) -> Result<RowResealReport, SqlDeviceStoreError>;
}

/// The bindings every row of the contract holds: a device key, and a
/// refresh family named after the device.
fn bindings(label: &str) -> Vec<DeviceBinding> {
    vec![
        key_binding(7, 2),
        DeviceBinding::Refresh {
            family_id: format!("family of {label}"),
            issued_at: at(0),
            last_used_at: at(0),
        },
    ]
}

fn row(label: &str) -> Device {
    let mut row = device(label, 1, DeviceTrustLevel::Seen, at(0));
    row.bindings = bindings(label);
    row
}

fn row_id(device: &Device) -> Vec<u8> {
    device_row_id(&device.tenant_id.to_string(), &device.id.to_string())
}

/// The bindings column of `device` as 0.20 stored it under `sealing`: the
/// device key without its curve, sealed in the layout of that release.
fn sealed_by_0_20(sealing: [u8; 32], device: &Device) -> String {
    let blob = SessionCrypto::new(sealing).seal_bound_as_earlier_release(
        BoundFormat::DEVICE_BINDINGS,
        &row_id(device),
        &bindings_stored_by_0_20(&device.bindings),
    );
    BASE64.encode(blob.expect("seals"))
}

/// `plaintext` sealed for `device` in the current form.
fn sealed_now(sealing: [u8; 32], device: &Device, plaintext: &[u8]) -> String {
    let blob = SessionCrypto::new(sealing).seal_bound(
        BoundFormat::DEVICE_BINDINGS,
        &row_id(device),
        plaintext,
    );
    BASE64.encode(blob.expect("seals"))
}

/// Save `device`, then put `blob` in its row.
async fn plant(store: &impl Rows, device: &Device, blob: &str) {
    store.save(device, at(0)).await.expect("saved");
    store.overwrite(&device.id, blob).await;
}

/// Every row that opens and is not in the current form is moved with its
/// bindings, every other row is left as it is, and a second run moves none.
/// The store reads legacy blobs, whose rows are left for their next write.
/// Until the run, a load refuses a row of the earlier form with an error
/// that names the sweep, and leaves it as it is.
pub(crate) async fn moves_every_row_once(store: &impl Rows) {
    let moved = ["first", "older", "rotated", "nameless"].map(row);
    plant(store, &moved[0], &sealed_by_0_20(KEY, &moved[0])).await;
    plant(store, &moved[1], &sealed_by_0_20(PREVIOUS, &moved[1])).await;
    let encoded = rmp_serde::to_vec_named(&moved[2].bindings).expect("MessagePack");
    plant(store, &moved[2], &sealed_now(PREVIOUS, &moved[2], &encoded)).await;
    // Sealed in the current form already, around a key that names no curve.
    let nameless = bindings_stored_by_0_20(&moved[3].bindings);
    plant(store, &moved[3], &sealed_now(KEY, &moved[3], &nameless)).await;
    // The same device id under another tenant is a row of its own.
    let mut elsewhere = row("first");
    elsewhere.tenant_id = testing::tenant("elsewhere");
    store.save(&elsewhere, at(0)).await.expect("saved");
    let mut empty = row("empty");
    empty.bindings = Vec::new();
    plant(store, &empty, "").await;

    let [copied, legacy] = ["copied", "legacy"].map(row);
    plant(store, &copied, &sealed_by_0_20(KEY, &moved[0])).await;
    let unbound = SessionCrypto::new(KEY)
        .encrypt_unbound(&rmp_serde::to_vec_named(&legacy.bindings).expect("MessagePack"))
        .expect("seals");
    plant(store, &legacy, &BASE64.encode(unbound)).await;
    let before = store.rows().await;
    for device in &moved[..2] {
        let answer = store.load(&device.tenant_id, &device.id).await;
        let error = answer.expect_err("refused").to_string();
        assert!(
            error.contains("the form an earlier release sealed"),
            "{error}"
        );
    }
    assert_eq!(store.rows().await, before, "a refused row is kept");

    let report = store.renew().await.expect("runs");
    assert_eq!(
        report,
        RowResealReport {
            resealed: 4,
            current: 1,
            changed: 0,
            legacy: 2,
            refused: 1,
            skipped: 0,
        }
    );
    let after = store.rows().await;
    for ((tenant_id, id, old), (_, _, new)) in before.iter().zip(&after) {
        let due = *tenant_id == tenant().to_string()
            && moved.iter().any(|device| device.id.to_string() == *id);
        assert_eq!(old != new, due, "{id}");
    }
    for device in &moved {
        let id = device.id.to_string();
        let (_, _, blob) = after
            .iter()
            .find(|(t, found, _)| *t == tenant().to_string() && *found == id)
            .expect("kept");
        let opened = SessionCrypto::new(KEY)
            .open_bound(
                BoundFormat::DEVICE_BINDINGS,
                &row_id(device),
                &[],
                &BASE64.decode(blob).expect("base64"),
            )
            .expect("the current key alone opens it");
        assert!(!opened.stale, "at rest in the current form");
        assert_eq!(
            opened.plaintext,
            rmp_serde::to_vec_named(&device.bindings).expect("MessagePack"),
            "as a write stores it, the curve named"
        );
        let loaded = store.load(&device.tenant_id, &device.id).await;
        assert_eq!(loaded.expect("loads").expect("a device"), *device);
    }

    let again = store.renew().await.expect("runs again");
    assert_eq!(
        again,
        RowResealReport {
            resealed: 0,
            current: 5,
            changed: 0,
            legacy: 2,
            refused: 1,
            skipped: 0,
        }
    );
    assert_eq!(store.rows().await, after, "a second run writes nothing");
}

/// Store one device as 0.20 sealed it. For an engine's own case of a run.
#[cfg(feature = "mysql")]
pub(crate) async fn plant_an_earlier_row(store: &impl Rows) {
    let device = row("one");
    plant(store, &device, &sealed_by_0_20(KEY, &device)).await;
}

/// More rows than one page holds are all moved.
pub(crate) async fn moves_more_than_a_page(store: &impl Rows) {
    let count = u64::try_from(PAGE + 5).expect("a count");
    for n in 0..count {
        let device = row(&format!("device-{n}"));
        plant(store, &device, &sealed_by_0_20(KEY, &device)).await;
    }
    let report = store.renew().await.expect("runs");
    assert_eq!((report.resealed, report.refused), (count, 0));
    assert_eq!(store.renew().await.expect("runs again").current, count);
}

/// The rows after a page are found whichever side of a border between two
/// tenants the page ends on: at the last device of the first tenant, and
/// inside that tenant with the second still to come. The device ids of the
/// second tenant begin below those the first ends with.
pub(crate) async fn goes_on_over_a_tenant_border(store: &impl Rows) {
    let mut tenants = ["north", "south"].map(testing::tenant);
    tenants.sort_by_key(ToString::to_string);
    let of = |tenant: usize, label: String| {
        let mut device = row(&label);
        device.tenant_id = tenants[tenant];
        device
    };
    let page = u64::try_from(PAGE).expect("a count");
    let mut last = String::new();
    for n in 0..page {
        let device = of(0, format!("device-{n}"));
        last = last.max(device.id.to_string());
        plant(store, &device, &sealed_by_0_20(KEY, &device)).await;
    }
    let beyond = ["x", "y", "z"].map(|label| of(1, label.to_owned()));
    assert!(beyond.iter().any(|device| device.id.to_string() < last));
    for device in &beyond {
        plant(store, device, &sealed_by_0_20(KEY, device)).await;
    }
    let report = store.renew().await.expect("runs");
    assert_eq!((report.resealed, report.current), (page + 3, 0));

    for n in 0..5 {
        let device = of(0, format!("later-{n}"));
        plant(store, &device, &sealed_by_0_20(KEY, &device)).await;
    }
    for device in &beyond {
        plant(store, device, &sealed_by_0_20(KEY, device)).await;
    }
    let report = store.renew().await.expect("runs");
    assert_eq!((report.resealed, report.current), (8, page));
}

/// A run the engine stops at one row leaves the rows before it moved and the
/// rest as they were; run again, it moves the rest.
/// `stop` makes the engine refuse a write of the row it is given, and
/// `resume` takes that back.
pub(crate) async fn goes_on_after_an_interruption(
    store: &impl Rows,
    stop: impl AsyncFn(&str),
    resume: impl AsyncFn(),
) {
    let labels = ["a", "b", "c", "d", "e", "f", "g"];
    for label in labels {
        let device = row(label);
        plant(store, &device, &sealed_by_0_20(KEY, &device)).await;
    }
    let before = store.rows().await;

    stop(&before[3].1).await;
    let stopped = store.renew().await;
    assert!(
        matches!(stopped, Err(SqlDeviceStoreError::Db(_))),
        "{stopped:?}"
    );
    let halfway = store.rows().await;
    for (n, (old, new)) in before.iter().zip(&halfway).enumerate() {
        assert_eq!(old != new, n < 3, "row {n}");
    }

    resume().await;
    let report = store.renew().await.expect("runs again");
    assert_eq!((report.resealed, report.current), (4, 3));
    for label in labels {
        let loaded = store.load(&tenant(), &dev_id(label)).await;
        assert_eq!(
            loaded.expect("loads").expect("a device").bindings,
            bindings(label)
        );
    }
}

/// A store without encryption has its device keys named all the same. Until
/// then the row is refused by every read, with an error that says why: a
/// device that is there is never reported as absent.
pub(crate) async fn names_the_curve_in_a_plaintext_store(store: &impl Rows) {
    let device = row("plain");
    let nameless = bindings_stored_by_0_20(&device.bindings);
    let nameless = BASE64.encode(nameless);
    plant(store, &device, &nameless).await;
    let refused = [
        store.load(&tenant(), &device.id).await.map(|_| ()),
        store
            .find_by_fingerprint(&tenant(), &device.fingerprint_hash)
            .await
            .map(|_| ()),
    ];
    for answer in refused {
        let error = answer.expect_err("the row is refused").to_string();
        assert!(error.contains("names no curve"), "{error}");
    }
    assert_eq!(store.rows().await[0].2, nameless, "a refused row is kept");
    assert_eq!(store.renew().await.expect("runs").resealed, 1);
    let named = rmp_serde::to_vec_named(&device.bindings).expect("MessagePack");
    assert_eq!(store.rows().await[0].2, BASE64.encode(named));
    assert_eq!(store.renew().await.expect("runs again").current, 1);
}

/// `device` bound to refresh family `shared` beside what it holds.
fn in_shared_family(mut device: Device) -> Device {
    device.bindings.push(DeviceBinding::Refresh {
        family_id: "shared".to_owned(),
        issued_at: at(0),
        last_used_at: at(0),
    });
    device
}

/// A refresh family's cascade revokes every device of the family, whatever
/// form its row is in: one 0.20 sealed and one that does not open at all are
/// revoked with the one that reads, and the run that carries the first over
/// finds it revoked. The cascade goes `through` the store given to it, which
/// may be a cache around `store`.
pub(crate) async fn a_family_is_revoked_whatever_form_its_rows_are_in(
    store: &impl Rows,
    through: &impl DeviceStore<Error = SqlDeviceStoreError>,
) {
    let [readable, earlier, damaged] =
        ["readable", "earlier", "damaged"].map(|label| in_shared_family(row(label)));
    let outside = row("outside");
    store.save(&readable, at(0)).await.expect("saved");
    store.save(&outside, at(0)).await.expect("saved");
    plant(store, &earlier, &sealed_by_0_20(KEY, &earlier)).await;
    plant(store, &damaged, &BASE64.encode(b"AXD\xc2 damaged")).await;
    for device in [&earlier, &damaged] {
        let read = store.load(&device.tenant_id, &device.id).await;
        assert!(read.is_err(), "the case: the row is refused");
    }

    let refresh = crate::testing::MemoryRefreshTokenStore::new();
    let revoked =
        cascade_revoke_by_refresh_family_and_tokens(through, &refresh, &tenant(), "shared", at(9))
            .await;
    assert_eq!(revoked.expect("the family is named"), 3);

    for device in [&readable, &earlier, &damaged] {
        let level = store
            .record_sighting(&device.tenant_id, &device.id, at(20))
            .await;
        assert_eq!(level.expect("a level"), DeviceTrustLevel::Revoked);
    }
    store.renew().await.expect("runs");
    let carried = store.load(&tenant(), &earlier.id).await;
    let carried = carried.expect("reads").expect("a device");
    assert_eq!(carried.trust_level, DeviceTrustLevel::Revoked);
    assert_eq!(carried.revoked_at, Some(at(9)));
    assert_eq!(carried.bindings, earlier.bindings);
    let untouched = store.load(&tenant(), &outside.id).await;
    let untouched = untouched.expect("reads").expect("a device");
    assert_eq!(untouched.trust_level, DeviceTrustLevel::Seen);
}

/// A row that does not read is left out of its user's devices, named in a
/// warning, and hides none of the others: not under a limit it would have
/// used up alone, and not where it is one of several.
pub(crate) async fn an_unreadable_row_hides_no_other_device_of_its_user(store: &impl Rows) {
    let seen_at = |label: &str, seconds: i64| {
        let mut device = row(label);
        device.last_seen_at = at(seconds);
        device
    };
    let (old, new) = (seen_at("old", 1), seen_at("new", 2));
    let (earlier, damaged) = (seen_at("earlier", 8), seen_at("damaged", 9));
    store.save(&old, at(0)).await.expect("saved");
    store.save(&new, at(0)).await.expect("saved");
    plant(store, &earlier, &sealed_by_0_20(KEY, &earlier)).await;
    plant(store, &damaged, &BASE64.encode(b"AXD\xc2 damaged")).await;

    let capture = axess_testing::mock_tracing::TracingCapture::install();
    let listed = store.find_for_user(&tenant(), &user(), 10).await;
    assert_eq!(listed.expect("lists"), [new.clone(), old]);
    for device in [&earlier, &damaged] {
        let named = capture.contains_at_level(tracing::Level::WARN, &device.id.to_string());
        assert!(named, "each row left out is named: {:?}", capture.events());
    }
    let newest = store.find_for_user(&tenant(), &user(), 1).await;
    assert_eq!(newest.expect("lists"), std::slice::from_ref(&new));
    let none = store.find_for_user(&tenant(), &user(), 0).await;
    assert!(none.expect("lists").is_empty());
    let active = store.find_active_for_user(&tenant(), &user(), 1).await;
    assert_eq!(active.expect("lists"), [new]);
}

/// A presented device whose row cannot be read is passed over: a request that
/// proves another device, or whose session keeps one, has that device. When
/// there is no other, the answer is the row's error and no device is created
/// in the place of the one that is there.
pub(crate) async fn an_unreadable_row_hides_no_other_presented_device(store: &impl Rows) {
    let rng = crate::testing::mock_random::MockRng::new(9);
    let presented = |label: &str| {
        let token = DeviceToken::mint(&rng);
        let mut device = row(label);
        device.bindings.push(token.binding(at(0)));
        let id = device.id;
        (device, PresentedDevice { id, token })
    };
    let (earlier, first) = presented("earlier");
    let (good, second) = presented("good");
    plant(store, &earlier, &sealed_by_0_20(KEY, &earlier)).await;
    store.save(&good, at(0)).await.expect("saved");
    let count = store.rows().await.len();

    let service = DeviceLifecycleService::new(store.clone());
    let (tenant, owner) = (tenant(), user());
    let resolve = async |entries: &[PresentedDevice], user, session_device| {
        let request = DeviceRequest {
            tenant: &tenant,
            user,
            fingerprint: Some(good.fingerprint_hash),
            presented: entries,
            session_device,
            keys: KeyEnforcement::none_for_tests(),
        };
        service
            .resolve_or_keep(request, at(5), &rng, || panic!("no device is created"))
            .await
    };
    let both = [first, second];
    for user in [Some(&owner), None] {
        let found = resolve(&both, user, None).await.expect("resolves");
        let found = found.expect("a device");
        assert!(matches!(found, ResolvedOrKept::Proven(_)));
        assert_eq!(found.id(), good.id);
        let refused = resolve(&both[..1], user, None).await;
        let error = refused.expect_err("the row's error").to_string();
        assert!(error.contains("an earlier release sealed"), "{error}");
    }
    let kept = resolve(&both[..1], Some(&owner), Some(&good.id)).await;
    assert_eq!(kept.expect("resolves"), Some(ResolvedOrKept::Kept(good.id)));
    let session = resolve(&[], Some(&owner), Some(&earlier.id)).await;
    assert!(session.is_err(), "the session's own device is no other");
    assert_eq!(store.rows().await.len(), count);
}
