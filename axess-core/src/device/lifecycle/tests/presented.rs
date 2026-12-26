//! How many of the entries a request presents are read: a resolver of an
//! adopter's own may hand the lifecycle any list, and each entry read costs
//! a store load.

use super::races::AfterLoad;
use super::*;
use crate::device::proof::{DeviceToken, MAX_DEVICE_COOKIE_ENTRIES, PresentedDevice};
use crate::device::store::{MemoryDeviceStore, MemoryDeviceStoreError};
use std::sync::atomic::Ordering;

/// Resolve a guest's request that presents `presented`, and answer how many
/// loads it made.
async fn loads_for(presented: &[PresentedDevice]) -> usize {
    let store = AfterLoad::new(MemoryDeviceStore::new());
    let service = DeviceLifecycleService::new(store.clone());
    let tenant = crate::authn::ids::testing::tenant("tenant-1");
    let request = DeviceRequest {
        tenant: &tenant,
        user: None,
        fingerprint: None,
        presented,
        session_device: None,
        keys: crate::device_key::KeyEnforcement::none_for_tests(),
    };
    let rng = crate::testing::mock_random::MockRng::new(4);
    let answer = service
        .resolve_or_keep(request, crate::device::test_now(), &rng, || {
            panic!("a guest is given no new device")
        })
        .await
        .unwrap();
    assert_eq!(answer, None, "no presented device exists");
    store.loads.load(Ordering::SeqCst)
}

fn entry(label: &str, rng: &dyn axess_rng::SecureRng) -> PresentedDevice {
    PresentedDevice {
        id: crate::authn::ids::testing::device(label),
        token: DeviceToken::mint(rng),
    }
}

/// A list of twenty entries is read as a cookie is: the first
/// [`MAX_DEVICE_COOKIE_ENTRIES`] of them, one load each.
#[tokio::test]
async fn at_most_the_cookies_bound_of_presented_entries_is_loaded() {
    let rng = crate::testing::mock_random::MockRng::new(5);
    let presented: Vec<PresentedDevice> = (0..20)
        .map(|n| entry(&format!("presented-{n}"), &rng))
        .collect();
    assert_eq!(loads_for(&presented).await, MAX_DEVICE_COOKIE_ENTRIES);
}

/// An entry for a device an earlier entry named is skipped, as the cookie
/// reader skips it: one load per device.
#[tokio::test]
async fn a_device_presented_twice_is_loaded_once() {
    let rng = crate::testing::mock_random::MockRng::new(6);
    let presented = [
        entry("repeated", &rng),
        entry("repeated", &rng),
        entry("repeated", &rng),
        entry("other", &rng),
    ];
    assert_eq!(loads_for(&presented).await, 2);
}

/// An error that is the store's and not one row's ends the lookup at the
/// first load: a store that does not answer is not asked once per entry.
#[tokio::test]
async fn an_error_of_the_store_ends_the_lookup_at_once() {
    let store = AfterLoad::new(MemoryDeviceStore::new());
    let service = DeviceLifecycleService::new(store.clone());
    let tenant = crate::authn::ids::testing::tenant("tenant-1");
    let rng = crate::testing::mock_random::MockRng::new(7);
    let presented = [entry("first", &rng), entry("second", &rng)];
    store.refuse_next_load(MemoryDeviceStoreError::NotFound {
        tenant_id: tenant.to_string(),
        device_id: presented[0].id.to_string(),
    });
    let request = DeviceRequest {
        tenant: &tenant,
        user: None,
        fingerprint: None,
        presented: &presented,
        session_device: None,
        keys: crate::device_key::KeyEnforcement::none_for_tests(),
    };
    let answer = service
        .resolve_or_keep(request, crate::device::test_now(), &rng, || {
            panic!("a guest is given no new device")
        })
        .await;
    assert!(answer.is_err());
    assert_eq!(store.loads.load(Ordering::SeqCst), 1);
}
