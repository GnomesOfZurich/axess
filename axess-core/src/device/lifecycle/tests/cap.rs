//! The bound on a user's `Unknown` devices: which devices a new one makes
//! room by, whatever order the store answers in, what concurrent first
//! sightings leave once they have all finished, and what a failure to make
//! room leaves.

use super::races::AfterLoad;
use super::*;
use crate::device::store::interleaving::Interleaved;
use crate::device::store::{MemoryDeviceStore, MemoryDeviceStoreError};
use axess_clock::Timestamp;
use axess_clock::testing::Shift;

fn at(minutes: i32) -> Timestamp {
    Timestamp::from_utc(2026, 1, 1, 9, 0, 0)
        .unwrap()
        .plus(axess_clock::SignedDuration::minutes(minutes))
}

fn tenant() -> TenantId {
    crate::authn::ids::testing::tenant("tenant-1")
}

fn user() -> UserId {
    crate::authn::ids::testing::user("user-1")
}

fn device(label: &str) -> DeviceId {
    crate::authn::ids::testing::device(label)
}

/// An `Unknown` device of [`user`] last seen at `seen`.
fn unknown(label: &str, seen: i32) -> Device {
    Device {
        id: device(label),
        tenant_id: tenant(),
        user_id: Some(user()),
        trust_level: DeviceTrustLevel::Unknown,
        fingerprint_hash: FingerprintHash::from_bytes([0x31; 32]),
        first_seen_at: at(seen),
        last_seen_at: at(seen),
        revoked_at: None,
        demoted_at: None,
        bindings: Vec::new(),
    }
}

/// A first sighting of [`user`] at `now`: a request with a fingerprint
/// that presents no token and names no session device, so it is given a
/// new device with id `label`.
async fn first_sighting<S: DeviceStore>(
    service: &DeviceLifecycleService<S>,
    label: &str,
    now: Timestamp,
) -> DeviceId {
    let (tenant, user) = (tenant(), user());
    let request = DeviceRequest {
        tenant: &tenant,
        user: Some(&user),
        fingerprint: Some(FingerprintHash::from_bytes([0x32; 32])),
        presented: &[],
        session_device: None,
        keys: crate::device_key::KeyEnforcement::none_for_tests(),
    };
    let rng = crate::testing::mock_random::MockRng::new(3);
    let id = device(label);
    service
        .resolve_or_keep(request, now, &rng, || id)
        .await
        .unwrap()
        .expect("a first sighting with a fingerprint is given a device")
        .id()
}

/// The `Unknown` devices `user` holds, sorted.
async fn unknown_devices<S: DeviceStore>(store: &S) -> Vec<DeviceId>
where
    S::Error: std::fmt::Debug,
{
    let mut ids: Vec<DeviceId> = store
        .find_for_user(&tenant(), &user(), 1000)
        .await
        .unwrap()
        .into_iter()
        .filter(|d| d.trust_level == DeviceTrustLevel::Unknown)
        .map(|d| d.id)
        .collect();
    ids.sort();
    ids
}

/// The devices a new one makes room by are the least recently seen, read
/// from the rows themselves: a store that answers the user's devices
/// oldest first evicts the same device as one that answers newest first.
#[tokio::test]
async fn a_store_that_answers_oldest_first_evicts_the_least_recently_seen() {
    for reversed in [false, true] {
        let store = AfterLoad::new(MemoryDeviceStore::new());
        for (label, seen) in [("oldest", 0), ("middle", 1), ("newest", 2)] {
            store.save(&unknown(label, seen), at(seen)).await.unwrap();
        }
        if reversed {
            store.reverse_windows();
        }
        let service =
            DeviceLifecycleService::new(store.clone()).with_max_unknown_devices_per_user(3);

        let created = first_sighting(&service, "created", at(10)).await;

        let mut expected = vec![device("middle"), device("newest"), created];
        expected.sort();
        assert_eq!(
            unknown_devices(&store.inner).await,
            expected,
            "answered {}: the least recently seen device made room",
            if reversed {
                "oldest first"
            } else {
                "newest first"
            }
        );
    }
}

/// More first sightings at once than the bound leaves room for: once they
/// have all finished the user holds no more `Unknown` devices than the
/// bound, and none of the earlier ones, which every new one is more
/// recent than.
#[tokio::test]
async fn concurrent_first_sightings_beyond_the_bound_leave_no_more_than_the_bound() {
    let store = Interleaved(MemoryDeviceStore::new());
    for (label, seen) in [("held-0", 0), ("held-1", 1), ("held-2", 2)] {
        store.save(&unknown(label, seen), at(seen)).await.unwrap();
    }
    let service = DeviceLifecycleService::new(store.clone()).with_max_unknown_devices_per_user(3);

    let now = at(10);
    tokio::join!(
        first_sighting(&service, "new-a", now),
        first_sighting(&service, "new-b", now),
        first_sighting(&service, "new-c", now),
        first_sighting(&service, "new-d", now),
        first_sighting(&service, "new-e", now),
    );

    let held = unknown_devices(&store.0).await;
    assert!(
        held.len() <= 3,
        "{} Unknown devices after five sightings at once: {held:?}",
        held.len()
    );
    for earlier in ["held-0", "held-1", "held-2"] {
        assert!(!held.contains(&device(earlier)), "{earlier} was kept");
    }
}

/// A failure to delete the devices beyond the bound does not fail the
/// request: the device written is answered, nothing is deleted, and the
/// user holds one device more than the bound until the next new device
/// makes room.
#[tokio::test]
async fn a_failure_to_make_room_still_answers_the_device_written() {
    let store = AfterLoad::new(MemoryDeviceStore::new());
    for (label, seen) in [("older", 0), ("newer", 1)] {
        store.save(&unknown(label, seen), at(seen)).await.unwrap();
    }
    store.refuse_next_delete(MemoryDeviceStoreError::NotFound {
        tenant_id: "tenant-1".into(),
        device_id: "older".into(),
    });
    let service = DeviceLifecycleService::new(store.clone()).with_max_unknown_devices_per_user(2);

    let created = first_sighting(&service, "created", at(10)).await;

    let mut expected = vec![device("older"), device("newer"), created];
    expected.sort();
    assert_eq!(
        unknown_devices(&store.inner).await,
        expected,
        "the device was written and nothing was deleted"
    );

    let later = first_sighting(&service, "later", at(11)).await;

    let mut expected = vec![created, later];
    expected.sort();
    assert_eq!(
        unknown_devices(&store.inner).await,
        expected,
        "the next new device made room"
    );
}
