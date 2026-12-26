//! The per-(tenant, fingerprint, user) set: a user's lookup by fingerprint
//! reads only the devices it lists. Live-server tests, ignored by default
//! (`VALKEY_URL=redis://127.0.0.1:56382`); each removes what it wrote, also
//! when it fails.

use super::super::row::fingerprint_user_key;
use super::*;
use crate::device::store::consistency::{self as shared, at, tenant};

/// A store under a fresh prefix, held with the sweep that removes its keys
/// when the test ends, also when it fails.
async fn store(tag: &str) -> Swept<ValkeyDeviceStore> {
    live_store(&format!("owner_{tag}")).await
}

fn owned_key(s: &ValkeyDeviceStore, d: &Device) -> String {
    fingerprint_user_key(
        &s.prefix,
        &d.tenant_id.to_string(),
        &fingerprint_hex(&d.fingerprint_hash),
        &d.user_id.expect("owned").to_string(),
    )
}

async fn members(s: &ValkeyDeviceStore, key: &str) -> Vec<String> {
    s.client.smembers(key).await.unwrap()
}

#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn a_save_lists_the_device_under_its_owner_and_fingerprint() {
    let s = store("save").await;
    let d = shared::device("mine", 0x31, DeviceTrustLevel::Seen, at(0));
    s.save(&d, at(0)).await.unwrap();

    assert_eq!(
        members(&s, &owned_key(&s, &d)).await,
        vec![d.id.to_string()]
    );
    let user = d.user_id.unwrap();
    let found = s
        .find_by_fingerprint_for_user(&tenant(), &user, &d.fingerprint_hash)
        .await
        .unwrap();
    assert_eq!(found.map(|f| f.id), Some(d.id));
}

/// The lookup does not read the user's other devices: one with another
/// fingerprint is not in the set, so a row that cannot be decoded among them
/// does not fail it. (Reading the user's whole index would.)
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn the_lookup_does_not_read_the_users_other_devices() {
    let s = store("narrow").await;
    let mine = shared::device("mine", 0x31, DeviceTrustLevel::Seen, at(0));
    let other = shared::device("other-fp", 0x32, DeviceTrustLevel::Seen, at(0));
    s.save(&mine, at(0)).await.unwrap();
    s.save(&other, at(0)).await.unwrap();
    let key = device_key(
        &s.prefix,
        &other.tenant_id.to_string(),
        &other.id.to_string(),
    );
    let _: () = s
        .client
        .set(key, "not a device row", None, None, false)
        .await
        .unwrap();

    let found = s
        .find_by_fingerprint_for_user(&tenant(), &mine.user_id.unwrap(), &mine.fingerprint_hash)
        .await
        .unwrap();
    assert_eq!(found.map(|f| f.id), Some(mine.id));
}

/// A miss does not read the user's whole device index: a row the user owns
/// under another fingerprint that cannot be decoded does not fail a lookup
/// for a fingerprint they have no device for, which is every first sighting
/// of a device. The index is read as a fallback only when the store is told
/// to read the layouts of earlier releases.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn a_miss_reads_the_users_index_only_when_asked_to_read_earlier_layouts() {
    let s = store("miss").await;
    let other = shared::device("other-fp", 0x32, DeviceTrustLevel::Seen, at(0));
    s.save(&other, at(0)).await.unwrap();
    let key = device_key(
        &s.prefix,
        &other.tenant_id.to_string(),
        &other.id.to_string(),
    );
    let _: () = s
        .client
        .set(key, "not a device row", None, None, false)
        .await
        .unwrap();
    let user = other.user_id.unwrap();
    let unseen = FingerprintHash::from_bytes([0x37; 32]);

    let found = s
        .find_by_fingerprint_for_user(&tenant(), &user, &unseen)
        .await
        .expect("a miss reads none of the user's other devices");
    assert_eq!(found.map(|f| f.id), None);

    let reading_legacy = ValkeyDeviceStore::plaintext_insecure(s.client.clone())
        .with_prefix(s.prefix.clone())
        .with_legacy_fingerprint_keys();
    assert!(
        reading_legacy
            .find_by_fingerprint_for_user(&tenant(), &user, &unseen)
            .await
            .is_err(),
        "told to read the earlier layouts, the lookup reads the user's index"
    );
}

/// A row written before the set existed is found through the user's index
/// while the store reads the earlier layouts, and added to the set, so the
/// next lookup does not need the fallback.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn a_row_the_set_does_not_list_is_found_and_backfilled() {
    let s = Swept::map(
        store("backfill").await,
        ValkeyDeviceStore::with_legacy_fingerprint_keys,
    );
    let d = shared::device("old", 0x33, DeviceTrustLevel::Trusted, at(0));
    s.save(&d, at(0)).await.unwrap();
    let key = owned_key(&s, &d);
    let _: i64 = s.client.del(&key).await.unwrap();

    let user = d.user_id.unwrap();
    let found = s
        .find_by_fingerprint_for_user(&tenant(), &user, &d.fingerprint_hash)
        .await
        .unwrap();
    assert_eq!(found.map(|f| f.id), Some(d.id));
    assert_eq!(members(&s, &key).await, vec![d.id.to_string()]);
}

#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn a_delete_and_a_fingerprint_change_move_the_entry() {
    let s = store("move").await;
    let d = shared::device("moving", 0x34, DeviceTrustLevel::Seen, at(0));
    s.save(&d, at(0)).await.unwrap();
    let before = owned_key(&s, &d);

    let mut changed = d.clone();
    changed.fingerprint_hash = FingerprintHash::from_bytes([0x35; 32]);
    s.save(&changed, at(1)).await.unwrap();
    assert!(members(&s, &before).await.is_empty());
    assert_eq!(
        members(&s, &owned_key(&s, &changed)).await,
        vec![d.id.to_string()]
    );

    s.delete(&d.tenant_id, &d.id).await.unwrap();
    assert!(members(&s, &owned_key(&s, &changed)).await.is_empty());
}

/// The set only says where to look: a device it lists answers the lookup
/// only while its row has both the user and the fingerprint. One of another
/// user, or one of this user under another fingerprint, is not returned and
/// leaves the set.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn a_listed_device_of_another_user_or_fingerprint_is_not_returned() {
    let s = store("foreign").await;
    let user = axess_identity::testing::user("somebody");
    let mut wanted = shared::device("wanted", 0x36, DeviceTrustLevel::Seen, at(0));
    wanted.user_id = Some(user);
    let mut other_print = shared::device("other-print", 0x37, DeviceTrustLevel::Seen, at(0));
    other_print.user_id = Some(user);
    let mut other_user = shared::device("other-user", 0x36, DeviceTrustLevel::Seen, at(0));
    other_user.user_id = Some(axess_identity::testing::user("somebody-else"));

    for listed in [&other_user, &other_print] {
        s.save(listed, at(0)).await.unwrap();
        let key = owned_key(&s, &wanted);
        let _: i64 = s.client.sadd(&key, listed.id.to_string()).await.unwrap();
        let found = s
            .find_by_fingerprint_for_user(&tenant(), &user, &wanted.fingerprint_hash)
            .await
            .unwrap();
        assert_eq!(found.map(|d| d.id), None, "{:?}", listed.id);
        assert!(members(&s, &key).await.is_empty(), "{:?}", listed.id);
    }
}

/// A row that expired is still listed in the indexes, which have no expiry
/// of their own. Whatever reads an index removes such an entry from it and
/// keeps the others.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn an_entry_whose_row_is_gone_leaves_the_index_that_is_read() {
    use super::super::row::{tenant_index_key, user_index_key};
    let s = store("gone").await;
    let gone = shared::device("gone", 0x38, DeviceTrustLevel::Seen, at(0));
    let kept = shared::device("kept", 0x38, DeviceTrustLevel::Seen, at(0));
    s.save(&gone, at(0)).await.unwrap();
    s.save(&kept, at(0)).await.unwrap();
    let t = tenant().to_string();
    let row = device_key(&s.prefix, &t, &gone.id.to_string());
    let _: i64 = s.client.del(row).await.unwrap();

    let user = gone.user_id.unwrap();
    let of_print = owned_key(&s, &gone);
    let of_user = user_index_key(&s.prefix, &t, &user.to_string());
    let of_tenant = tenant_index_key(&s.prefix, &t);
    for index in [&of_print, &of_user, &of_tenant] {
        assert_eq!(members(&s, index).await.len(), 2, "{index}");
    }

    s.find_by_fingerprint_for_user(&tenant(), &user, &gone.fingerprint_hash)
        .await
        .unwrap();
    s.find_for_user(&tenant(), &user, 10).await.unwrap();
    s.sweep(&tenant(), at(0)).await.unwrap();
    for index in [&of_print, &of_user, &of_tenant] {
        assert_eq!(members(&s, index).await, [kept.id.to_string()], "{index}");
    }
}
