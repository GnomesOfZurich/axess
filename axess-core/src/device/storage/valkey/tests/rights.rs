//! The store on a Valkey user restricted by command and by key, against a
//! live server. The list is that of the chapter on the backends
//! (`docs/sessions/backends.md`): change both together.

use super::*;
use crate::device::store::{consistency as shared, key_contract};
use crate::health::{HealthCheck, HealthStatus};
use crate::testing::valkey_server::AclUser;

/// The commands of the store, `SCAN` for `reseal_earlier_rows` alone.
const COMMANDS: &str = "+eval +get +set +del +exists +mget +type +sadd +srem +smembers +zadd \
                        +zrem +zrevrange +ping +scan";

/// The rights of the chapter are enough for the contracts every store runs,
/// for the lookup under the fingerprint keys of earlier releases, for the
/// re-seal and for the health check.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_device_rights_of_the_chapter_are_enough() {
    let admin = live_client().await;
    let sweep = crate::testing::valkey_sweep::on_node("dev_rights");
    let mut rules: Vec<String> = COMMANDS.split_whitespace().map(str::to_owned).collect();
    rules.push(format!("~{}_*:dev:*", sweep.prefix()));
    let (user, client) = AclUser::signed_in(&admin, &rules).await;
    let made = std::sync::atomic::AtomicUsize::new(0);
    let store = || {
        let n = made.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        ValkeyDeviceStore::new(client.clone(), crate::testing::test_key(5))
            .with_prefix(format!("{}_{n}", sweep.prefix()))
            .with_legacy_fingerprint_keys()
    };

    key_contract::a_key_binding_round_trips(store()).await;
    key_contract::a_challenge_is_replaced_by_one_compare_and_swap(store()).await;
    shared::ties_are_broken_by_the_smaller_id(store()).await;
    shared::the_family_lookup_is_by_family_and_by_tenant(store()).await;
    shared::a_shared_fingerprint_stays_findable_while_any_device_carries_it(store()).await;
    shared::a_revoked_device_never_comes_back(|| async { store() }).await;
    shared::a_sighting_reports_the_level_it_found(store()).await;
    shared::two_claims_of_one_unowned_device_have_one_winner(store()).await;
    shared::concurrent_first_sightings_at_the_bound_settle_back_to_it(store()).await;
    shared::a_missing_device_deletes_quietly_and_refuses_a_trust_change(store()).await;
    shared::a_sweep_walks_the_ladder_and_counts_what_it_wrote(
        store().with_sweep_config(shared::ladder_config()),
    )
    .await;

    let last = store();
    let health = last.check().await;
    assert!(matches!(health, HealthStatus::Healthy), "{health:?}");
    let device = shared::device("sealed", 0x41, DeviceTrustLevel::Seen, t0());
    last.save(&device, t0()).await.expect("a row");
    let resealed = last.reseal_earlier_rows().await.expect("a walk");
    assert_eq!((resealed.current, resealed.refused), (1, 0), "{resealed:?}");
    user.remove(&admin).await;
}
