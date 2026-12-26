//! Valkey device store: index consistency, stale index entries, tolerance of
//! a damaged row, and the shared contract. Live-server tests, ignored by
//! default (`VALKEY_URL=redis://127.0.0.1:6404`).

use super::super::row::{family_index_key, user_index_key};
use super::*;
use crate::device::cascade::cascade_revoke_devices;
use crate::device::lifecycle::DeviceLifecycleService;
use crate::device::store::consistency::{self as shared, at, dev_id, tenant, user};
use crate::device::store::{BindingsUpdate, OwnerClaim};
use axess_clock::testing::Shift;

/// A store under a fresh prefix, held with the sweep that removes its keys.
///
/// A contract that takes its store by value is handed a clone, in the
/// statement that made the swept store: the swept store is a temporary of
/// that statement, so its keys are removed when the contract has run.
async fn store(tag: &str) -> Swept<ValkeyDeviceStore> {
    live_store(tag).await
}

fn refresh(family: &str, now: Timestamp) -> DeviceBinding {
    DeviceBinding::Refresh {
        family_id: family.into(),
        issued_at: now,
        last_used_at: now,
    }
}

async fn member(s: &ValkeyDeviceStore, key: String, id: &str) -> bool {
    s.client.sismember(key, id).await.unwrap()
}

fn fam_key(s: &ValkeyDeviceStore, family: &str) -> String {
    family_index_key(&s.prefix, &tenant().to_string(), family)
}

fn user_key(s: &ValkeyDeviceStore, u: &UserId) -> String {
    user_index_key(&s.prefix, &tenant().to_string(), &u.to_string())
}

#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_device_key_contract() {
    use crate::device::store::key_contract;
    key_contract::a_key_binding_round_trips(store("keyrt").await.clone()).await;
    key_contract::a_challenge_is_replaced_by_one_compare_and_swap(store("keyswap").await.clone())
        .await;
    key_contract::a_registration_beside_a_sighting_loses_neither(store("keysight").await.clone())
        .await;
}

#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_device_shared_contract() {
    shared::ties_are_broken_by_the_smaller_id(store("ties").await.clone()).await;
    shared::the_family_lookup_is_by_family_and_by_tenant(store("families").await.clone()).await;
    shared::a_shared_fingerprint_stays_findable_while_any_device_carries_it(
        store("twins").await.clone(),
    )
    .await;
    shared::a_sighting_never_rewinds_and_skips_a_revoked_row(store("sight").await.clone()).await;
    shared::a_save_never_un_revokes(store("unrevoke").await.clone()).await;
    // Each store the contract asks for is under a prefix of its own inside
    // the one sweep's.
    let neverback = crate::testing::valkey_sweep::on_node("neverback");
    let made = std::sync::atomic::AtomicUsize::new(0);
    shared::a_revoked_device_never_comes_back(|| {
        let n = made.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        live_store_under(format!("{}_{n}", neverback.prefix()))
    })
    .await;
    shared::the_fingerprint_lookup_follows_the_newest_sighting(store("newest").await.clone()).await;
    shared::sub_second_instants_compare_as_whole_seconds(store("fraction").await.clone()).await;
    shared::a_revoked_row_keeps_its_revocation_time(store("twice").await.clone()).await;
    shared::a_sighting_reports_the_level_it_found(store("reports").await.clone()).await;
    shared::a_revoked_save_without_a_time_is_stamped_and_purged(store("stamp").await.clone()).await;
    shared::two_swaps_from_one_read_have_one_winner(store("swaps").await.clone()).await;
    shared::two_trust_changes_from_one_level_have_one_winner(store("levels").await.clone()).await;
    shared::two_claims_of_one_unowned_device_have_one_winner(store("claims").await.clone()).await;
    shared::concurrent_first_sightings_at_the_bound_settle_back_to_it(store("bound").await.clone())
        .await;
    shared::a_missing_device_deletes_quietly_and_refuses_a_trust_change(
        store("missing").await.clone(),
    )
    .await;
    shared::sweep_decisions_agree_to_the_second(
        store("second")
            .await
            .clone()
            .with_sweep_config(shared::tight_config()),
    )
    .await;
    shared::a_sweep_walks_the_ladder_and_counts_what_it_wrote(
        store("ladder")
            .await
            .clone()
            .with_sweep_config(shared::ladder_config()),
    )
    .await;
}

/// The index changes of a write are part of the script that writes the row:
/// nothing but the one `apply` call has run when the indexes are read.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_device_a_bindings_write_moves_the_family_index_in_the_same_script() {
    let s = store("atomic").await;
    let now = at(0);
    let mut d = shared::device("atomic", 0x81, DeviceTrustLevel::Seen, now);
    d.bindings = vec![refresh("fam-a", now)];
    s.save(&d, now).await.unwrap();
    let (t, id) = (tenant().to_string(), d.id.to_string());

    let applied = s
        .apply(&t, &id, now, |row| {
            let mut next = row.clone();
            next.bindings = vec![refresh("fam-b", now)];
            Step::Write(next)
        })
        .await
        .unwrap();
    assert!(matches!(applied, Applied::Written { .. }));
    assert!(!member(&s, fam_key(&s, "fam-a"), &id).await, "left fam-a");
    assert!(member(&s, fam_key(&s, "fam-b"), &id).await, "joined fam-b");
}

/// Several writers swapping one device between two families at once leave
/// each family index exactly as the final row says.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_device_racing_bindings_swaps_leave_the_indexes_matching_the_row() {
    let s = store("swaps").await;
    let now = at(0);
    let mut d = shared::device("swapper", 0x82, DeviceTrustLevel::Seen, now);
    d.bindings = vec![refresh("fam-a", now)];
    s.save(&d, now).await.unwrap();
    let (t, id) = (tenant(), d.id);

    let mut tasks = Vec::new();
    for _ in 0..6 {
        let s = s.clone();
        tasks.push(tokio::spawn(async move {
            for _ in 0..60 {
                let row = s.load(&t, &id).await.unwrap().unwrap();
                let next = if row.bindings == vec![refresh("fam-a", now)] {
                    "fam-b"
                } else {
                    "fam-a"
                };
                let outcome = s
                    .replace_bindings(&t, &id, &row.bindings, &[refresh(next, now)], now)
                    .await
                    .unwrap();
                assert!(matches!(
                    outcome,
                    BindingsUpdate::Written | BindingsUpdate::Conflict
                ));
            }
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    let row = s.load(&t, &id).await.unwrap().unwrap();
    for family in ["fam-a", "fam-b"] {
        let bound = row
            .bindings
            .iter()
            .any(|b| matches!(b, DeviceBinding::Refresh { family_id, .. } if family_id == family));
        assert_eq!(
            member(&s, fam_key(&s, family), &id.to_string()).await,
            bound,
            "{family}"
        );
    }
}

/// A save, an owner claim and a bindings swap racing on one device leave the
/// tenant, user and family indexes matching whichever row won.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_device_a_save_racing_a_claim_and_a_swap_leaves_the_indexes_consistent() {
    let now = at(0);
    let (t, u) = (tenant(), user());
    for round in 0..60 {
        let s = store(&format!("mix{round}")).await;
        let mut d = shared::device("mixed", 0x83, DeviceTrustLevel::Seen, now);
        d.user_id = None;
        d.bindings = vec![refresh("fam-a", now)];
        s.save(&d, now).await.unwrap();
        let (s1, s2, s3) = (s.clone(), s.clone(), s.clone());
        let stale = d.clone();
        let (claim, swap, save) = tokio::join!(
            tokio::spawn(async move { s1.claim_owner(&t, &d.id, &u, now).await.unwrap() }),
            tokio::spawn(async move {
                s2.replace_bindings(
                    &t,
                    &stale.id,
                    &stale.bindings,
                    &[refresh("fam-b", now)],
                    now,
                )
                .await
                .unwrap()
            }),
            tokio::spawn({
                let again = d.clone();
                async move { s3.save(&again, now).await.unwrap() }
            }),
        );
        assert!(matches!(
            claim.unwrap(),
            OwnerClaim::Claimed | OwnerClaim::Missing
        ));
        assert!(matches!(
            swap.unwrap(),
            BindingsUpdate::Written | BindingsUpdate::Conflict
        ));
        save.unwrap();

        let row = s.load(&t, &d.id).await.unwrap().unwrap();
        let id = d.id.to_string();
        assert!(member(&s, tenant_index_key(&s.prefix, &t.to_string()), &id).await);
        assert_eq!(
            member(&s, user_key(&s, &u), &id).await,
            row.user_id == Some(u),
            "round {round}: user index"
        );
        for family in ["fam-a", "fam-b"] {
            let bound = row.bindings.iter().any(
                |b| matches!(b, DeviceBinding::Refresh { family_id, .. } if family_id == family),
            );
            assert_eq!(
                member(&s, fam_key(&s, family), &id).await,
                bound,
                "round {round}: {family}"
            );
        }
    }
}

/// A device that moved to another family, with its old family entry put
/// back by hand, is not returned for the old family, is not revoked by a
/// cascade on it, and the entry is dropped.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_device_a_stale_family_entry_neither_lists_nor_revokes_the_device() {
    let s = store("stalefam").await;
    let now = at(0);
    let t = tenant();
    let mut d = shared::device("mover", 0x84, DeviceTrustLevel::Seen, now);
    d.bindings = vec![refresh("fam-1", now)];
    s.save(&d, now).await.unwrap();
    let moved = s
        .replace_bindings(&t, &d.id, &d.bindings, &[refresh("fam-2", now)], now)
        .await
        .unwrap();
    assert_eq!(moved, BindingsUpdate::Written);
    let _: () = s
        .client
        .sadd(fam_key(&s, "fam-1"), d.id.to_string())
        .await
        .unwrap();

    assert!(
        s.find_by_refresh_family(&t, "fam-1")
            .await
            .unwrap()
            .is_empty()
    );
    let bound = s.find_by_refresh_family(&t, "fam-1").await.unwrap();
    let targets: Vec<_> = bound.iter().map(|d| (d.tenant_id, d.id)).collect();
    let revoked = cascade_revoke_devices(&*s, &targets, now).await;
    assert_eq!(
        revoked, 0,
        "the cascade on the old family reaches no device"
    );
    let row = s.load(&t, &d.id).await.unwrap().unwrap();
    assert_eq!(row.trust_level, DeviceTrustLevel::Seen);
    assert!(
        !member(&s, fam_key(&s, "fam-1"), &d.id.to_string()).await,
        "the stale entry was dropped"
    );
    assert_eq!(
        s.find_by_refresh_family(&t, "fam-2").await.unwrap().len(),
        1
    );
}

/// An entry in another user's index does not make the device that user's.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_device_a_stale_user_entry_does_not_hand_over_a_device() {
    let s = store("staleuser").await;
    let now = at(0);
    let t = tenant();
    let other = crate::authn::ids::testing::user("someone-else");
    let d = shared::device("owned", 0x85, DeviceTrustLevel::Seen, now);
    s.save(&d, now).await.unwrap();
    let _: () = s
        .client
        .sadd(user_key(&s, &other), d.id.to_string())
        .await
        .unwrap();

    assert!(s.find_for_user(&t, &other, 10).await.unwrap().is_empty());
    assert!(
        s.find_by_fingerprint_for_user(&t, &other, &d.fingerprint_hash)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        !member(&s, user_key(&s, &other), &d.id.to_string()).await,
        "the stale entry was dropped"
    );
    assert_eq!(s.find_for_user(&t, &user(), 10).await.unwrap().len(), 1);
}

/// A single-id fingerprint key of an earlier release that points at a device
/// whose row says otherwise finds nothing and is removed, on a store that
/// reads the earlier layouts.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_device_a_stale_fingerprint_entry_finds_nothing_and_is_removed() {
    let s = Swept::map(
        store("stalefp").await,
        ValkeyDeviceStore::with_legacy_fingerprint_keys,
    );
    let now = at(0);
    let t = tenant();
    let d = shared::device("fp-owner", 0x86, DeviceTrustLevel::Seen, now);
    s.save(&d, now).await.unwrap();
    let fp3 = FingerprintHash::from_bytes([0x87; 32]);
    let fp3_key = fingerprint_key(&s.prefix, &t.to_string(), &fingerprint_hex(&fp3));
    let _: () = s
        .client
        .set(&fp3_key, d.id.to_string(), None, None, false)
        .await
        .unwrap();

    assert!(s.find_by_fingerprint(&t, &fp3).await.unwrap().is_none());
    let left: Option<String> = s.client.get(&fp3_key).await.unwrap();
    assert!(left.is_none(), "the stale key is gone");
    let own = s
        .find_by_fingerprint(&t, &d.fingerprint_hash)
        .await
        .unwrap();
    assert_eq!(own.map(|x| x.id), Some(d.id), "the real entry is untouched");
}

/// One row that cannot be decoded does not stop retention for the others.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_device_a_damaged_row_does_not_stop_the_sweep() {
    let s = store("damaged").await;
    let now = at(0);
    let t = tenant();
    let idle = |label: &str, fp: u8| {
        shared::device(
            label,
            fp,
            DeviceTrustLevel::Trusted,
            now.minus(SignedDuration::days(91)),
        )
    };
    let (bad, good) = (idle("bad", 0x91), idle("good", 0x92));
    s.save(&bad, now).await.unwrap();
    s.save(&good, now).await.unwrap();
    let bad_key = device_key(&s.prefix, &t.to_string(), &bad.id.to_string());
    let _: () = s
        .client
        .set(&bad_key, vec![0xc1u8, 0, 1], None, None, false)
        .await
        .unwrap();

    let counts = s.sweep(&t, now).await.unwrap();
    assert_eq!(counts.trusted_to_seen, 1, "the readable row was demoted");
    assert_eq!(
        counts.skipped, 1,
        "the damaged row is counted as left behind, not passed over in silence"
    );
    let again = s.sweep(&t, now).await.unwrap();
    assert_eq!(
        (again.trusted_to_seen, again.skipped),
        (0, 1),
        "nothing more to move, and the damaged row is still reported"
    );
    let row = s.load(&t, &good.id).await.unwrap().unwrap();
    assert_eq!(row.trust_level, DeviceTrustLevel::Seen);
    assert!(
        s.load(&t, &bad.id).await.is_err(),
        "the damaged row is still reported when read directly"
    );
}

/// A legacy revoked row with no time is stamped by a sweep and purged later.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_device_a_legacy_revoked_row_without_a_time_ages_out() {
    let s = store("legacyrev").await;
    let now = at(0);
    let t = tenant();
    let mut d = shared::device("legacy", 0x93, DeviceTrustLevel::Revoked, now);
    d.revoked_at = None;
    let key = device_key(&s.prefix, &t.to_string(), &d.id.to_string());
    let _: () = s
        .client
        .set(&key, s.encode_row(&d).unwrap(), None, None, false)
        .await
        .unwrap();
    let _: () = s
        .client
        .sadd(
            tenant_index_key(&s.prefix, &t.to_string()),
            d.id.to_string(),
        )
        .await
        .unwrap();

    s.sweep(&t, now).await.unwrap();
    assert_eq!(
        s.load(&t, &d.id).await.unwrap().unwrap().revoked_at,
        Some(now)
    );
    let grace =
        axess_clock::SignedDuration::try_from(SweepConfig::default().revoked_grace).unwrap();
    let counts = s
        .sweep(
            &t,
            now.plus(
                grace
                    .checked_add(axess_clock::SignedDuration::seconds(1))
                    .unwrap(),
            ),
        )
        .await
        .unwrap();
    assert_eq!(counts.revoked_purged, 1);
}

/// After the device the fingerprint index named is deleted, a user whose
/// other device carries the same fingerprint is still matched to it rather
/// than given a new device.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_device_deleting_the_indexed_device_does_not_orphan_its_twin() {
    let s = store("twin").await;
    let now = at(0);
    let (t, u) = (tenant(), user());
    let a = shared::device("twin-a", 0x94, DeviceTrustLevel::Seen, now);
    let b = shared::device("twin-b", 0x94, DeviceTrustLevel::Seen, now);
    s.save(&a, now).await.unwrap();
    s.save(&b, now).await.unwrap(); // the index points at b
    s.delete(&t, &b.id).await.unwrap();
    assert_eq!(
        s.find_by_fingerprint(&t, &a.fingerprint_hash)
            .await
            .unwrap()
            .map(|d| d.id),
        Some(a.id)
    );

    let svc = DeviceLifecycleService::new(s.clone());
    let id = svc
        .ensure_device(&t, Some(&u), a.fingerprint_hash, now, || {
            dev_id("must-not-be-minted")
        })
        .await
        .unwrap();
    assert_eq!(id, a.id);
}

/// A row nobody can read is cleared by deleting the device: the delete runs
/// against the bytes found instead of failing on the decode.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_device_delete_clears_a_row_that_cannot_be_decoded() {
    let s = store("undecodable").await;
    let d = shared::device("damaged", 0x77, DeviceTrustLevel::Seen, at(0));
    s.save(&d, at(0)).await.unwrap();
    let key = device_key(&s.prefix, &tenant().to_string(), &d.id.to_string());
    let _: () = s
        .client
        .set(key.clone(), "not a row", None, None, false)
        .await
        .unwrap();
    assert!(
        s.load(&d.tenant_id, &d.id).await.is_err(),
        "the row is damaged"
    );

    s.delete(&d.tenant_id, &d.id).await.unwrap();

    assert!(s.load(&d.tenant_id, &d.id).await.unwrap().is_none());
    let left: bool = s.client.exists(key).await.unwrap();
    assert!(!left, "the damaged row is gone");
}

/// The commands the server runs while it is held, as `MONITOR` prints them:
/// one line per command, with the address of the client that sent it, or
/// `lua` for a command a script ran.
struct Monitor {
    lines: tokio::io::Lines<tokio::io::BufReader<tokio::net::TcpStream>>,
}

impl Monitor {
    async fn start() -> Self {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
        let url = url::Url::parse(&crate::testing::valkey_sweep::node_url()).expect("VALKEY_URL");
        let host = url.host_str().expect("VALKEY_URL names a host").to_owned();
        let mut stream = tokio::net::TcpStream::connect((host, url.port().unwrap_or(6379)))
            .await
            .expect("connect to VALKEY_URL");
        if let Some(password) = url.password() {
            let user = if url.username().is_empty() {
                "default"
            } else {
                url.username()
            };
            let auth = format!("AUTH {user} {password}\r\n");
            stream.write_all(auth.as_bytes()).await.expect("AUTH");
        }
        stream.write_all(b"MONITOR\r\n").await.expect("MONITOR");
        let mut lines = tokio::io::BufReader::new(stream).lines();
        loop {
            let line = lines.next_line().await.expect("read").expect("an answer");
            assert!(!line.starts_with('-'), "refused: {line}");
            if line == "+OK" {
                break;
            }
        }
        Self { lines }
    }

    /// Every line before the first that holds `marker`.
    async fn until(&mut self, marker: &str) -> Vec<String> {
        let mut seen = Vec::new();
        loop {
            let line =
                tokio::time::timeout(std::time::Duration::from_secs(10), self.lines.next_line())
                    .await
                    .expect("the monitor printed the marker")
                    .expect("read")
                    .expect("the monitor stayed open");
            if line.contains(marker) {
                return seen;
            }
            seen.push(line);
        }
    }
}

/// Deleting a row that cannot be decoded takes the device out of its
/// tenant's index in the script that deletes the row: no command of the
/// client's own touches the index, so no failure between two calls can
/// leave the member behind.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_device_deleting_a_row_that_cannot_be_decoded_unlists_it_in_the_same_script() {
    let s = store("undecodable_index").await;
    let d = shared::device("damaged-listed", 0x78, DeviceTrustLevel::Seen, at(0));
    s.save(&d, at(0)).await.unwrap();
    let (t, id) = (tenant().to_string(), d.id.to_string());
    let index = tenant_index_key(&s.prefix, &t);
    assert!(member(&s, index.clone(), &id).await, "listed when saved");
    let key = device_key(&s.prefix, &t, &id);
    let _: () = s
        .client
        .set(key, "not a row", None, None, false)
        .await
        .unwrap();

    let mut monitor = Monitor::start().await;
    s.delete(&d.tenant_id, &d.id).await.unwrap();
    let marker = format!("{}:marker", s.prefix);
    let _: Option<String> = s.client.get(marker.as_str()).await.unwrap();
    let ran = monitor.until(&marker).await;

    let quoted = format!("\"{index}\"");
    let on_index: Vec<&String> = ran.iter().filter(|l| l.contains(&quoted)).collect();
    assert!(
        on_index
            .iter()
            .any(|l| l.contains(" lua]") && l.to_ascii_uppercase().contains("\"SREM\"")),
        "the script takes the device out of the index: {on_index:?}"
    );
    // The client's own EVAL names the index among the script's keys; it is
    // the call of the script, not a touch outside it.
    let outside_script: Vec<&&String> = on_index
        .iter()
        .filter(|l| !l.contains(" lua]"))
        .filter(|l| {
            let upper = l.to_ascii_uppercase();
            !upper.contains("\"EVAL\"") && !upper.contains("\"EVALSHA\"")
        })
        .collect();
    assert!(
        outside_script.is_empty(),
        "only the script touches the index: {outside_script:?}"
    );
    assert!(!member(&s, index, &id).await, "unlisted");
}
