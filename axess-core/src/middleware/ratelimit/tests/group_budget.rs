//! The shared overflow buckets and the per-group bucket budget: which
//! bucket a folded login draws on, when folding starts, and what a sweep
//! gives back to a group.

use super::*;
use keys::{LOGIN_OVERFLOW_BUCKETS, Overflow};
use std::collections::HashSet;

fn client(ip: &str) -> Target {
    Target::address(ip.parse().unwrap(), Ipv6Grouping::default(), "ip:")
}

fn login_target(id: &str) -> Target {
    keys::LoginKey::new(id).unwrap().target()
}

/// Whether a draw for the client at `ip`, admitted, was on the bucket it
/// shares with its group's other overflow clients.
fn draws_on_the_shared_bucket(store: &BucketStore, ip: &str, now: Timestamp) -> bool {
    match store.try_acquire_target(&client(ip), now) {
        Acquire::Allowed { shared, .. } => shared,
        Acquire::Limited { .. } | Acquire::Saturated { .. } => panic!("{ip} was refused"),
    }
}

/// Minted identifiers fold into the fixed set of overflow buckets and
/// spread over it: past the set, one name each would fill the table, and in
/// one bucket a few logins would use up the budget of every new account.
#[test]
fn minted_login_identifiers_spread_over_the_fixed_set_of_overflow_buckets() {
    let slots: HashSet<u64> = (0..5_000)
        .map(
            |i| match login_target(&format!("minted{i}@example.com")).fold_into {
                Some(Overflow::Login(slot)) => slot,
                other => panic!("a login folds into a login overflow bucket: {other:?}"),
            },
        )
        .collect();
    assert!(
        slots.iter().all(|&slot| slot < LOGIN_OVERFLOW_BUCKETS),
        "a slot outside the {LOGIN_OVERFLOW_BUCKETS} overflow buckets"
    );
    assert!(slots.len() > 900, "{} slots for 5,000 names", slots.len());
}

/// A new login keeps a bucket of its own until the table is three quarters
/// full, and only then folds: folding sooner would have strangers share a
/// budget in a table with room.
#[test]
fn a_new_login_has_its_own_bucket_until_the_table_is_three_quarters_full() {
    let store = test_store(2, Duration::from_secs(60)).with_caps(100, 1024);
    let now = t_zero();
    for i in 0..75 {
        let target = login_target(&format!("user{i}@example.com"));
        store.try_acquire_target(&target, now);
        assert!(store.contains(&target.key), "folded with {i} buckets");
    }
    let next = login_target("user75@example.com");
    store.try_acquire_target(&next, now);
    assert!(!store.contains(&next.key), "75 of 100 buckets: folded");
}

/// A client folded near the cap takes no place in its group: it holds no
/// bucket a sweep could free, so a place taken would never come back, and
/// the group's clients would share one bucket long after the table emptied.
#[test]
fn a_client_folded_near_the_cap_takes_no_place_in_its_group() {
    let store = test_store(5, Duration::from_secs(60)).with_caps(8, 2);
    let t0 = t_zero();
    for i in 0..6 {
        store.try_acquire_at(&format!("k{i}"), t0);
    }
    assert!(draws_on_the_shared_bucket(&store, "192.0.2.1", t0));
    assert!(draws_on_the_shared_bucket(&store, "192.0.2.2", t0));
    // Two windows on the sweep empties the table.
    assert!(
        !draws_on_the_shared_bucket(&store, "192.0.2.1", secs(t0, 120)),
        "a group with no bucket is at its budget"
    );
}

/// A swept bucket gives its place back to its group, so the budget counts
/// the clients of now and not every client since the start.
#[test]
fn a_swept_bucket_gives_its_place_back_to_its_group() {
    let store = test_store(5, Duration::from_secs(60)).with_caps(1_000, 2);
    let t0 = t_zero();
    assert!(!draws_on_the_shared_bucket(&store, "192.0.2.1", t0));
    assert!(!draws_on_the_shared_bucket(&store, "192.0.2.2", t0));
    assert!(
        !draws_on_the_shared_bucket(&store, "192.0.2.3", secs(t0, 120)),
        "both places are free once their buckets are swept"
    );
}

/// A sweep that frees one group's bucket leaves the count of a group with
/// live buckets alone: a forgotten count would let one prefix take its whole
/// budget again after every sweep.
#[test]
fn a_sweep_keeps_the_count_of_a_group_with_live_buckets() {
    let store = test_store(5, Duration::from_secs(60)).with_caps(1_000, 2);
    let t0 = t_zero();
    let gone = client("198.51.100.1");
    store.try_acquire_target(&gone, t0);
    assert!(!draws_on_the_shared_bucket(
        &store,
        "192.0.2.1",
        secs(t0, 60)
    ));
    assert!(!draws_on_the_shared_bucket(
        &store,
        "192.0.2.2",
        secs(t0, 60)
    ));
    assert!(
        draws_on_the_shared_bucket(&store, "192.0.2.3", secs(t0, 120)),
        "a group at its budget took a third bucket"
    );
    assert!(!store.contains(&gone.key), "the sweep ran");
}
