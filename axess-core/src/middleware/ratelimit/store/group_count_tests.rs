//! The per-group counts a sweep leaves behind, read from the map itself.

use super::*;
use crate::client_address::Ipv6Grouping;
use axess_clock::SignedDuration;
use axess_clock::testing::{MockClock, Shift};

fn client(ip: &str) -> Target {
    Target::address(ip.parse().unwrap(), Ipv6Grouping::default(), "ip:")
}

/// A sweep drops the count of a group whose last bucket it freed, and keeps
/// that of a group with a live one: the map holds the groups of now, so it
/// does not grow with every prefix ever seen.
#[test]
fn a_sweep_forgets_a_group_with_no_bucket_left() {
    let t0 = MockClock::reference_time();
    let store = BucketStore::new(5, Duration::from_secs(60), Arc::new(MockClock::at(t0)));
    let live = client("192.0.2.1");
    store.try_acquire_target(&client("198.51.100.1"), t0);
    store.try_acquire_target(&live, t0.plus(SignedDuration::seconds(60)));
    store.evict_expired_at(t0.plus(SignedDuration::seconds(120)));
    let counts: Vec<(AddressGroup, usize)> = lock(&store.group_counts)
        .iter()
        .map(|(group, count)| (*group, *count))
        .collect();
    let group = live.group.expect("an address counts against its group");
    assert_eq!(counts, [(group, 1)]);
}
