//! What the walk reads in the cluster's answers, without a server. The walk
//! itself is tested through the sweeps that use it.

use super::names_a_moving_slot;

const SETTLED: &str = "\
07c3 10.0.0.1:6379@16379 master - 0 1426238317239 4 connected 5461-10922\n\
e7d1 10.0.0.2:6379@16379 myself,master - 0 0 1 connected 0-5460\n";

#[test]
fn a_cluster_at_rest_names_no_moving_slot() {
    assert!(!names_a_moving_slot(SETTLED));
    assert!(!names_a_moving_slot(""));
}

#[test]
fn a_slot_that_leaves_or_arrives_is_seen() {
    for mark in ["[93->-07c3]", "[77-<-07c3]"] {
        let moving = format!("{} {mark}\n", SETTLED.trim_end());
        assert!(names_a_moving_slot(&moving), "{moving}");
    }
}
