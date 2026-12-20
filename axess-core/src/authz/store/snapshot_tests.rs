//! A snapshot answers every question of one decision from the set in force
//! when it was taken: a reload that lands between the questions reaches the
//! next snapshot, never this one.

use std::str::FromStr;
use std::sync::Arc;

use cedar_policy::{Context, Entities, EntityUid, RestrictedExpression};

use super::interlock_tests::{READS_CONTEXT, READS_NOTHING, store};
use super::*;

/// The decision of `snapshot` for `App::User::"alice"` viewing
/// `App::Doc::"d1"`, with `mfa_verified` set to false.
fn decide(snapshot: &Snapshot) -> AuthzDecision {
    let uid = |text: &str| EntityUid::from_str(text).expect("a valid uid");
    let context = Context::from_pairs([(
        "mfa_verified".to_string(),
        RestrictedExpression::new_bool(false),
    )])
    .expect("a valid context");
    snapshot.is_authorized(
        &Entities::empty(),
        uid(r#"App::User::"alice""#),
        uid(r#"App::Action::"View""#),
        uid(r#"App::Doc::"d1""#),
        context,
    )
}

/// A reload after the snapshot of a store's own set leaves the snapshot on
/// that set, for the context question and the decision alike; the next
/// snapshot reads the new set.
#[test]
fn a_reload_after_the_snapshot_reaches_only_the_next_one() {
    let policies = store(READS_NOTHING);
    let evaluator: Arc<dyn PolicyEvaluator> = policies.clone();
    let before = Snapshot::of(Arc::clone(&evaluator));

    policies
        .adopt(store(READS_CONTEXT))
        .expect("nothing holds the store");

    assert!(!before.mentions_context());
    assert_eq!(decide(&before), AuthzDecision::Allow);
    let after = Snapshot::of(evaluator);
    assert!(after.mentions_context());
    assert_eq!(decide(&after), AuthzDecision::Deny);
}

/// A snapshot taken after one reload stays on that reload's set when a
/// second reload lands.
#[test]
fn a_snapshot_of_a_reloaded_store_keeps_the_set_it_read() {
    let policies = store(READS_NOTHING);
    policies
        .adopt(store(READS_CONTEXT))
        .expect("nothing holds the store");
    let evaluator: Arc<dyn PolicyEvaluator> = policies.clone();
    let before = Snapshot::of(Arc::clone(&evaluator));

    policies
        .adopt(store(READS_NOTHING))
        .expect("nothing holds the store");

    assert!(before.mentions_context());
    assert_eq!(decide(&before), AuthzDecision::Deny);
    let after = Snapshot::of(evaluator);
    assert!(!after.mentions_context());
    assert_eq!(decide(&after), AuthzDecision::Allow);
}
