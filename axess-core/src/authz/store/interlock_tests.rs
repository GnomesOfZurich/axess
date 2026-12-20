//! The store's interlock, at the crate level: the count a gates handle
//! without a context provider holds, and the set `adopt` judges, which is the
//! set it stores.

use std::sync::Arc;

use super::*;

pub(super) const SCHEMA: &str = r#"{
    "App": {
        "entityTypes": {
            "User": { "shape": { "type": "Record", "attributes": {} } },
            "Doc":  { "shape": { "type": "Record", "attributes": {} } }
        },
        "actions": {
            "View": {
                "appliesTo": {
                    "principalTypes": ["User"],
                    "resourceTypes": ["Doc"],
                    "context": {
                        "type": "Record",
                        "attributes": {
                            "mfa_verified": { "type": "Boolean", "required": false }
                        }
                    }
                }
            }
        }
    }
}"#;

pub(super) const READS_NOTHING: &str = "permit (principal, action, resource);";

pub(super) const READS_CONTEXT: &str = r#"
    permit (principal, action, resource);
    forbid (principal, action, resource)
        when { context has mfa_verified && !context.mfa_verified };
"#;

pub(super) fn store(policy: &str) -> Arc<PolicyStore> {
    Arc::new(PolicyStore::from_text(policy, SCHEMA).expect("the policy is valid"))
}

/// A store handed to `adopt` that was itself reloaded is judged by its
/// newest set, the one the store would decide with, not by the text it was
/// built from: a `next` built from a set that reads nothing, whose own
/// successor reads `context`, is refused while the store is held.
#[test]
fn adopt_judges_the_newest_set_of_the_store_it_is_handed() {
    let policies = store(READS_NOTHING);
    policies.hold_context_free().expect("no read in force");
    let next = store(READS_NOTHING);
    next.adopt(store(READS_CONTEXT))
        .expect("nothing holds `next`");
    assert!(
        !next.mentions_context,
        "`next` was built from a set that reads nothing"
    );

    let refused = policies.adopt(next);

    assert!(
        matches!(refused, Err(AuthzError::ContextProviderRequired)),
        "{refused:?}"
    );
    assert!(!policies.mentions_context(), "the set in force stays");
    assert!(policies.successor.load().is_none(), "nothing was stored");
}

/// The newest set is also the one stored: the chain from the store stays
/// one link, to the set that was judged.
#[test]
fn adopt_stores_the_newest_set_of_the_store_it_is_handed() {
    let policies = store(READS_NOTHING);
    let next = store(READS_NOTHING);
    let newest = store(READS_CONTEXT);
    next.adopt(Arc::clone(&newest))
        .expect("nothing holds `next`");

    policies.adopt(next).expect("nothing holds the store");

    let stored = policies.successor.load_full().expect("a set was stored");
    assert!(Arc::ptr_eq(&stored, &newest));
    assert!(policies.mentions_context());
}

/// Each hold is released once, and the store takes a set that reads
/// `context` only when none is left.
#[test]
fn a_set_that_reads_context_is_taken_once_every_hold_is_released() {
    let policies = store(READS_NOTHING);
    policies.hold_context_free().expect("no read in force");
    policies.hold_context_free().expect("no read in force");

    policies.release_context_free();
    assert!(
        policies.adopt(store(READS_CONTEXT)).is_err(),
        "one hold is left"
    );

    policies.release_context_free();
    policies
        .adopt(store(READS_CONTEXT))
        .expect("no hold is left");
    assert!(
        matches!(
            policies.hold_context_free(),
            Err(AuthzError::ContextProviderRequired)
        ),
        "a set that reads `context` is in force"
    );
}

/// A set that reads nothing is taken whatever holds the store.
#[test]
fn a_set_that_reads_nothing_is_taken_under_a_hold() {
    let policies = store(READS_CONTEXT);
    assert!(policies.hold_context_free().is_err());
    policies.adopt(store(READS_NOTHING)).expect("no hold");
    policies.hold_context_free().expect("no read in force now");

    policies
        .adopt(store(READS_NOTHING))
        .expect("a set that reads nothing is never refused");
}
