//! A schema is read under a depth limit: a schema with a type nested deeper
//! than [`PolicyStore::SCHEMA_DEPTH_LIMIT`], once each common type it names
//! is put in place, is refused with an error, at load and at reload, where
//! Cedar reading it could exhaust the stack and abort the process, and a
//! refused reload keeps the set in force.
//!
//! Every load here runs on a thread with a 2 MiB stack, a Tokio worker's
//! default.

use axess_core::authz::{
    AuthzDecision, AuthzEntityProvider, AuthzError, AuthzStore, PolicyEvaluator, PolicyStore,
    ProviderError, make_entity_uid,
};
use cedar_policy::{Context, Entities, EntityUid, Schema};
use std::sync::Arc;

const LIMIT: usize = PolicyStore::SCHEMA_DEPTH_LIMIT;

/// The stack of each load: a Tokio worker thread's default size.
const STACK_BYTES: usize = 2 * 1024 * 1024;

/// Far past the limit, and a chain long enough that Cedar reading it with no
/// limit exhausts a 2 MiB stack.
const FAR_PAST: usize = 10_000;

const POLICY: &str =
    r#"permit(principal == App::User::"alice", action == App::Action::"View", resource);"#;

/// Common types named `{prefix}0`, `{prefix}1` and so on, each a record
/// holding a reference to the one before, and a type exactly `depth` levels
/// deep through them, as the limit counts: a level for each record, set and
/// reference to a common type.
fn chain(prefix: &str, depth: usize) -> (Vec<String>, String) {
    let mut definitions = Vec::new();
    let mut head = r#"{"type": "Boolean"}"#.to_string();
    if depth % 2 == 1 {
        head = format!(r#"{{"type": "Set", "element": {head}}}"#);
    }
    for i in 0..depth / 2 {
        definitions.push(format!(
            r#""{prefix}{i}": {{"type": "Record", "attributes": {{"a": {head}}}}}"#
        ));
        head = format!(r#"{{"type": "{prefix}{i}"}}"#);
    }
    (definitions, head)
}

/// A schema whose namespace `App` holds `common` and gives `App::User` one
/// attribute, `p`, of type `attribute`, and whose empty namespace holds
/// `empty_common`.
fn schema(common: &[String], attribute: &str, empty_common: &[String]) -> String {
    format!(
        r#"{{
            "": {{ "commonTypes": {{ {} }}, "entityTypes": {{}}, "actions": {{}} }},
            "App": {{
                "commonTypes": {{ {} }},
                "entityTypes": {{
                    "User": {{
                        "memberOfTypes": [],
                        "shape": {{ "type": "Record", "attributes": {{ "p": {attribute} }} }}
                    }},
                    "Resource": {{ "memberOfTypes": [] }}
                }},
                "actions": {{
                    "View": {{
                        "appliesTo": {{ "principalTypes": ["User"], "resourceTypes": ["Resource"] }}
                    }}
                }}
            }}
        }}"#,
        empty_common.join(", "),
        common.join(", "),
    )
}

/// A schema whose deepest type, the shape of `App::User`, is `depth` levels
/// deep through a chain of common types in `App`.
fn chained(depth: usize) -> String {
    let (common, head) = chain("T", depth - 1);
    schema(&common, &head, &[])
}

/// `work` on a thread of its own with a stack of [`STACK_BYTES`].
fn on_a_small_stack<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new()
        .stack_size(STACK_BYTES)
        .spawn(work)
        .expect("a thread starts")
        .join()
        .expect("the work does not panic")
}

/// Loads [`POLICY`] with `schema_json`, decides one request with it and
/// drops it, all on a small stack.
fn load_and_decide(schema_json: String) -> Result<AuthzDecision, AuthzError> {
    on_a_small_stack(move || {
        PolicyStore::from_text(POLICY, &schema_json).map(|store| {
            store.is_authorized(
                &Entities::empty(),
                r#"App::User::"alice""#.parse().expect("a uid"),
                r#"App::Action::"View""#.parse().expect("a uid"),
                r#"App::Resource::"doc1""#.parse().expect("a uid"),
                Context::empty(),
            )
        })
    })
}

/// The message of a refusal to read the schema.
fn refusal(outcome: Result<AuthzDecision, AuthzError>) -> String {
    match outcome {
        Err(AuthzError::SchemaParse(message)) => message,
        other => panic!("{other:.300?}"),
    }
}

#[test]
fn a_schema_at_the_limit_loads_and_decides() {
    assert_eq!(
        load_and_decide(chained(LIMIT)).expect("loads"),
        AuthzDecision::Allow
    );
}

#[test]
fn a_schema_one_level_past_the_limit_is_refused() {
    let message = refusal(load_and_decide(chained(LIMIT + 1)));
    assert!(message.contains("the shape of `App::User`"), "{message}");
    assert!(message.contains(&format!("{LIMIT} levels")), "{message}");
}

#[test]
fn a_schema_nested_far_past_the_limit_is_refused_without_exhausting_the_stack() {
    let message = refusal(load_and_decide(chained(FAR_PAST)));
    assert!(message.contains(&format!("{LIMIT} levels")), "{message}");
}

/// A reference without a namespace that `App` does not define resolves to
/// the empty namespace's type, and counts that type's depth: `Step` fits
/// the limit alone and takes the shape of `App::User` one level past it.
#[test]
fn a_reference_into_the_empty_namespace_counts_the_type_it_names() {
    let in_empty_namespace = |depth: usize| {
        let (mut common, head) = chain("S", depth - 1);
        common.push(format!(
            r#""Step": {{"type": "Record", "attributes": {{"a": {head}}}}}"#
        ));
        common
    };
    let reference = r#"{"type": "Step"}"#;

    let past = schema(&[], reference, &in_empty_namespace(LIMIT - 1));
    let message = refusal(load_and_decide(past));
    assert!(message.contains("the shape of `App::User`"), "{message}");

    let at = schema(&[], reference, &in_empty_namespace(LIMIT - 2));
    assert_eq!(load_and_decide(at).expect("loads"), AuthzDecision::Allow);
}

/// A type written out in full is held to its JSON's own nesting limit, which
/// stays under the depth limit, so the depth limit refuses none of them.
#[test]
fn a_type_written_out_as_deep_as_the_json_allows_loads() {
    let sets = 119;
    let attribute = format!(
        r#"{}{{"type": "Boolean"}}{}"#,
        r#"{"type": "Set", "element": "#.repeat(sets),
        "}".repeat(sets)
    );
    let decided = load_and_decide(schema(&[], &attribute, &[]));
    assert_eq!(decided.expect("loads"), AuthzDecision::Allow);
}

/// A cycle of common types is Cedar's to refuse, and the depth walk ends.
#[test]
fn a_cycle_of_common_types_is_refused_by_cedar() {
    let common = [
        r#""A": {"type": "Record", "attributes": {"b": {"type": "B"}}}"#.to_string(),
        r#""B": {"type": "Record", "attributes": {"a": {"type": "A"}}}"#.to_string(),
    ];
    let message = refusal(load_and_decide(schema(&common, r#"{"type": "A"}"#, &[])));
    assert!(!message.contains("levels"), "{message}");
}

/// Builds no entities, and fits any schema.
struct NoEntities;

impl AuthzEntityProvider for NoEntities {
    type ResourceId = String;

    async fn entities_for(
        &self,
        _: &EntityUid,
        _: &String,
        _: &EntityUid,
    ) -> Result<Entities, ProviderError> {
        Ok(Entities::empty())
    }

    async fn entities_for_tenant(
        &self,
        _: &EntityUid,
        _: Option<&str>,
        _: &String,
        _: &EntityUid,
    ) -> Result<Entities, ProviderError> {
        Ok(Entities::empty())
    }

    fn resource_uid(&self, id: &String) -> Result<EntityUid, AuthzError> {
        make_entity_uid("App", "Resource", id)
    }

    fn validate_schema(&self, _: &Schema) -> Result<(), AuthzError> {
        Ok(())
    }
}

#[test]
fn a_reload_with_a_schema_nested_too_deep_is_refused_and_the_set_in_force_holds() {
    on_a_small_stack(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime")
            .block_on(async {
                let evaluator =
                    Arc::new(PolicyStore::from_text(POLICY, &chained(2)).expect("policy"));
                let store = Arc::new(
                    AuthzStore::try_new(evaluator, Arc::new(NoEntities), "App").expect("store"),
                );
                let before = store.policy_digest();

                for depth in [LIMIT + 1, FAR_PAST] {
                    let refused = store.reload_policies(POLICY, &chained(depth)).await;
                    assert!(
                        matches!(refused, Err(AuthzError::SchemaParse(_))),
                        "{depth}: {refused:.300?}"
                    );
                }

                let viewer = store.for_user_id("alice").expect("session");
                assert_eq!(
                    viewer.is_permitted("View", &"doc1".to_string()).await,
                    Ok(true),
                    "the set in force still decides"
                );
                assert_eq!(store.policy_digest(), before);
            });
    });
}

/// Each set of a chain of common types counts a level of its own beside the
/// reference to it: `S{i}` is `2 * i + 1` levels deep, and the shape that
/// names it two more.
#[test]
fn each_set_in_a_chain_of_common_types_counts_a_level() {
    let sets = |links: usize| -> Vec<String> {
        (0..links)
            .map(|i| {
                let element = match i.checked_sub(1) {
                    Some(before) => format!(r#"{{"type": "S{before:03}"}}"#),
                    None => r#"{"type": "Boolean"}"#.to_string(),
                };
                format!(r#""S{i:03}": {{"type": "Set", "element": {element}}}"#)
            })
            .collect()
    };
    let naming = |last: usize| {
        schema(
            &sets(last + 1),
            &format!(r#"{{"type": "S{last:03}"}}"#),
            &[],
        )
    };
    let last_that_fits = LIMIT / 2 - 2;
    assert_eq!(
        load_and_decide(naming(last_that_fits)).expect("loads"),
        AuthzDecision::Allow
    );
    let message = refusal(load_and_decide(naming(last_that_fits + 1)));
    assert!(message.contains("the shape of `App::User`"), "{message}");
}

/// A name with a namespace stands for itself: `Other::Step` written in `App`
/// is the type of `Other`, and its depth is the one counted, although
/// `App::Other` holds a shallow type of that name.
#[test]
fn a_reference_with_a_namespace_counts_the_type_it_names() {
    let (mut common, head) = chain("S", LIMIT - 2);
    common.push(format!(
        r#""Step": {{"type": "Record", "attributes": {{"a": {head}}}}}"#
    ));
    let schema_json = format!(
        r#"{{
            "Other": {{ "commonTypes": {{ {} }}, "entityTypes": {{}}, "actions": {{}} }},
            "App::Other": {{
                "commonTypes": {{ "Step": {{ "type": "Record", "attributes": {{}} }} }},
                "entityTypes": {{}}, "actions": {{}}
            }},
            "App": {{
                "entityTypes": {{
                    "User": {{ "memberOfTypes": [], "shape": {{ "type": "Record",
                        "attributes": {{ "p": {{ "type": "Other::Step" }} }} }} }},
                    "Resource": {{ "memberOfTypes": [] }}
                }},
                "actions": {{ "View": {{ "appliesTo": {{
                    "principalTypes": ["User"], "resourceTypes": ["Resource"] }} }} }}
            }}
        }}"#,
        common.join(", "),
    );
    let message = refusal(load_and_decide(schema_json));
    assert!(message.contains("the shape of `App::User`"), "{message}");
}

/// A reference that may name an entity type or a common one is followed to
/// the common type it resolves to, in the empty namespace too.
#[test]
fn a_reference_that_may_name_an_entity_counts_the_common_type_it_resolves_to() {
    let step = |depth: usize| {
        let (mut common, head) = chain("S", depth - 1);
        common.push(format!(
            r#""Step": {{"type": "Record", "attributes": {{"a": {head}}}}}"#
        ));
        common
    };
    let reference = r#"{"type": "EntityOrCommon", "name": "Step"}"#;
    let past = schema(&[], reference, &step(LIMIT - 1));
    let message = refusal(load_and_decide(past));
    assert!(message.contains("the shape of `App::User`"), "{message}");
    let at = schema(&[], reference, &step(LIMIT - 2));
    assert_eq!(load_and_decide(at).expect("loads"), AuthzDecision::Allow);
}

/// The limit is the same for a chain read from its outermost type inwards,
/// before any type it names has been measured.
#[test]
fn a_chain_read_from_its_outermost_type_is_held_to_the_same_limit() {
    let outermost_first = |innermost: &str| -> Vec<String> {
        let last = LIMIT / 2;
        (0..=last)
            .map(|i| {
                if i == last {
                    return format!(r#""T{i:03}": {innermost}"#);
                }
                let next = i + 1;
                format!(
                    r#""T{i:03}": {{"type": "Record", "attributes": {{"a": {{"type": "T{next:03}"}}}}}}"#
                )
            })
            .collect()
    };
    let boolean = r#"{"type": "Boolean"}"#;
    let set = r#"{"type": "Set", "element": {"type": "Boolean"}}"#;
    let at = schema(&outermost_first(boolean), boolean, &[]);
    assert_eq!(load_and_decide(at).expect("loads"), AuthzDecision::Allow);
    let past = schema(&outermost_first(set), boolean, &[]);
    let message = refusal(load_and_decide(past));
    assert!(message.contains("the common type `App::T000`"), "{message}");
}
