//! A store decides as Cedar does with every policy at once, over the actions
//! of a real schema and for a provider that supplies none of them.

use cedar_policy::{RestrictedExpression, Schema};
use serde_json::json;

use super::super::{AuthzDecision, PolicyEvaluator, PolicyStore};
use super::*;

/// The places in [`ACTIONS`] of an action and of a group it is in.
type InGroup = (usize, usize);

/// `Read` and `Write` in `Edit`, `Edit` in `All`, `Audit` in nothing.
const GROUPS: [InGroup; 3] = [(0, 2), (1, 2), (2, 3)];

const PERMIT_ALL: &str = "permit (principal, action, resource);";

/// A schema of the five actions, each of which can be asked for, and of a
/// user with a number.
fn schema(groups: &[InGroup]) -> String {
    let member_of = |action: usize| -> Vec<serde_json::Value> {
        groups
            .iter()
            .filter(|(member, _)| *member == action)
            .map(|(_, group)| json!({ "id": ACTIONS[*group].0 }))
            .collect()
    };
    let actions: serde_json::Map<String, serde_json::Value> = ACTIONS
        .iter()
        .enumerate()
        .map(|(at, (name, _))| {
            let action = json!({
                "memberOf": member_of(at),
                "appliesTo": { "principalTypes": ["User"], "resourceTypes": ["Doc"] }
            });
            ((*name).to_owned(), action)
        })
        .collect();
    let number = json!({ "type": "Record", "attributes": { "n": { "type": "Long" } } });
    json!({
        "App": {
            "entityTypes": { "User": { "shape": number }, "Doc": {} },
            "actions": actions
        }
    })
    .to_string()
}

/// What a store of `policies` decides for each action.
///
/// Every answer is first held to Cedar's own: Cedar is asked with all the
/// policies and with the entities it builds from the schema, and the part
/// the store decides by must give the same decision, reasons and errors. The
/// store itself must then allow exactly where Cedar does without an error.
fn decided(policies: &str, groups: &[InGroup]) -> HashMap<&'static str, AuthzDecision> {
    let schema_json = schema(groups);
    let store = PolicyStore::from_text(policies, &schema_json).expect("the policies are valid");
    let whole: PolicySet = policies.parse().expect("the policies parse");
    let schema = Schema::from_json_str(&schema_json).expect("the schema parses");
    let (alice, doc) = (uid("App::User", "alice"), uid("App::Doc", "d1"));
    // The largest number there is: adding to it fails.
    let number = HashMap::from([("n".to_owned(), RestrictedExpression::new_long(i64::MAX))]);
    let user = Entity::new(alice.clone(), number, HashSet::new()).expect("a user with a number");
    let supplied = [user, entity(doc.clone(), [])];
    let without_actions = Entities::from_entities(supplied.clone(), None).expect("two entities");
    let with_actions =
        Entities::from_entities(supplied, Some(&schema)).expect("two entities and the actions");
    let Ok(merged) = store.with_action_entities(&without_actions) else {
        panic!("a set without actions takes the schema's");
    };
    ACTIONS
        .map(|(name, _)| {
            let asked = uid("App::Action", name);
            let request = Request::new(
                alice.clone(),
                asked.clone(),
                doc.clone(),
                Context::empty(),
                Some(&schema),
            )
            .expect("a request the schema admits");
            let by_whole = answer_to(&request, &whole, &with_actions);
            let by_part = answer_to(&request, store.policies.of(Some(&asked)), &merged);
            assert_eq!(by_part, by_whole, "{name}, {groups:?}: {policies}");

            let (decision, _, errors) = by_whole;
            let expected = if decision == Decision::Allow && errors.is_empty() {
                AuthzDecision::Allow
            } else {
                AuthzDecision::Deny
            };
            let decided = store.is_authorized(
                &without_actions,
                alice.clone(),
                asked,
                doc.clone(),
                Context::empty(),
            );
            assert_eq!(decided, expected, "{name}, {groups:?}: {policies}");
            (name, decided)
        })
        .into()
}

/// What is decided for `Read` with everything permitted beside `forbid`.
fn read_beside(forbid: &str) -> AuthzDecision {
    decided(&format!("{PERMIT_ALL} {forbid}"), &GROUPS)["Read"]
}

#[test]
fn a_forbid_that_can_name_the_action_denies_it() {
    for scope in [
        r#"action in App::Action::"All""#,
        r#"action in App::Action::"Edit""#,
        r#"action == App::Action::"Read""#,
        r#"action in [App::Action::"Audit", App::Action::"All"]"#,
        "action",
    ] {
        let forbid = format!("forbid (principal, {scope}, resource);");
        assert_eq!(read_beside(&forbid), AuthzDecision::Deny, "{scope}");
    }
}

#[test]
fn a_forbid_of_other_actions_denies_nothing() {
    for scope in [
        r#"action in App::Action::"Audit""#,
        r#"action == App::Action::"Edit""#,
        r#"action in [App::Action::"Write", App::Action::"Audit"]"#,
    ] {
        let forbid = format!("forbid (principal, {scope}, resource);");
        assert_eq!(read_beside(&forbid), AuthzDecision::Allow, "{scope}");
    }
}

/// Cedar skips a `forbid` whose condition fails and allows, with the error;
/// the store denies. A failing `forbid` of another action is not evaluated
/// by either, and denies nothing.
#[test]
fn a_forbid_that_fails_denies_only_the_actions_it_can_name() {
    let failing = |group: &str| {
        format!(
            r#"forbid (principal, action in App::Action::"{group}", resource)
               when {{ principal.n + 1 > 0 }};"#
        )
    };
    assert_eq!(read_beside(&failing("All")), AuthzDecision::Deny);
    assert_eq!(read_beside(&failing("Audit")), AuthzDecision::Allow);
}

/// Any groups without a cycle: an action is only in actions after it.
fn groups() -> impl Strategy<Value = Vec<InGroup>> {
    let pairs: Vec<InGroup> = (0..ACTIONS.len())
        .flat_map(|member| (member + 1..ACTIONS.len()).map(move |group| (member, group)))
        .collect();
    let all = pairs.len();
    prop::sample::subsequence(pairs, 0..=all)
}

/// A policy strict validation admits; `principal.n + 1` fails in evaluation.
fn valid_policy() -> impl Strategy<Value = String> {
    policy_of(
        vec![
            "principal",
            r#"principal == App::User::"alice""#,
            r#"principal == App::User::"bob""#,
            "principal is App::User",
        ],
        action_scope("App::Action", 1),
        vec![
            "",
            "when { principal.n > 0 }",
            "when { principal.n + 1 > 0 }",
            r#"when { action in App::Action::"Edit" }"#,
            r#"unless { App::Action::"Read" in App::Action::"All" }"#,
        ],
    )
}

proptest! {
    // A case loads and validates a store, which costs more than a decision.
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn a_store_decides_as_cedar_does_with_every_policy(
        policies in prop::collection::vec(valid_policy(), 0..8),
        groups in groups(),
    ) {
        decided(&policies.concat(), &groups);
    }
}
