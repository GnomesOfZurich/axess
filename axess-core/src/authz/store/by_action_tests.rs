//! The part of a policy set an action is decided by answers as the whole set
//! does: the same decision, for the same reasons, with the same errors.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::str::FromStr;

use cedar_policy::{
    Authorizer, Context, Decision, Entities, Entity, EntityUid, PolicySet, Request,
};
use proptest::prelude::*;

use super::by_action::PoliciesByAction;

mod by_schema;

/// `Read` and `Write` are in `Edit`, `Edit` is in `All`, `Audit` in nothing.
const ACTIONS: [(&str, Option<&str>); 5] = [
    ("Read", Some("Edit")),
    ("Write", Some("Edit")),
    ("Edit", Some("All")),
    ("All", None),
    ("Audit", None),
];

fn action(name: &str) -> EntityUid {
    uid("Action", name)
}

fn uid(kind: &str, id: &str) -> EntityUid {
    EntityUid::from_str(&format!(r#"{kind}::"{id}""#)).expect("a name")
}

fn entity(uid: EntityUid, parents: impl IntoIterator<Item = EntityUid>) -> Entity {
    Entity::new_no_attrs(uid, HashSet::from_iter(parents))
}

fn actions() -> Entities {
    let entities = ACTIONS.map(|(name, group)| entity(action(name), group.map(action)));
    Entities::from_entities(entities, None).expect("the actions have no cycle")
}

/// A scope over the actions, whose type is `kind`; a list in it names at
/// least `fewest` of them.
fn action_scope(kind: &'static str, fewest: usize) -> impl Strategy<Value = String> {
    let names = ACTIONS.map(|(name, _)| name);
    prop_oneof![
        Just("action".to_owned()),
        prop::sample::select(names.to_vec())
            .prop_map(move |name| format!(r#"action == {kind}::"{name}""#)),
        prop::sample::select(names.to_vec())
            .prop_map(move |name| format!(r#"action in {kind}::"{name}""#)),
        prop::sample::subsequence(names.to_vec(), fewest..4).prop_map(move |names| {
            let names: Vec<String> = names
                .iter()
                .map(|name| format!(r#"{kind}::"{name}""#))
                .collect();
            format!("action in [{}]", names.join(", "))
        }),
    ]
}

/// A policy: some permit, some forbid, some fail (`principal.level` is on no
/// entity), and some read the action in their conditions.
fn policy() -> impl Strategy<Value = String> {
    policy_of(
        vec![
            "principal",
            r#"principal == User::"alice""#,
            r#"principal == User::"bob""#,
            r#"principal in Team::"absent""#,
            "principal is User",
        ],
        action_scope("Action", 0),
        vec![
            "",
            "when { principal.level > 1 }",
            r#"when { action in Action::"Edit" }"#,
            r#"unless { Action::"Read" in Action::"All" }"#,
        ],
    )
}

/// A policy of one of the `principals`, an `action` and one of the
/// `conditions`, permitting or forbidding.
fn policy_of(
    principals: Vec<&'static str>,
    action: impl Strategy<Value = String>,
    conditions: Vec<&'static str>,
) -> impl Strategy<Value = String> {
    let effect = prop::sample::select(vec!["permit", "forbid"]);
    let principal = prop::sample::select(principals);
    let condition = prop::sample::select(conditions);
    (effect, principal, action, condition).prop_map(|(effect, principal, action, condition)| {
        format!("{effect} ({principal}, {action}, resource) {condition};")
    })
}

type Answer = (Decision, BTreeSet<String>, BTreeSet<String>);

fn answer(policies: &PolicySet, entities: &Entities, asked: &EntityUid) -> Answer {
    let request = Request::new(
        uid("User", "alice"),
        asked.clone(),
        uid("Doc", "d1"),
        Context::empty(),
        None,
    )
    .expect("a request without a schema");
    answer_to(&request, policies, entities)
}

/// What Cedar answers to `request`: the decision, the policies that made it
/// and the errors.
fn answer_to(request: &Request, policies: &PolicySet, entities: &Entities) -> Answer {
    let response = Authorizer::new().is_authorized(request, policies, entities);
    let diagnostics = response.diagnostics();
    (
        response.decision(),
        diagnostics.reason().map(ToString::to_string).collect(),
        diagnostics.errors().map(ToString::to_string).collect(),
    )
}

proptest! {
    #[test]
    fn an_actions_part_answers_as_the_whole_set(
        policies in prop::collection::vec(policy(), 0..12)
    ) {
        let whole: PolicySet = policies.concat().parse().expect("the policies parse");
        let entities = actions()
            .add_entities([entity(uid("User", "alice"), []), entity(uid("Doc", "d1"), [])], None)
            .expect("two more entities");
        let by_action = PoliciesByAction::new(whole.clone(), &actions());
        for (name, _) in ACTIONS {
            let asked = action(name);
            prop_assert_eq!(
                answer(by_action.of(Some(&asked)), &entities, &asked),
                answer(&whole, &entities, &asked),
                "{}", name
            );
        }
    }
}

fn sizes(text: &str) -> HashMap<&'static str, usize> {
    let whole = text.parse().expect("the policies parse");
    let by_action = PoliciesByAction::new(whole, &actions());
    ACTIONS
        .map(|(name, _)| {
            let part = by_action.of(Some(&action(name)));
            (name, part.policies().count())
        })
        .into()
}

#[test]
fn a_part_holds_the_policies_of_the_action_its_groups_and_of_no_action() {
    let sizes = sizes(
        r#"permit (principal, action == Action::"Read", resource);
           permit (principal, action in Action::"Edit", resource);
           permit (principal, action in [Action::"Audit", Action::"All"], resource);
           forbid (principal, action, resource) when { false };"#,
    );
    assert_eq!(
        sizes,
        HashMap::from([
            ("Read", 4),
            ("Write", 3),
            ("Edit", 3),
            ("All", 2),
            ("Audit", 2)
        ])
    );
}

/// An action the schema does not have, and a request without one, are held
/// to every policy.
#[test]
fn an_unknown_action_is_decided_by_the_whole_set() {
    let whole = r#"permit (principal, action == Action::"Read", resource);"#;
    let by_action = PoliciesByAction::new(whole.parse().expect("a policy"), &actions());
    assert_eq!(by_action.of(Some(&action("Audit"))).policies().count(), 0);
    assert_eq!(by_action.of(Some(&action("Other"))).policies().count(), 1);
    assert_eq!(by_action.of(None).policies().count(), 1);
}

/// The parts hold a bounded number of policies in all, however many actions
/// share the policies that name none.
#[test]
fn the_parts_of_a_store_stay_within_a_multiple_of_the_set() {
    const EACH: usize = 60;
    let name = |n: usize| format!("A{n}");
    let entities = (0..EACH).map(|n| entity(action(&name(n)), []));
    let actions = Entities::from_entities(entities, None).expect("flat actions");
    let text: String = (0..EACH)
        .map(|n| {
            format!(
                r#"permit (principal, action == Action::"{}", resource);
                   forbid (principal, action, resource) when {{ false }};"#,
                name(n)
            )
        })
        .collect();
    let by_action = PoliciesByAction::new(text.parse().expect("the policies parse"), &actions);
    let held: usize = (0..EACH)
        .map(|n| by_action.of(Some(&action(&name(n)))).policies().count())
        .filter(|held| *held < 2 * EACH)
        .sum();
    assert!(held > 0, "some action has its part");
    assert!(held <= 16 * 2 * EACH, "{held} policies are held in parts");
}
