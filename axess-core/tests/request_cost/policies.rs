//! A policy decision over 10, 100 and 1,000 policies.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use axess_core::ReadOnlySession;
use axess_core::authz::{
    AuthzDecision, AuthzGates, PolicyEvaluator, PolicyStore, ProviderError, RequestEntityProvider,
    make_entity_uid,
};
use axess_core::require_authz;
use axess_core::session::store::MemorySessionStore;
use axess_core::stack::prelude::*;
use axum::Router;
use axum::routing::get;
use cedar_policy::{Context, Entities, Entity, EntityUid};

use crate::client::{SENT, runtime};
use crate::count::{Cost, RUNS, cost_of};
use crate::world::World;

/// How the policies of a set share the actions.
#[derive(Clone, Copy)]
enum Shape {
    /// Ten policies name each action, as a set of many operations has it.
    TenPerAction,
    /// Every policy names the one action asked for.
    OneAction,
}

/// `count` policies, of which one permits the action asked for.
fn store(count: usize, shape: Shape) -> PolicyStore {
    let actions = match shape {
        Shape::TenPerAction => count / 10,
        Shape::OneAction => 1,
    };
    let mut policies = String::new();
    for n in 0..count {
        let action = n % actions;
        let doc = if n == 0 {
            "global".to_owned()
        } else {
            format!("d{n}")
        };
        writeln!(
            policies,
            r#"permit (principal, action == App::Action::"A{action}", resource == App::Doc::"{doc}");"#
        )
        .expect("a string takes text");
    }
    let actions: Vec<String> = (0..actions)
        .map(|n| {
            format!(
                r#""A{n}": {{ "appliesTo": {{ "principalTypes": ["User"], "resourceTypes": ["Doc"] }} }}"#
            )
        })
        .collect();
    let schema = format!(
        r#"{{"App": {{
            "entityTypes": {{ "User": {{}}, "Doc": {{}} }},
            "actions": {{ {} }}
        }}}}"#,
        actions.join(",")
    );
    PolicyStore::from_text(&policies, &schema).expect("the policies parse")
}

fn entity(uid: &EntityUid) -> Entity {
    Entity::new(uid.clone(), HashMap::new(), HashSet::new()).expect("an entity of no attributes")
}

fn entities(principal: &EntityUid, resource: &EntityUid) -> Entities {
    Entities::from_entities([entity(principal), entity(resource)], None).expect("two entities")
}

fn decision(count: usize, shape: Shape) -> Cost {
    let store = store(count, shape);
    let uid = |kind, id| make_entity_uid("App", kind, id).expect("a name");
    let (principal, resource) = (uid("User", "alice"), uid("Doc", "global"));
    let entities = entities(&principal, &resource);
    let action = uid("Action", "A0");
    let once = || {
        let (store, entities) = (&store, &entities);
        let (principal, action, resource) = (principal.clone(), action.clone(), resource.clone());
        async move {
            let decision =
                store.is_authorized(entities, principal, action, resource, Context::empty());
            assert_eq!(decision, AuthzDecision::Allow);
        }
    };
    let runtime = runtime();
    runtime.block_on(once());
    cost_of(
        &runtime,
        std::iter::repeat_with(once).take(RUNS as usize).collect(),
    )
}

#[test]
fn a_decision_over_10_policies() {
    decision(10, Shape::TenPerAction).at_most("a decision, 10 policies", 27, 6_100);
}

#[test]
fn a_decision_over_100_policies() {
    decision(100, Shape::TenPerAction).at_most(
        "a decision, 100 policies of 10 actions",
        31,
        10_800,
    );
}

#[test]
fn a_decision_over_1000_policies() {
    decision(1000, Shape::TenPerAction).at_most(
        "a decision, 1,000 policies of 100 actions",
        34,
        50_600,
    );
}

#[test]
fn a_decision_over_1000_policies_of_one_action() {
    decision(1000, Shape::OneAction).at_most(
        "a decision, 1,000 policies of one action",
        33,
        186_500,
    );
}

struct Provider;

impl RequestEntityProvider for Provider {
    fn entities_for<'a>(
        &'a self,
        session: &'a ReadOnlySession,
        principal: &'a EntityUid,
        resource: &'a EntityUid,
        action: &'a EntityUid,
    ) -> Pin<Box<dyn Future<Output = Result<Entities, ProviderError>> + Send + 'a>> {
        // The set names only the two entities it is given.
        let _ = (session, action);
        Box::pin(async move { Ok(entities(principal, resource)) })
    }
}

/// The cost of a signed-in request that a gate decides over `count` policies.
fn gated(count: usize, shape: Shape) -> Cost {
    let world = World::new();
    let gates = AuthzGates::new(
        Arc::new(store(count, shape)),
        Arc::new(Provider),
        None,
        world.validator(),
        "App",
    )
    .expect("the policies read no context");
    let routes = Router::new().route(
        "/doc",
        get(|| async { "ok" }).gate(require_authz!(gates, "A0", "Doc:global")),
    );
    let store = MemorySessionStore::new().with_clock(Arc::new(world.clock.clone()));
    let app = world.session_only(store, routes);
    let client = world.signed_in(&app);
    world.registry.take();
    let cost = client.cost(&world.runtime, &app, "GET", "/doc", &[]);
    assert_eq!(
        world.registry.take(),
        (2 * SENT, 0),
        "the layer and the gate"
    );
    cost
}

#[test]
fn a_request_behind_a_gate_over_10_policies() {
    gated(10, Shape::TenPerAction).at_most("a gated request, 10 policies", 94, 27_800);
}

#[test]
fn a_request_behind_a_gate_over_100_policies() {
    gated(100, Shape::TenPerAction).at_most(
        "a gated request, 100 policies of 10 actions",
        98,
        32_500,
    );
}

#[test]
fn a_request_behind_a_gate_over_1000_policies() {
    gated(1000, Shape::TenPerAction).at_most(
        "a gated request, 1,000 policies of 100 actions",
        101,
        72_300,
    );
}

#[test]
fn a_request_behind_a_gate_over_1000_policies_of_one_action() {
    gated(1000, Shape::OneAction).at_most(
        "a gated request, 1,000 policies of one action",
        100,
        208_200,
    );
}
