#![cfg(all(feature = "testing", feature = "authz"))]
//! A session without a request context is never decided against policies
//! that read `context`.
//!
//! On an empty context a `forbid` that guards an optional attribute with
//! `context has ..` stops applying, and the `permit` beside it allows. So
//! the builders of `AuthzStore` that take no context answer an error when
//! the policies in force read `context`, the builders that take one are the
//! way through, and a session begun before a reload brought the read in is
//! not decided by the reloaded set.

use axess_core::authz::{
    AuthzEntityProvider, AuthzError, AuthzRefusal, AuthzStore, AuthzUndecided, NoContext,
    PolicyStore, ProviderError, StandardRequestContext,
};
use axess_core::testing::mock_policy::{MockEntityProvider, MockPolicyEvaluator};
use axess_testing::mock_tracing::TracingCapture;
use cedar_policy::{Entities, EntityUid, Schema};
use std::sync::Arc;

const SCHEMA: &str = r#"{
    "App": {
        "entityTypes": {
            "User": { "shape": { "type": "Record", "attributes": {} } },
            "Resource": { "shape": { "type": "Record", "attributes": {} } }
        },
        "actions": {
            "View": {
                "appliesTo": {
                    "principalTypes": ["User"],
                    "resourceTypes": ["Resource"],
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

/// A permit beside a forbid that guards an optional attribute: the pair an
/// empty context allows.
const GUARDED: &str = r#"
    permit (principal, action, resource);
    forbid (principal, action, resource)
        when { context has mfa_verified && !context.mfa_verified };
"#;

const NO_CONTEXT_READ: &str = "permit (principal, action, resource);";

fn store(policy: &str) -> Arc<AuthzStore<MockEntityProvider>> {
    Arc::new(
        AuthzStore::try_new(
            Arc::new(PolicyStore::from_text(policy, SCHEMA).expect("the policy is valid")),
            Arc::new(MockEntityProvider::new("App")),
            "App",
        )
        .expect("the mock provider fits every schema"),
    )
}

fn doc() -> String {
    "doc-1".to_string()
}

fn mfa(verified: bool) -> StandardRequestContext {
    StandardRequestContext::new(verified, None)
}

#[test]
fn a_session_without_a_context_is_refused_when_the_policies_read_context() {
    let refused = store(GUARDED).for_user_id("alice");
    assert!(
        matches!(refused, Err(AuthzError::ContextRequired)),
        "the guarded pair must not be decided on an empty context: {:?}",
        refused.err()
    );
}

#[test]
fn the_refusal_names_the_forms_that_take_a_context() {
    let text = store(GUARDED)
        .for_user_id("alice")
        .err()
        .expect("refused")
        .to_string();
    for needle in [
        "the policies read `context`",
        "for_user_id_with_context",
        "for_user_in_tenant_with_context",
        "for_session",
    ] {
        assert!(text.contains(needle), "{needle:?} not in {text:?}");
    }
    assert!(!text.contains('\n') && !text.contains("  "), "{text:?}");
}

#[test]
fn a_tenant_session_without_a_context_is_refused_when_the_policies_read_context() {
    let refused = store(GUARDED).for_user_in_tenant("alice", "t1");
    assert!(matches!(refused, Err(AuthzError::ContextRequired)));
}

/// Naming `NoContext` to a builder that takes a context supplies none: it
/// is the same call as the builder without one.
#[test]
fn no_context_handed_to_a_with_context_form_is_refused_as_well() {
    let guarded = store(GUARDED);
    assert!(matches!(
        guarded.for_user_id_with_context("alice", NoContext),
        Err(AuthzError::ContextRequired)
    ));
    assert!(matches!(
        guarded.for_user_id_with_context("alice", Arc::new(NoContext)),
        Err(AuthzError::ContextRequired)
    ));
    assert!(matches!(
        guarded.for_user_in_tenant_with_context("alice", "t1", NoContext),
        Err(AuthzError::ContextRequired)
    ));
}

#[tokio::test]
async fn the_with_context_form_is_decided_on_the_context() {
    let guarded = store(GUARDED);

    let without_mfa = guarded
        .for_user_id_with_context("alice", mfa(false))
        .expect("a context is supplied");
    assert_eq!(
        without_mfa.require("View", &doc()).await,
        Err(AuthzRefusal::Denied)
    );

    let with_mfa = guarded
        .for_user_id_with_context("alice", mfa(true))
        .expect("a context is supplied");
    assert_eq!(with_mfa.require("View", &doc()).await, Ok(()));
}

#[tokio::test]
async fn the_tenant_form_with_a_context_is_decided_on_the_context() {
    let guarded = store(GUARDED);

    let without_mfa = guarded
        .for_user_in_tenant_with_context("alice", "t1", mfa(false))
        .expect("a context is supplied");
    assert_eq!(
        without_mfa.require("View", &doc()).await,
        Err(AuthzRefusal::Denied)
    );

    let with_mfa = guarded
        .for_user_in_tenant_with_context("alice", "t1", mfa(true))
        .expect("a context is supplied");
    assert_eq!(with_mfa.require("View", &doc()).await, Ok(()));
}

#[tokio::test]
async fn a_store_that_never_reads_context_still_takes_the_forms_without_one() {
    let plain = store(NO_CONTEXT_READ);

    let session = plain.for_user_id("alice").expect("nothing reads `context`");
    assert_eq!(session.require("View", &doc()).await, Ok(()));

    let in_tenant = plain
        .for_user_in_tenant("alice", "t1")
        .expect("nothing reads `context`");
    assert_eq!(in_tenant.require("View", &doc()).await, Ok(()));

    let named = plain
        .for_user_id_with_context("alice", NoContext)
        .expect("nothing reads `context`");
    assert_eq!(named.is_permitted("View", &doc()).await, Ok(true));
}

/// The mock evaluator decides on the action and the resource alone, and
/// says so, so tests written against it keep the form without a context.
#[tokio::test]
async fn the_mock_evaluator_reads_no_context() {
    let store = Arc::new(
        AuthzStore::try_new(
            Arc::new(MockPolicyEvaluator::new().permit_ns("App", "View", "Resource", "doc-1")),
            Arc::new(MockEntityProvider::new("App")),
            "App",
        )
        .expect("the mock evaluator has no schema"),
    );
    let session = store
        .for_user_id("alice")
        .expect("the mock reads no context");
    assert_eq!(session.require("View", &doc()).await, Ok(()));
}

/// The reload: a store whose policies read nothing is reloaded to the
/// guarded pair. A session begun before the reload and still held is not
/// decided by the reloaded set, and nothing is let through, with a decision
/// event that says why; a session begun
/// after it is refused where it is begun; and a session with a context is
/// decided. A reload that takes the read out again restores all of it.
#[tokio::test]
async fn a_reload_that_begins_to_read_context_leaves_a_session_without_one_undecided() {
    let store = store(NO_CONTEXT_READ);
    let held = store.for_user_id("alice").expect("nothing reads `context`");
    assert_eq!(held.require("View", &doc()).await, Ok(()));

    store
        .reload_policies(GUARDED, SCHEMA)
        .await
        .expect("the reload is valid");

    let capture = TracingCapture::install();
    assert_eq!(
        held.require("View", &doc()).await,
        Err(AuthzRefusal::Undecided(AuthzUndecided::Context)),
        "an empty context would allow this request; the reloaded set must not decide on it"
    );
    assert_eq!(
        held.is_permitted("View", &doc()).await,
        Err(AuthzUndecided::Context)
    );
    let events = capture.events();
    assert!(
        events.iter().any(|e| e.target == "axess::authz::decision"
            && e.message.contains("decision=undecided")
            && e.message.contains("reason=context_required")),
        "the check is in the decision trail: {events:?}"
    );
    assert!(
        events.iter().any(|e| e.level == tracing::Level::ERROR
            && e.message.contains(
                "the policies in force read `context` and this session was begun without one"
            )),
        "what is missing is logged as an error: {events:?}"
    );
    drop(capture);

    assert!(matches!(
        store.for_user_id("alice"),
        Err(AuthzError::ContextRequired)
    ));
    let with_mfa = store
        .for_user_id_with_context("alice", mfa(true))
        .expect("a context is supplied");
    assert_eq!(with_mfa.require("View", &doc()).await, Ok(()));

    store
        .reload_policies(NO_CONTEXT_READ, SCHEMA)
        .await
        .expect("the reload is valid");
    assert_eq!(held.require("View", &doc()).await, Ok(()));
    assert!(store.for_user_id("alice").is_ok());
}

/// Denies the record `missing`, which does not exist, and answers every other
/// one with the empty set.
struct Records(MockEntityProvider);

impl AuthzEntityProvider for Records {
    type ResourceId = String;

    async fn entities_for(
        &self,
        principal: &EntityUid,
        record: &String,
        action: &EntityUid,
    ) -> Result<Entities, ProviderError> {
        if record == "missing" {
            return Err(ProviderError::deny("no such record"));
        }
        self.0.entities_for(principal, record, action).await
    }

    async fn entities_for_tenant(
        &self,
        principal: &EntityUid,
        _: Option<&str>,
        record: &String,
        action: &EntityUid,
    ) -> Result<Entities, ProviderError> {
        self.entities_for(principal, record, action).await
    }

    fn resource_uid(&self, id: &String) -> Result<EntityUid, AuthzError> {
        self.0.resource_uid(id)
    }

    fn validate_schema(&self, schema: &Schema) -> Result<(), AuthzError> {
        self.0.validate_schema(schema)
    }
}

/// A record that does not exist and one that does get one answer from a
/// session held across the reload that brings the read of `context` in: the
/// check is undecided for both, and neither answer tells which exists.
#[tokio::test]
async fn a_held_session_does_not_tell_a_missing_record_from_another() {
    let evaluator = Arc::new(PolicyStore::from_text(NO_CONTEXT_READ, SCHEMA).unwrap());
    let provider = Arc::new(Records(MockEntityProvider::new("App")));
    let store = Arc::new(AuthzStore::try_new(evaluator, provider, "App").unwrap());
    let held = store.for_user_id("alice").expect("nothing reads `context`");
    let missing = "missing".to_string();
    assert_eq!(
        held.require("View", &missing).await,
        Err(AuthzRefusal::Denied)
    );

    store.reload_policies(GUARDED, SCHEMA).await.unwrap();

    let undecided = AuthzRefusal::Undecided(AuthzUndecided::Context);
    for record in [&missing, &doc()] {
        assert_eq!(
            held.require("View", record).await,
            Err(undecided.clone()),
            "{record}"
        );
    }
}

/// A context behind an `Arc` stands for what the context it holds stands
/// for: handed to a form that takes a context it supplies one, and the
/// policies that read `context` decide on it.
#[tokio::test]
async fn a_context_behind_an_arc_is_supplied_and_decided_on() {
    let guarded = store(GUARDED);
    let without_mfa = guarded
        .for_user_id_with_context("alice", Arc::new(mfa(false)))
        .expect("a context is supplied");
    assert_eq!(
        without_mfa.require("View", &doc()).await,
        Err(AuthzRefusal::Denied)
    );
    let with_mfa = guarded
        .for_user_id_with_context("alice", Arc::new(mfa(true)))
        .expect("a context is supplied");
    assert_eq!(with_mfa.require("View", &doc()).await, Ok(()));
}

/// The address of the standard context is a string, and strict validation
/// refuses `ip()` on anything but a literal: a set that reads it so does not
/// load, where one that matches the text does.
#[test]
fn a_set_that_calls_ip_on_the_standard_address_does_not_load() {
    let schema = SCHEMA.replace(
        r#""mfa_verified": { "type": "Boolean", "required": false }"#,
        r#""ip_address": { "type": "String", "required": false }"#,
    );
    let load = |condition: &str| {
        let policy = format!(
            "permit (principal, action, resource)
                when {{ context has ip_address && {condition} }};"
        );
        PolicyStore::from_text(&policy, &schema).map(|_| ())
    };
    let range = load(r#"ip(context.ip_address).isInRange(ip("192.0.2.0/24"))"#);
    assert!(
        matches!(range, Err(AuthzError::PolicyValidation(_))),
        "{range:?}"
    );
    load(r#"context.ip_address like "192.0.2.*""#).expect("the text can be matched");
}
