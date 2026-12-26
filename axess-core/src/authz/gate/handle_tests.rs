//! The gates handle refuses, where it is built, a policy store it could not
//! decide with, holds the store against a reload that would bring a read
//! of `context` in for as long as it lives, and hands back the parts it was
//! given.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use cedar_policy::{Context, Entities, Entity, EntityUid, RestrictedExpression};

use super::AuthzGates;
use crate::authn::SessionValidator;
use crate::authn::service::AuthnService;
use crate::authz::{
    AuthzError, AuthzStore, PolicyStore, ProviderError, RequestContextProvider,
    RequestEntityProvider,
};
use crate::session::ReadOnlySession;
use crate::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use crate::testing::mock_policy::MockEntityProvider;

const SCHEMA: &str = r#"{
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

const NO_CONTEXT: &str = "permit (principal, action, resource);";

/// The guard an empty context turns into nothing: the reason a provider is
/// required.
const READS_CONTEXT: &str = r#"
    permit (principal, action, resource);
    forbid (principal, action, resource)
        when { context has mfa_verified && !context.mfa_verified };
"#;

/// A read that lives in a template only, with no policy linked to it.
const TEMPLATE_READS_CONTEXT: &str = r#"
    permit (principal, action, resource);
    forbid (principal == ?principal, action, resource)
        when { context has mfa_verified && !context.mfa_verified };
"#;

fn store(policy: &str) -> Arc<PolicyStore> {
    Arc::new(PolicyStore::from_text(policy, SCHEMA).expect("the policy is valid"))
}

struct NoEntities;

impl RequestEntityProvider for NoEntities {
    fn entities_for<'a>(
        &'a self,
        _: &'a ReadOnlySession,
        principal: &'a EntityUid,
        resource: &'a EntityUid,
        _: &'a EntityUid,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Entities, ProviderError>> + Send + 'a>,
    > {
        let (principal, resource) = (principal.clone(), resource.clone());
        Box::pin(async move {
            let build =
                |e: Result<Entity, _>| e.map_err(|e| ProviderError::undecided(format!("{e:?}")));
            Entities::from_entities(
                [
                    build(Entity::new(principal, HashMap::new(), HashSet::new()))?,
                    build(Entity::new(resource, HashMap::new(), HashSet::new()))?,
                ],
                None,
            )
            .map_err(|e| ProviderError::undecided(format!("{e:?}")))
        })
    }
}

struct Mfa(bool);

impl RequestContextProvider for Mfa {
    fn context_for<'a>(
        &'a self,
        _: &'a crate::authz::ContextRequest<'_>,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Context, ProviderError>> + Send + 'a>,
    > {
        let mfa = self.0;
        Box::pin(async move {
            Context::from_pairs([(
                "mfa_verified".to_string(),
                RestrictedExpression::new_bool(mfa),
            )])
            .map_err(|e| ProviderError::undecided(format!("{e:?}")))
        })
    }
}

fn entities() -> Arc<dyn RequestEntityProvider> {
    Arc::new(NoEntities)
}

fn validator() -> SessionValidator {
    AuthnService::builder(MockIdentityStore::new(), MockFactorStore::new())
        .build()
        .session_validator()
}

fn gates(
    policies: Arc<PolicyStore>,
    context: Option<Arc<dyn RequestContextProvider>>,
) -> Result<AuthzGates, AuthzError> {
    AuthzGates::new(policies, entities(), context, validator(), "App")
}

fn mfa() -> Option<Arc<dyn RequestContextProvider>> {
    Some(Arc::new(Mfa(true)))
}

fn authz_store(policies: &Arc<PolicyStore>) -> AuthzStore<MockEntityProvider> {
    AuthzStore::try_new(
        policies.clone(),
        Arc::new(MockEntityProvider::new("App")),
        "App",
    )
    .expect("the mock provider fits every schema")
}

#[test]
fn a_store_that_reads_context_is_refused_without_a_provider() {
    let refused = gates(store(READS_CONTEXT), None)
        .expect_err("a store that reads `context` needs a provider");
    assert!(
        matches!(refused, AuthzError::ContextProviderRequired),
        "{refused:?}"
    );
}

#[test]
fn the_refusal_says_what_to_pass() {
    let text = gates(store(READS_CONTEXT), None)
        .expect_err("refused")
        .to_string();
    for needle in [
        "the policies read `context`",
        "Some(Arc<dyn RequestContextProvider>)",
        "third argument of AuthzGates::new",
    ] {
        assert!(text.contains(needle), "{needle:?} not in {text:?}");
    }
    // One line: the text is read in a startup log.
    assert!(!text.contains('\n'), "{text:?}");
    assert!(!text.contains("  "), "{text:?}");
}

#[test]
fn a_template_that_reads_context_is_refused_without_a_provider() {
    let refused = gates(store(TEMPLATE_READS_CONTEXT), None);
    assert!(matches!(refused, Err(AuthzError::ContextProviderRequired)));
}

#[test]
fn a_store_that_never_reads_context_builds_without_a_provider() {
    gates(store(NO_CONTEXT), None).expect("a store that never reads `context` needs no provider");
}

#[test]
fn a_store_that_reads_context_builds_with_a_provider() {
    gates(store(READS_CONTEXT), mfa()).expect("the provider is there");
}

#[test]
fn a_provider_is_kept_for_a_store_that_does_not_read_context_yet() {
    // A reload may bring the read in; the provider given up front is then
    // already there.
    let handle = gates(store(NO_CONTEXT), mfa()).expect("a provider is never refused");
    assert!(handle.inner.context.is_some());
}

#[test]
fn the_handle_holds_the_parts_it_was_given() {
    let policies = store(NO_CONTEXT);
    let provider = entities();
    let context: Arc<dyn RequestContextProvider> = Arc::new(Mfa(true));
    let handle = AuthzGates::new(
        policies.clone(),
        provider.clone(),
        Some(context.clone()),
        validator(),
        "App",
    )
    .expect("built");
    assert!(Arc::ptr_eq(handle.store(), &policies));
    assert!(Arc::ptr_eq(&handle.inner.entities, &provider));
    assert!(Arc::ptr_eq(
        handle.inner.context.as_ref().expect("given"),
        &context
    ));
    assert_eq!(&*handle.inner.namespace, "App");
    // A clone is the same handle, not a copy of its parts.
    let clone = handle.clone();
    assert!(Arc::ptr_eq(&clone.inner, &handle.inner));
}

/// A handle derived for another namespace holds the same store, providers
/// and validator, and the gates built from it name the principal, the
/// action and the resource type in that namespace.
#[test]
fn a_derived_handle_keeps_the_parts_and_names_its_gates_in_its_namespace() {
    let policies = store(NO_CONTEXT);
    let handle = gates(policies.clone(), mfa()).expect("built");
    let derived = handle.in_namespace("Other::Sub").expect("a Cedar name");

    assert!(Arc::ptr_eq(derived.store(), &policies));
    assert!(Arc::ptr_eq(&derived.inner.entities, &handle.inner.entities));
    assert!(Arc::ptr_eq(
        derived.inner.context.as_ref().expect("kept"),
        handle.inner.context.as_ref().expect("given")
    ));
    assert_eq!(&*derived.inner.namespace, "Other::Sub");
    let spec = derived.spec("View", super::ResourceTemplate::<false>::checked("Doc:d-1"));
    assert_eq!(spec.principal_type.to_string(), "Other::Sub::User");
    assert_eq!(spec.action.to_string(), r#"Other::Sub::Action::"View""#);
    let super::SpecResource::Literal(resource) = &spec.resource else {
        panic!("a literal id is built once, with the gate");
    };
    assert_eq!(resource.to_string(), r#"Other::Sub::Doc::"d-1""#);
}

/// A handle without a context provider holds its store for as long as it
/// lives: a reload to a set that reads `context` is refused with the error
/// `new` gives, the set in force stays, and the `AuthzStore`'s own slot
/// keeps the evaluator it had, so the gate and the store never decide with
/// different sets. Once the handle is gone the same set is taken.
#[tokio::test]
async fn a_reload_that_begins_to_read_context_is_refused_while_the_handle_lives() {
    let policies = store(NO_CONTEXT);
    let handle = gates(policies.clone(), None).expect("no read yet");
    let authz = authz_store(&policies);
    let slot = authz.evaluator.load_full();

    let refused = authz.reload_policies(READS_CONTEXT, SCHEMA).await;

    assert!(
        matches!(refused, Err(AuthzError::ContextProviderRequired)),
        "{:?}",
        refused.map(|reloaded| reloaded.digest)
    );
    assert!(!handle.store().mentions_context());
    assert_eq!(policies.digest(), policies.original_digest());
    assert!(
        Arc::ptr_eq(&authz.evaluator.load_full(), &slot),
        "a refused reload does not replace the store's slot"
    );

    drop(handle);
    authz
        .reload_policies(READS_CONTEXT, SCHEMA)
        .await
        .expect("no handle without a provider holds the store now");
    assert!(policies.mentions_context());
}

/// A clone is the same handle, and a gate holds the handle it was built
/// from: the store stays held until the last of them is dropped.
#[tokio::test]
async fn the_store_stays_held_until_the_last_clone_and_gate_drop() {
    let policies = store(NO_CONTEXT);
    let handle = gates(policies.clone(), None).expect("no read yet");
    let clone = handle.clone();
    let gate = crate::require_authz!(handle, "View", "Doc:d1");
    drop(handle);
    let authz = authz_store(&policies);

    let refused = authz.reload_policies(READS_CONTEXT, SCHEMA).await;
    assert!(
        refused.is_err(),
        "the clone and the gate still hold the store"
    );

    drop(clone);
    let refused = authz.reload_policies(READS_CONTEXT, SCHEMA).await;
    assert!(refused.is_err(), "the gate still holds the store");

    drop(gate);
    authz
        .reload_policies(READS_CONTEXT, SCHEMA)
        .await
        .expect("the last clone and gate are gone");
}

/// A handle with a context provider decides a set that reads `context`
/// with it, so it does not hold the store against such a reload.
#[tokio::test]
async fn a_handle_with_a_provider_does_not_hold_the_store() {
    let policies = store(NO_CONTEXT);
    let handle = gates(policies.clone(), mfa()).expect("built");
    let authz = authz_store(&policies);

    authz
        .reload_policies(READS_CONTEXT, SCHEMA)
        .await
        .expect("the handle has the provider the set needs");
    assert!(handle.store().mentions_context());
}

/// A handle with a context provider holds nothing, so its drop releases
/// nothing: one without a provider over the same store still holds it, and
/// a reload that begins to read `context` is still refused until that one
/// drops.
#[tokio::test]
async fn dropping_a_handle_with_a_provider_keeps_the_hold_of_one_without() {
    let policies = store(NO_CONTEXT);
    let holder = gates(policies.clone(), None).expect("no read yet");
    let provided = gates(policies.clone(), mfa()).expect("built");
    drop(provided);
    let authz = authz_store(&policies);

    let refused = authz.reload_policies(READS_CONTEXT, SCHEMA).await;

    assert!(
        matches!(refused, Err(AuthzError::ContextProviderRequired)),
        "{:?}",
        refused.map(|reloaded| reloaded.digest)
    );
    assert!(!holder.store().mentions_context());

    drop(holder);
    authz
        .reload_policies(READS_CONTEXT, SCHEMA)
        .await
        .expect("no handle without a provider holds the store now");
    assert!(policies.mentions_context());
}

/// A handle that is refused holds nothing: an invalid namespace is refused
/// before the store is held, so a reload is taken afterwards.
#[tokio::test]
async fn a_refused_handle_holds_nothing() {
    let policies = store(NO_CONTEXT);
    let refused = AuthzGates::new(policies.clone(), entities(), None, validator(), "Bad Space");
    assert!(matches!(refused, Err(AuthzError::InvalidNamespace(_))));
    let authz = authz_store(&policies);
    authz
        .reload_policies(READS_CONTEXT, SCHEMA)
        .await
        .expect("no handle holds the store");
}

/// A handle that is refused never held the store, so it releases nothing:
/// with another handle without a provider live, a refused one leaves that
/// hold in place, and a reload that begins to read `context` is still
/// refused.
#[tokio::test]
async fn a_refused_handle_releases_no_hold_of_another() {
    let policies = store(NO_CONTEXT);
    let holder = gates(policies.clone(), None).expect("no read yet");
    for namespace in ["Bad Space", "if"] {
        let refused = AuthzGates::new(policies.clone(), entities(), None, validator(), namespace);
        assert!(matches!(refused, Err(AuthzError::InvalidNamespace(_))));
    }
    assert!(holder.in_namespace("9App").is_err());
    let authz = authz_store(&policies);

    let refused = authz.reload_policies(READS_CONTEXT, SCHEMA).await;

    assert!(
        matches!(refused, Err(AuthzError::ContextProviderRequired)),
        "the holder still holds the store: {:?}",
        refused.map(|reloaded| reloaded.digest)
    );
    drop(holder);
}

#[test]
fn the_debug_form_names_the_namespace_the_digest_and_whether_a_provider_is_there() {
    let policies = store(NO_CONTEXT);
    let handle = gates(policies.clone(), None).expect("built");
    let text = format!("{handle:?}");
    assert!(text.contains(&policies.digest()), "{text}");
    assert!(text.contains("\"App\""), "{text}");
    assert!(text.contains("context_provider: false"), "{text}");
}
