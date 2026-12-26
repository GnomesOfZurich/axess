//! What the authorization chapters name beside the policy store is named by
//! the facade: the entity cache and its invalidation, the target of the
//! decision events, the check of a provider's sample entities, and the two
//! doubles a test of an authorized handler is built on.
#![cfg(all(feature = "authz", feature = "testing"))]

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axess::ReadOnlySession;
use axess::authz::audit::DECISION_TARGET;
use axess::authz::cache::{CacheInvalidator, EntityCache};
use axess::authz::{
    AuthzRefusal, AuthzStore, ProviderError, RequestEntityProvider, make_entity_uid,
    validate_sample_entities,
};
use axess::testing::{MockClock, MockEntityProvider, MockPolicyEvaluator, test_session};
use cedar_policy::{Entities, Entity, EntityUid, Schema};

/// A provider that counts the graphs it is asked for.
struct Counting(Arc<AtomicUsize>);

impl RequestEntityProvider for Counting {
    fn entities_for<'a>(
        &'a self,
        _: &'a ReadOnlySession,
        _: &'a EntityUid,
        _: &'a EntityUid,
        _: &'a EntityUid,
    ) -> Pin<Box<dyn Future<Output = Result<Entities, ProviderError>> + Send + 'a>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(Entities::empty()) })
    }
}

#[tokio::test]
async fn an_entity_cache_is_built_and_invalidated_through_the_facade() {
    let asked = Arc::new(AtomicUsize::new(0));
    let cached = EntityCache::new(Counting(asked.clone()))
        .with_clock(Arc::new(MockClock::at_reference()))
        .with_ttl(Duration::from_secs(60));
    let uid = |kind, id| make_entity_uid("App", kind, id).expect("a uid");
    let (alice, report, view) = (
        uid("User", "alice"),
        uid("Document", "report"),
        uid("Action", "View"),
    );
    let session = test_session();

    for _ in 0..2 {
        let entities = cached.entities_for(&session, &alice, &report, &view).await;
        assert!(entities.is_ok());
    }
    assert_eq!(asked.load(Ordering::SeqCst), 1, "the second is the cache's");

    CacheInvalidator::invalidate_all(&cached)
        .await
        .expect("the cache is in the process");
    assert!(
        cached
            .entities_for(&session, &alice, &report, &view)
            .await
            .is_ok()
    );
    assert_eq!(asked.load(Ordering::SeqCst), 2);
}

#[test]
fn a_provider_checks_its_samples_and_names_the_decision_target() {
    let schema = r#"{ "App": { "entityTypes": { "User": {} }, "actions": {} } }"#;
    let schema = Schema::from_json_str(schema).expect("a schema");
    let sample = |kind| {
        [Entity::with_uid(
            make_entity_uid("App", kind, "a").expect("a uid"),
        )]
    };

    assert!(validate_sample_entities(sample("User"), &schema).is_ok());
    assert!(validate_sample_entities(sample("Usr"), &schema).is_err());

    assert_eq!(DECISION_TARGET, "axess::authz::decision");
}

#[tokio::test]
async fn an_authorized_handler_is_tested_with_the_doubles_of_the_facade() {
    let policies = MockPolicyEvaluator::new().permit_ns("App", "View", "Resource", "main");
    let provider = Arc::new(MockEntityProvider::new("App"));
    let authz = AuthzStore::try_new(Arc::new(policies), provider, "App").expect("a store");
    let alice = Arc::new(authz).for_user_id("alice").expect("a principal");

    let (main, other) = ("main".to_owned(), "other".to_owned());
    assert_eq!(alice.require("View", &main).await, Ok(()));
    assert_eq!(
        alice.require("View", &other).await,
        Err(AuthzRefusal::Denied)
    );
}
