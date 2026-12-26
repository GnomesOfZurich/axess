#![cfg(all(feature = "testing", feature = "authz"))]
//! Live policy reload: a refused reload leaves the previous set in force, an
//! accepted one decides the next request, caches are dropped, and followers
//! converge from their source.

use axess_core::authn::AuthnService;
use axess_core::authz::{
    AuthzDecision, AuthzEntityProvider, AuthzError, AuthzGates, AuthzStore, PolicyEvaluator,
    PolicyStore, ProviderError, RequestEntityProvider,
    cache::CacheInvalidator,
    make_entity_uid,
    reload::{
        InProcessCoordinator, PolicyBundle, PolicySource, ReloadCoordinator, ReloadFuture,
        ReloadHook,
    },
    validate_sample_entities,
};
use axess_core::metrics::{AuthzCacheMetrics, MetricSinks};
use axess_core::session::ReadOnlySession;
use axess_core::testing::mock_policy::MockPolicyEvaluator;
use axess_core::testing::{MockClock, MockFactorStore, MockIdentityStore};
use axess_testing::stall::{Gate, abort_inside};
use cedar_policy::{Context, Entities, Entity, EntityUid, RestrictedExpression, Schema};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::time::Duration;

const SCHEMA: &str = r#"{
    "App": {
        "entityTypes": {
            "User": { "memberOfTypes": [] },
            "Resource": { "memberOfTypes": [] }
        },
        "actions": {
            "View": {
                "appliesTo": {
                    "principalTypes": ["User"],
                    "resourceTypes": ["Resource"]
                }
            }
        }
    }
}"#;

/// The same schema without the `Resource` type.
const SCHEMA_WITHOUT_RESOURCE: &str = r#"{
    "App": {
        "entityTypes": { "User": { "memberOfTypes": [] } },
        "actions": {}
    }
}"#;

fn permit(doc: &str) -> String {
    format!(
        r#"permit(principal == App::User::"alice", action == App::Action::"View", resource == App::Resource::"{doc}");"#
    )
}

/// A provider with no entities of its own; it refuses a schema that lacks
/// the `Resource` type, the way a provider built for the old schema would.
struct Provider;

impl AuthzEntityProvider for Provider {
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

    fn validate_schema(&self, schema: &Schema) -> Result<(), AuthzError> {
        if schema
            .entity_types()
            .any(|t| AsRef::<str>::as_ref(t.basename()) == "Resource")
        {
            Ok(())
        } else {
            Err(AuthzError::SchemaParse(
                "the provider builds Resource entities; the schema declares none".into(),
            ))
        }
    }
}

fn store_with(policy: &str) -> AuthzStore<Provider> {
    let evaluator = Arc::new(PolicyStore::from_text(policy, SCHEMA).expect("policy"));
    AuthzStore::try_new(evaluator, Arc::new(Provider), "App").expect("store")
}

async fn allowed(store: &Arc<AuthzStore<Provider>>, doc: &str) -> bool {
    store
        .for_user_id("alice")
        .expect("session")
        .is_permitted("View", &doc.to_string())
        .await
        .expect("the provider answers")
}

#[derive(Default)]
struct CountingCache {
    dropped: AtomicUsize,
    fail: AtomicBool,
}

#[derive(Debug, thiserror::Error)]
#[error("cache down")]
struct CacheDown;

impl CacheInvalidator for CountingCache {
    type Error = CacheDown;
    async fn invalidate_principal(&self, _: &EntityUid) -> Result<(), CacheDown> {
        Ok(())
    }
    async fn invalidate_tenant(&self, _: &str) -> Result<(), CacheDown> {
        Ok(())
    }
    async fn invalidate_all(&self) -> Result<(), CacheDown> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(CacheDown);
        }
        self.dropped.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

#[derive(Default)]
struct CountingMetrics {
    reloaded: AtomicUsize,
    refused: AtomicUsize,
}

impl AuthzCacheMetrics for CountingMetrics {
    fn authz_policy_reloaded(&self) {
        self.reloaded.fetch_add(1, Ordering::SeqCst);
    }
    fn authz_policy_reload_refused(&self) {
        self.refused.fetch_add(1, Ordering::SeqCst);
    }
}

#[tokio::test]
async fn a_reload_with_text_that_does_not_parse_is_refused_and_the_old_set_holds() {
    let store = Arc::new(store_with(&permit("doc1")));
    let before = store.policy_digest();

    let refused = store
        .reload_policies("permit(this is not cedar", SCHEMA)
        .await;

    assert!(
        matches!(refused, Err(AuthzError::PolicyParse(_))),
        "{refused:?}"
    );
    assert!(
        allowed(&store, "doc1").await,
        "the previous set still decides"
    );
    assert_eq!(store.policy_digest(), before);
}

#[tokio::test]
async fn a_reload_that_fails_validation_is_refused_and_the_old_set_holds() {
    let store = Arc::new(store_with(&permit("doc1")));
    // Parses, but names an action the schema does not declare.
    let unknown_action = r#"permit(principal, action == App::Action::"Erase", resource);"#;

    let refused = store.reload_policies(unknown_action, SCHEMA).await;

    assert!(
        matches!(refused, Err(AuthzError::PolicyValidation(_))),
        "{refused:?}"
    );
    assert!(allowed(&store, "doc1").await);
}

#[tokio::test]
async fn a_reload_with_a_schema_the_provider_does_not_fit_is_refused() {
    let store = Arc::new(store_with(&permit("doc1")));

    let refused = store.reload_policies("", SCHEMA_WITHOUT_RESOURCE).await;

    assert!(
        matches!(refused, Err(AuthzError::SchemaParse(_))),
        "{refused:?}"
    );
    assert!(allowed(&store, "doc1").await, "the old set and schema hold");
}

#[tokio::test]
async fn a_reload_with_valid_text_changes_the_next_decision() {
    let store = Arc::new(store_with(&permit("doc1")));
    assert!(allowed(&store, "doc1").await);
    assert!(!allowed(&store, "doc2").await);

    let reloaded = store
        .reload_policies(&permit("doc2"), SCHEMA)
        .await
        .expect("valid set");

    assert!(!allowed(&store, "doc1").await, "the retired grant is gone");
    assert!(allowed(&store, "doc2").await);
    assert_eq!(
        store.policy_digest().as_deref(),
        Some(reloaded.digest.as_str())
    );
    assert!(!reloaded.announced, "no coordinator is set");
}

#[tokio::test]
async fn a_reload_drops_the_registered_caches_and_a_refusal_does_not() {
    let cache = Arc::new(CountingCache::default());
    let metrics = Arc::new(CountingMetrics::default());
    let store = Arc::new(
        store_with(&permit("doc1"))
            .with_cache_invalidator(Arc::clone(&cache))
            .with_metrics(MetricSinks::noop().with_authz_cache(metrics.clone())),
    );

    let ok = store
        .reload_policies(&permit("doc2"), SCHEMA)
        .await
        .unwrap();
    assert!(ok.cache_invalidated);
    assert_eq!(cache.dropped.load(Ordering::SeqCst), 1);

    store
        .reload_policies("garbage (", SCHEMA)
        .await
        .unwrap_err();
    assert_eq!(
        cache.dropped.load(Ordering::SeqCst),
        1,
        "a refusal drops nothing"
    );

    cache.fail.store(true, Ordering::SeqCst);
    let degraded = store
        .reload_policies(&permit("doc3"), SCHEMA)
        .await
        .unwrap();
    assert!(
        !degraded.cache_invalidated,
        "the swap stands, the outcome says so"
    );
    assert!(allowed(&store, "doc3").await);

    assert_eq!(metrics.reloaded.load(Ordering::SeqCst), 2);
    assert_eq!(metrics.refused.load(Ordering::SeqCst), 1);
}

struct FixedSource(Mutex<PolicyBundle>);

impl FixedSource {
    fn new(doc: &str) -> Arc<Self> {
        Arc::new(Self(Mutex::new(bundle(&permit(doc)))))
    }
    fn set(&self, policy: &str) {
        *self.0.lock().unwrap() = bundle(policy);
    }
}

fn bundle(policy: &str) -> PolicyBundle {
    PolicyBundle {
        policy_text: policy.to_string(),
        schema_json: SCHEMA.to_string(),
    }
}

impl PolicySource for FixedSource {
    fn load(&self) -> ReloadFuture<'_, Result<PolicyBundle, AuthzError>> {
        Box::pin(async move { Ok(self.0.lock().unwrap().clone()) })
    }
}

async fn eventually(what: &str, mut check: impl AsyncFnMut() -> bool) {
    for _ in 0..3_000 {
        if check().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("did not happen within 30s: {what}");
}

fn coordinator() -> Arc<InProcessCoordinator> {
    Arc::new(InProcessCoordinator::new(NonZeroUsize::new(16).unwrap()))
}

#[tokio::test]
async fn a_notice_makes_a_second_store_re_read_its_source() {
    let bus = coordinator();
    let source = FixedSource::new("doc1");
    let a = Arc::new(store_with(&permit("doc1")).with_coordinator(bus.clone()));
    let b = Arc::new(store_with(&permit("doc1")).with_coordinator(bus.clone()));
    let follower = b
        .follow_reloads(source.clone(), Duration::from_secs(3600))
        .await
        .expect("follow");

    // The adopter updates the source, then reloads one instance.
    source.set(&permit("doc2"));
    let reloaded = a.reload_policies(&permit("doc2"), SCHEMA).await.unwrap();
    assert!(reloaded.announced);

    eventually("B follows A", async || allowed(&b, "doc2").await).await;
    assert!(!allowed(&b, "doc1").await);
    assert_eq!(b.policy_digest(), a.policy_digest());
    drop(follower);
}

#[tokio::test]
async fn a_notice_cannot_inject_policy_the_source_does_not_hold() {
    let bus = coordinator();
    let source = FixedSource::new("doc1");
    let b = Arc::new(store_with(&permit("doc1")).with_coordinator(bus.clone()));
    let follower = b
        .follow_reloads(source.clone(), Duration::from_secs(3600))
        .await
        .unwrap();

    // A notice with a digest nobody holds: the source still says doc1.
    bus.announce("deadbeef").await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;

    assert!(allowed(&b, "doc1").await);
    assert!(!allowed(&b, "doc2").await);
    drop(follower);
}

#[tokio::test]
async fn a_follower_refuses_a_bad_bundle_from_its_source_and_keeps_its_set() {
    let bus = coordinator();
    let source = FixedSource::new("doc1");
    let metrics = Arc::new(CountingMetrics::default());
    let b = Arc::new(
        store_with(&permit("doc1"))
            .with_coordinator(bus.clone())
            .with_metrics(MetricSinks::noop().with_authz_cache(metrics.clone())),
    );
    let follower = b
        .follow_reloads(source.clone(), Duration::from_secs(3600))
        .await
        .unwrap();

    source.set("permit(broken");
    bus.announce("any").await.unwrap();

    eventually("the refusal is counted", async || {
        metrics.refused.load(Ordering::SeqCst) >= 1
    })
    .await;
    assert!(allowed(&b, "doc1").await);
    drop(follower);
}

/// A source that counts how often it was read.
struct CountingSource {
    inner: Arc<FixedSource>,
    loads: AtomicUsize,
}

impl PolicySource for CountingSource {
    fn load(&self) -> ReloadFuture<'_, Result<PolicyBundle, AuthzError>> {
        self.loads.fetch_add(1, Ordering::SeqCst);
        self.inner.load()
    }
}

#[tokio::test]
async fn a_follower_whose_receiver_lagged_converges_on_the_source() {
    // Capacity 2; the test runtime is single-threaded, so the follower does
    // not run between the announcements below and its receiver must lag.
    let bus = Arc::new(InProcessCoordinator::new(NonZeroUsize::new(2).unwrap()));
    let fixed = FixedSource::new("doc1");
    let source = Arc::new(CountingSource {
        inner: fixed.clone(),
        loads: AtomicUsize::new(0),
    });
    let b = Arc::new(store_with(&permit("doc1")).with_coordinator(bus.clone()));
    // The poll is an hour away: only a notice can make the follower read again.
    let follower = b
        .follow_reloads(source.clone(), Duration::from_secs(3600))
        .await
        .unwrap();
    eventually("the follower read the source at start", async || {
        source.loads.load(Ordering::SeqCst) >= 1
    })
    .await;
    let loads_before = source.loads.load(Ordering::SeqCst);

    // A probe subscriber that never reads shows the channel did overflow.
    let mut probe = bus.subscribe().await.unwrap();
    fixed.set(&permit("doc2"));
    for i in 0..8 {
        bus.announce(&format!("notice-{i}")).await.unwrap();
    }
    assert!(
        matches!(
            probe.recv().await,
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_))
        ),
        "eight notices into a channel of two must lag a reader that is behind"
    );

    eventually("the lagged follower re-reads and converges", async || {
        allowed(&b, "doc2").await
    })
    .await;
    assert!(!allowed(&b, "doc1").await);
    assert!(source.loads.load(Ordering::SeqCst) > loads_before);
    assert_eq!(b.policy_digest(), Some(bundle(&permit("doc2")).digest()));
    drop(follower);
}

#[tokio::test]
async fn a_follower_that_missed_the_notice_catches_up_by_its_poll() {
    let bus = coordinator();
    let source = FixedSource::new("doc1");
    let b = Arc::new(store_with(&permit("doc1")).with_coordinator(bus.clone()));
    let follower = b
        .follow_reloads(source.clone(), Duration::from_millis(50))
        .await
        .unwrap();

    // No announce at all: the notice is lost.
    source.set(&permit("doc2"));

    eventually("the poll applies the source", async || {
        allowed(&b, "doc2").await
    })
    .await;
    drop(follower);
}

#[tokio::test]
async fn following_without_a_coordinator_or_with_a_zero_poll_is_refused_by_name() {
    let source = FixedSource::new("doc1");
    let bare = Arc::new(store_with(&permit("doc1")));
    let err = bare
        .follow_reloads(source.clone(), Duration::from_secs(1))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("coordinator"), "{err}");

    let wired = Arc::new(store_with(&permit("doc1")).with_coordinator(coordinator()));
    let err = wired
        .follow_reloads(source, Duration::ZERO)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("poll_every"), "{err}");
}

/// Bound: 6 deciding tasks, 4 reloading rounds of 25 swaps between two sets
/// (plus a refused text each round), 500 ms of decisions at least. The
/// document both sets permit is allowed in every decision (a swap that
/// momentarily held no set would deny it), the document neither permits is
/// denied in every decision (a refused or half-built set never decides), and
/// nothing panics.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reloads_racing_decisions_never_expose_a_missing_or_bad_set() {
    let both = |extra: &str| format!("{}\n{}", permit("shared"), permit(extra));
    let store = Arc::new(store_with(&both("only_a")));
    let stop = Arc::new(AtomicBool::new(false));

    let mut deciders = Vec::new();
    for _ in 0..6 {
        let store = Arc::clone(&store);
        let stop = Arc::clone(&stop);
        deciders.push(tokio::spawn(async move {
            let mut decisions = 0u64;
            while !stop.load(Ordering::Relaxed) {
                assert!(
                    allowed(&store, "shared").await,
                    "the shared grant flickered"
                );
                assert!(!allowed(&store, "neither").await, "a grant nobody wrote");
                decisions += 2;
                // Decisions never suspend on their own; without this the
                // deciders would starve the reloading task.
                tokio::task::yield_now().await;
            }
            decisions
        }));
    }

    for _ in 0..4 {
        for i in 0..25 {
            let doc = if i % 2 == 0 { "only_b" } else { "only_a" };
            store
                .reload_policies(&both(doc), SCHEMA)
                .await
                .expect("valid");
        }
        store.reload_policies("permit(", SCHEMA).await.unwrap_err();
        tokio::time::sleep(Duration::from_millis(125)).await;
    }

    stop.store(true, Ordering::Relaxed);
    let mut total = 0;
    for decider in deciders {
        total += decider.await.expect("a decider panicked");
    }
    assert!(total > 0);
    assert!(allowed(&store, "shared").await);
}

/// An evaluator of an adopter's own: it decides with a policy set but is not
/// a `PolicyStore`, and keeps the trait's provided methods as they come.
struct OwnEvaluator(PolicyStore);

impl PolicyEvaluator for OwnEvaluator {
    fn is_authorized(
        &self,
        entities: &Entities,
        principal: EntityUid,
        action: EntityUid,
        resource: EntityUid,
        context: Context,
    ) -> AuthzDecision {
        self.0
            .is_authorized(entities, principal, action, resource, context)
    }

    fn mentions_context(&self) -> bool {
        self.0.mentions_context()
    }

    fn schema(&self) -> Option<Schema> {
        PolicyEvaluator::schema(&self.0)
    }
}

/// An evaluator that is not a `PolicyStore` has nothing shared to update:
/// the reload replaces it in the store, which decides on the new set from
/// then on.
#[tokio::test]
async fn a_reload_replaces_an_evaluator_that_cannot_take_the_new_set() {
    let policy = |doc: &str| PolicyStore::from_text(&permit(doc), SCHEMA).expect("policy");
    let store = Arc::new(
        AuthzStore::try_new(
            Arc::new(OwnEvaluator(policy("doc1"))),
            Arc::new(Provider),
            "App",
        )
        .expect("store"),
    );
    assert!(allowed(&store, "doc1").await);

    store
        .reload_policies(&permit("doc2"), SCHEMA)
        .await
        .expect("valid set");

    assert!(allowed(&store, "doc2").await, "the new set decides");
    assert!(!allowed(&store, "doc1").await, "the retired grant is gone");
}

/// The schema of the group below: `View` takes an optional `mfa_verified`.
const CONTEXT_SCHEMA: &str = r#"{
    "App": {
        "entityTypes": {
            "User": { "memberOfTypes": [] },
            "Resource": { "memberOfTypes": [] }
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

const READS_NOTHING: &str = "permit (principal, action, resource);";

/// A forbid that guards an optional attribute: on an empty context it
/// matches nothing and the permit beside it allows, so no gate may decide it
/// without a context provider.
const READS_CONTEXT: &str = r#"
    permit (principal, action, resource);
    forbid (principal, action, resource)
        when { context has mfa_verified && !context.mfa_verified };
"#;

/// The entities of a handle that is built and never asked.
struct NoEntities;

impl RequestEntityProvider for NoEntities {
    fn entities_for<'a>(
        &'a self,
        session: &'a ReadOnlySession,
        principal: &'a EntityUid,
        resource: &'a EntityUid,
        action: &'a EntityUid,
    ) -> Pin<Box<dyn Future<Output = Result<Entities, ProviderError>> + Send + 'a>> {
        let _ = (session, principal, resource, action);
        Box::pin(async { Ok(Entities::empty()) })
    }
}

/// A gates handle without a context provider, over `policies`, its
/// validator on `clock`.
fn without_a_context_provider(
    policies: &Arc<PolicyStore>,
    clock: &MockClock,
) -> Result<AuthzGates, AuthzError> {
    let validator = AuthnService::builder(
        MockIdentityStore::new().with_clock(clock.clone()),
        MockFactorStore::new(),
    )
    .with_clock(clock.clone())
    .build()
    .session_validator();
    AuthzGates::new(
        Arc::clone(policies),
        Arc::new(NoEntities),
        None,
        validator,
        "App",
    )
}

/// A gate of a handle without a context provider decides on an empty
/// context, so the store it holds refuses a reload to a set that reads
/// `context` for as long as the handle lives. The refusal reaches the
/// reload's caller, the set in force stays, and the `AuthzStore`'s own slot
/// is not given the refused set either: it still decides a session begun
/// without a context, which it would refuse under a set that reads one.
#[tokio::test]
async fn a_set_that_reads_context_is_refused_while_a_handle_without_a_provider_lives() {
    let clock = MockClock::at_reference();
    let policies = Arc::new(PolicyStore::from_text(READS_NOTHING, CONTEXT_SCHEMA).expect("policy"));
    let store =
        Arc::new(AuthzStore::try_new(policies.clone(), Arc::new(Provider), "App").expect("store"));
    let gates = without_a_context_provider(&policies, &clock).expect("no read in force");
    let in_force = store.policy_digest();

    let refused = store.reload_policies(READS_CONTEXT, CONTEXT_SCHEMA).await;

    assert!(
        matches!(refused, Err(AuthzError::ContextProviderRequired)),
        "{:?}",
        refused.map(|reloaded| reloaded.digest)
    );
    assert!(
        !gates.store().mentions_context(),
        "the handle still decides with a set that reads no `context`"
    );
    assert_eq!(store.policy_digest(), in_force, "the set in force stays");
    assert!(
        allowed(&store, "doc1").await,
        "the store's slot still decides a session begun without a context"
    );

    drop(gates);
    store
        .reload_policies(READS_CONTEXT, CONTEXT_SCHEMA)
        .await
        .expect("no handle without a provider holds the store now");
    assert!(policies.mentions_context(), "the same set is in force now");
}

/// A store whose set in force reads `context` after a reload refuses a
/// handle without a context provider: the set judged is the one the store
/// decides with, its successor, not the text it was built from.
#[tokio::test]
async fn a_handle_without_a_provider_is_refused_over_a_store_whose_successor_reads_context() {
    let clock = MockClock::at_reference();
    let policies = Arc::new(PolicyStore::from_text(READS_NOTHING, CONTEXT_SCHEMA).expect("policy"));
    let store =
        Arc::new(AuthzStore::try_new(policies.clone(), Arc::new(Provider), "App").expect("store"));
    store
        .reload_policies(READS_CONTEXT, CONTEXT_SCHEMA)
        .await
        .expect("no handle holds the store");

    let refused = without_a_context_provider(&policies, &clock);

    assert!(
        matches!(refused, Err(AuthzError::ContextProviderRequired)),
        "{refused:?}"
    );
}

/// A handle derived for another namespace holds the store as the first
/// does: with the first dropped, the derived one still refuses a reload to
/// a set that reads `context`, and once it is dropped too the set is taken.
#[tokio::test]
async fn a_derived_handle_holds_the_store_like_the_first() {
    let clock = MockClock::at_reference();
    let policies = Arc::new(PolicyStore::from_text(READS_NOTHING, CONTEXT_SCHEMA).expect("policy"));
    let store =
        Arc::new(AuthzStore::try_new(policies.clone(), Arc::new(Provider), "App").expect("store"));
    let gates = without_a_context_provider(&policies, &clock).expect("no read in force");
    let derived = gates.in_namespace("Other").expect("a Cedar name");
    drop(gates);

    let refused = store.reload_policies(READS_CONTEXT, CONTEXT_SCHEMA).await;
    assert!(
        matches!(refused, Err(AuthzError::ContextProviderRequired)),
        "the derived handle holds the store: {:?}",
        refused.map(|reloaded| reloaded.digest)
    );

    drop(derived);
    store
        .reload_policies(READS_CONTEXT, CONTEXT_SCHEMA)
        .await
        .expect("no handle without a provider holds the store now");
}

/// A refused reload is counted on the refused counter, as every other
/// refusal is, and a follower that reads such a set from its source keeps
/// the set it has.
#[tokio::test]
async fn a_follower_refuses_a_set_that_reads_context_under_a_handle_without_a_provider() {
    let clock = MockClock::at_reference();
    let bus = coordinator();
    let metrics = Arc::new(CountingMetrics::default());
    let policies = Arc::new(PolicyStore::from_text(READS_NOTHING, CONTEXT_SCHEMA).expect("policy"));
    let store = Arc::new(
        AuthzStore::try_new(policies.clone(), Arc::new(Provider), "App")
            .expect("store")
            .with_coordinator(bus.clone())
            .with_metrics(MetricSinks::noop().with_authz_cache(metrics.clone())),
    );
    let gates = without_a_context_provider(&policies, &clock).expect("no read in force");
    let source = Arc::new(FixedSource(Mutex::new(PolicyBundle {
        policy_text: READS_CONTEXT.to_string(),
        schema_json: CONTEXT_SCHEMA.to_string(),
    })));
    let follower = store
        .follow_reloads(source, Duration::from_secs(3600))
        .await
        .expect("follow");

    eventually("the refusal is counted", async || {
        metrics.refused.load(Ordering::SeqCst) >= 1
    })
    .await;
    assert!(!gates.store().mentions_context());
    assert_eq!(metrics.reloaded.load(Ordering::SeqCst), 0);
    drop(follower);
}

/// Bound: 300 rounds of 4 threads that build and drop handles without a
/// context provider against one task that reloads to a set that reads
/// `context`. No handle ever holds a store whose set reads `context`, and
/// every refusal is `ContextProviderRequired`, on either side.
///
/// The rounds are kept in step by a barrier, never by a clock, so a busy
/// machine makes the test slower and changes nothing it asserts. Of every
/// three rounds one has a handle held throughout, and its reload has to be
/// refused; one reloads while no handle is alive, and has to be accepted; and
/// one leaves the outcome to the race. The set stays as the reload left it
/// until each thread has looked at it through the handle it still holds, so a
/// set that came in under a handle is seen however the threads were scheduled.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn handles_and_reloads_racing_never_show_a_context_read_to_a_handle_without_a_provider() {
    const HOLDERS: usize = 4;
    const ROUNDS: usize = 300;

    /// What one thread saw. It is asserted after the last round: a thread
    /// that panicked would leave the others waiting at the barrier.
    #[derive(Default)]
    struct Seen {
        held: usize,
        refused: usize,
        faults: Vec<String>,
    }

    let clock = MockClock::at_reference();
    let policies = Arc::new(PolicyStore::from_text(READS_NOTHING, CONTEXT_SCHEMA).expect("policy"));
    let store =
        Arc::new(AuthzStore::try_new(policies.clone(), Arc::new(Provider), "App").expect("store"));
    let step = Arc::new(Barrier::new(HOLDERS + 1));
    let reloaded = Arc::new(AtomicBool::new(false));

    let holders: Vec<_> = (0..HOLDERS)
        .map(|holder| {
            let policies = Arc::clone(&policies);
            let step = Arc::clone(&step);
            let reloaded = Arc::clone(&reloaded);
            let clock = clock.clone();
            std::thread::spawn(move || {
                let mut seen = Seen::default();
                for round in 0..ROUNDS {
                    step.wait();
                    // One to four threads build, so that a reload meets a
                    // moment without a handle in some of the free rounds.
                    let builds = holder <= round / 3 % HOLDERS;
                    let last = loop {
                        if !builds {
                            break None;
                        }
                        let settled = reloaded.load(Ordering::Acquire);
                        let built = match without_a_context_provider(&policies, &clock) {
                            Ok(gates) => {
                                seen.held += 1;
                                Some(gates)
                            }
                            Err(AuthzError::ContextProviderRequired) => {
                                seen.refused += 1;
                                None
                            }
                            Err(other) => {
                                seen.faults
                                    .push(format!("round {round}: refused for {other}"));
                                None
                            }
                        };
                        if built.as_ref().is_some_and(|g| g.store().mentions_context()) {
                            seen.faults
                                .push(format!("round {round}: a handle sees a `context` read"));
                        }
                        if settled {
                            break built;
                        }
                    };
                    step.wait();
                    drop(last);
                    step.wait();
                }
                seen
            })
        })
        .collect();

    let mut unexpected = Vec::new();
    for round in 0..ROUNDS {
        reloaded.store(false, Ordering::Release);
        let own = (round % 3 == 0)
            .then(|| without_a_context_provider(&policies, &clock).expect("the set reads nothing"));
        let nobody_holds = round % 3 == 1;
        if !nobody_holds {
            step.wait();
        }
        let outcome = store.reload_policies(READS_CONTEXT, CONTEXT_SCHEMA).await;
        if nobody_holds {
            step.wait();
        }
        reloaded.store(true, Ordering::Release);
        let expected = match &outcome {
            Ok(_) => own.is_none(),
            Err(AuthzError::ContextProviderRequired) => !nobody_holds,
            Err(_) => false,
        };
        if !expected {
            unexpected.push(format!("round {round}: {:?}", outcome.map(|_| "accepted")));
        }
        step.wait();
        drop(own);
        step.wait();
        store
            .reload_policies(READS_NOTHING, CONTEXT_SCHEMA)
            .await
            .expect("a set that reads no `context` is never refused");
    }

    let (mut held, mut refused) = (0, 0);
    for holder in holders {
        let seen = holder.join().expect("a handle thread panicked");
        assert_eq!(seen.faults, Vec::<String>::new());
        held += seen.held;
        refused += seen.refused;
    }
    assert_eq!(unexpected, Vec::<String>::new());
    assert!(held > 0 && refused > 0, "{held} held, {refused} refused");
}

/// A provider's sample entities are held to the schema: one that fits
/// passes, and one that lacks a required attribute, gives it another type
/// or is of a type the schema does not declare is refused.
#[test]
fn sample_entities_that_do_not_fit_the_schema_are_refused() {
    let schema = Schema::from_json_str(
        r#"{ "App": { "entityTypes": { "User": { "memberOfTypes": [], "shape": {
            "type": "Record", "attributes": { "tenant": { "type": "String" } } } } },
            "actions": {} } }"#,
    )
    .expect("a schema");
    let sample = |type_name: &str, tenant: Option<RestrictedExpression>| {
        let uid = make_entity_uid("App", type_name, "sample").expect("a uid");
        let attributes: HashMap<String, RestrictedExpression> = tenant
            .map(|value| ("tenant".to_owned(), value))
            .into_iter()
            .collect();
        Entity::new(uid, attributes, HashSet::new()).expect("an entity")
    };
    let text = || RestrictedExpression::new_string("acme".to_owned());
    validate_sample_entities([sample("User", Some(text()))], &schema).expect("it fits");
    for (what, misfit) in [
        ("no tenant", sample("User", None)),
        (
            "a number",
            sample("User", Some(RestrictedExpression::new_long(1))),
        ),
        ("an undeclared type", sample("Ghost", Some(text()))),
    ] {
        let refused = validate_sample_entities([misfit], &schema);
        assert!(
            matches!(refused, Err(AuthzError::EntityBuild(_))),
            "{what}: {refused:?}"
        );
    }
}

/// An evaluator that is not built from policy text has no digest, and the
/// store says so with `None`, not with an empty one; the set a reload puts
/// in its place has one.
#[tokio::test]
async fn an_evaluator_without_policy_text_has_no_digest_until_a_reload_replaces_it() {
    let store = AuthzStore::try_new(
        Arc::new(MockPolicyEvaluator::new()),
        Arc::new(Provider),
        "App",
    )
    .expect("store");
    assert_eq!(store.policy_digest(), None);
    let reloaded = store
        .reload_policies(&permit("doc1"), SCHEMA)
        .await
        .expect("valid set");
    assert_eq!(store.policy_digest(), Some(reloaded.digest));
}

/// A hook that waits at its gate until the test opens it.
struct GatedHook(Gate);

impl ReloadHook for GatedHook {
    fn policies_reloaded(
        &self,
    ) -> ReloadFuture<'_, Result<(), Box<dyn std::error::Error + Send + Sync>>> {
        Box::pin(async move {
            self.0.wait().await;
            Ok(())
        })
    }
}

/// Once the new set is in force the caches are dropped, also when the caller
/// of the reload went away in between: a client that disconnects does not
/// leave entity sets of the retired policies behind.
#[tokio::test]
async fn a_reload_whose_caller_goes_away_after_the_swap_still_drops_the_caches() {
    let gate = Gate::new();
    let cache = Arc::new(CountingCache::default());
    let store = Arc::new(
        store_with(&permit("doc1"))
            .with_reload_hook(Arc::new(GatedHook(gate.clone())))
            .with_cache_invalidator(Arc::clone(&cache)),
    );
    let reloading = Arc::clone(&store);
    let caller =
        tokio::spawn(async move { reloading.reload_policies(&permit("doc2"), SCHEMA).await });
    abort_inside(&gate, caller).await;
    assert!(allowed(&store, "doc2").await, "the new set is in force");

    gate.open();
    eventually("the cache is dropped", async || {
        cache.dropped.load(Ordering::SeqCst) == 1
    })
    .await;
}
