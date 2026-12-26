//! A gate that could not ask is not a gate that was told no.
//!
//! What a gate asks can fail to answer: the entity provider, the context
//! provider, the session registry, the session store. The request is then let
//! through no more than a denied one, is answered 503 with a `Retry-After`,
//! and is recorded as undecided, and the same request passes once the answer
//! comes. A provider that refuses is a denial, and one that refuses a record
//! that does not exist is answered as the policies answer one they forbid.

#![cfg(all(feature = "memory", feature = "authz", feature = "testing"))]

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axess::authn::AuthnService;
use axess::authz::{
    AuthzGates, ContextRequest, PolicyStore, ProviderError, RequestContextProvider,
    RequestEntityProvider,
};
use axess::prelude::*;
use axess::session::{CycleOutcome, LayerSessionEnded, SessionEndAudit, UnknownLiveness};
use axess::testing::registry_double::{RegistryDouble, RegistryOp, Step};
use axess::testing::{AuthSessionTestExt, MockClock, MockFactorStore, MockIdentityStore};
use axess::{
    AuthGate, AuthSession, ConditionalUpdate, MemorySessionRegistry, MemorySessionStore,
    ReadOnlySession, SessionData, SessionKey, SessionOnly, SessionRegistry, SessionStore, Sessions,
    Stacked,
};
use axess_core::authz::cache::EntityCache;
use axess_core::principal::AuthPrincipal;
use axess_testing::mock_tracing::TracingCapture;
use axum::{
    Router,
    body::Body,
    http::{HeaderMap, Request, StatusCode, header},
    routing::get,
};
use cedar_policy::{Context, Entities, Entity, EntityUid, RestrictedExpression};
use tower::ServiceExt;

const SCHEMA: &str = r#"{
    "App": {
        "entityTypes": {
            "User": { "shape": { "type": "Record", "attributes": {} } },
            "Doc": { "shape": { "type": "Record", "attributes": {
                "open": { "type": "Boolean" }
            } } }
        },
        "actions": {
            "View": {
                "appliesTo": {
                    "principalTypes": ["User"],
                    "resourceTypes": ["Doc"],
                    "context": { "type": "Record", "attributes": {
                        "blocked": { "type": "Boolean" }
                    } }
                }
            }
        }
    }
}"#;

/// Every document that is open, to anyone the context does not block.
const OPEN_DOCUMENTS: &str = r#"
    permit (principal, action, resource) when { resource.open };
    forbid (principal, action, resource) when { context.blocked };
"#;

// ── Providers and stores that can fail ──────────────────────────────────────

/// What a provider does when it is asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Behaviour {
    Answers,
    Denies,
    Fails,
}

/// A provider's behaviour for its next calls, and how often it was asked.
struct Script {
    /// The behaviour, and for how many more calls it holds.
    next: Mutex<(Behaviour, usize)>,
    asked: AtomicUsize,
}

impl Script {
    fn answering() -> Arc<Self> {
        Arc::new(Self {
            next: Mutex::new((Behaviour::Answers, 0)),
            asked: AtomicUsize::new(0),
        })
    }

    /// `behaviour` for the next `calls` calls, then answers.
    fn plan(&self, behaviour: Behaviour, calls: usize) {
        *self.next.lock().unwrap() = (behaviour, calls);
    }

    /// The error of this call, if it has one.
    fn ask(&self) -> Result<(), ProviderError> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        let mut next = self.next.lock().unwrap();
        if next.1 == 0 {
            return Ok(());
        }
        next.1 -= 1;
        match next.0 {
            Behaviour::Answers => Ok(()),
            Behaviour::Denies => Err(ProviderError::deny("refused by the script")),
            Behaviour::Fails => Err(ProviderError::undecided("the pool timed out")),
        }
    }

    fn asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }
}

/// The principal and the document: `open` is open, `missing` does not exist
/// and is denied, every other document is closed.
struct Documents(Arc<Script>);

impl RequestEntityProvider for Documents {
    fn entities_for<'a>(
        &'a self,
        _: &'a ReadOnlySession,
        principal: &'a EntityUid,
        resource: &'a EntityUid,
        _: &'a EntityUid,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Entities, ProviderError>> + Send + 'a>,
    > {
        Box::pin(async move {
            self.0.ask()?;
            let id = resource.id().unescaped();
            if id == "missing" {
                return Err(ProviderError::deny("no document has this id"));
            }
            let person = Entity::new(principal.clone(), HashMap::new(), HashSet::new())
                .map_err(ProviderError::undecided)?;
            let open = RestrictedExpression::new_bool(id == "open");
            let document = Entity::new(
                resource.clone(),
                HashMap::from([("open".to_owned(), open)]),
                HashSet::new(),
            )
            .map_err(ProviderError::undecided)?;
            Entities::from_entities([person, document], None).map_err(ProviderError::undecided)
        })
    }
}

/// A context that blocks no one.
struct Unblocked(Arc<Script>);

impl RequestContextProvider for Unblocked {
    fn context_for<'a>(
        &'a self,
        _: &'a ContextRequest<'_>,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Context, ProviderError>> + Send + 'a>,
    > {
        Box::pin(async move {
            self.0.ask()?;
            let blocked = RestrictedExpression::new_bool(false);
            Context::from_pairs([("blocked".to_owned(), blocked)]).map_err(ProviderError::undecided)
        })
    }
}

/// How a session store that fails to load says so.
#[derive(Clone, Copy, Debug)]
enum LoadError {
    Down,
    Unreadable,
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Down => "the store did not answer",
            Self::Unreadable => "the row does not read",
        })
    }
}

impl std::error::Error for LoadError {}

/// A session store whose loads can be made to fail.
#[derive(Clone)]
struct Rows {
    inner: MemorySessionStore,
    fault: Arc<Mutex<Option<LoadError>>>,
}

impl SessionStore for Rows {
    type Error = LoadError;

    fn is_unreadable_row(error: &LoadError) -> bool {
        matches!(error, LoadError::Unreadable)
    }

    async fn load(&self, key: &SessionKey) -> Result<Option<SessionData>, LoadError> {
        if let Some(fault) = *self.fault.lock().unwrap() {
            return Err(fault);
        }
        let Ok(row) = self.inner.load(key).await;
        Ok(row)
    }

    async fn save(
        &self,
        key: &SessionKey,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<(), LoadError> {
        let Ok(()) = self.inner.save(key, data, ttl).await;
        Ok(())
    }

    async fn delete(&self, key: &SessionKey) -> Result<(), LoadError> {
        let Ok(()) = self.inner.delete(key).await;
        Ok(())
    }

    async fn update(
        &self,
        key: &SessionKey,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<bool, LoadError> {
        let Ok(updated) = self.inner.update(key, data, ttl).await;
        Ok(updated)
    }

    async fn update_if_revision(
        &self,
        key: &SessionKey,
        expected_revision: u64,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<ConditionalUpdate, LoadError> {
        let Ok(updated) = self
            .inner
            .update_if_revision(key, expected_revision, data, ttl)
            .await;
        Ok(updated)
    }

    async fn cycle(
        &self,
        old: &SessionKey,
        new: &SessionKey,
        data: &SessionData,
        ttl: Duration,
        require_old: bool,
    ) -> Result<CycleOutcome, LoadError> {
        let Ok(outcome) = self.inner.cycle(old, new, data, ttl, require_old).await;
        Ok(outcome)
    }

    async fn prune_expired(&self) -> Result<u64, LoadError> {
        let Ok(pruned) = self.inner.prune_expired().await;
        Ok(pruned)
    }

    async fn find_sessions_for_user(
        &self,
        user: &axess::authn::UserId,
        limit: usize,
    ) -> Result<Vec<(SessionKey, SessionData)>, LoadError> {
        let Ok(found) = self.inner.find_sessions_for_user(user, limit).await;
        Ok(found)
    }
}

/// The reasons the session layer's sink was told, in order.
#[derive(Default)]
struct Ends(Mutex<Vec<&'static str>>);

impl SessionEndAudit for Ends {
    fn session_ended<'a>(
        &'a self,
        ended: &'a LayerSessionEnded,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
        self.0.lock().unwrap().push(ended.reason.as_str());
        Box::pin(async { Ok(()) })
    }
}

// ── The application ─────────────────────────────────────────────────────────

/// An application whose every dependency can be made to fail, with the cookie
/// of a signed-in session.
struct World {
    app: Router,
    entities: Arc<Script>,
    context: Arc<Script>,
    registry_down: Arc<AtomicBool>,
    rows: Arc<Mutex<Option<LoadError>>>,
    ends: Arc<Ends>,
    /// How often a handler behind a gate ran.
    served: Arc<AtomicUsize>,
    cookie: String,
}

/// What a client is answered: everything of the response it can read.
#[derive(Debug, PartialEq)]
struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

impl World {
    async fn new(policy: &str) -> Self {
        Self::build(policy, UnknownLiveness::Accept, false).await
    }

    /// The gates decide `policy`, through an entity cache when `cached`; the
    /// session layer takes an unanswered registry as `unknown` says.
    async fn build(policy: &str, unknown: UnknownLiveness, cached: bool) -> Self {
        let clock = MockClock::at_reference();
        let registry_down = Arc::new(AtomicBool::new(false));
        let down = registry_down.clone();
        let memory = MemorySessionRegistry::new().with_clock(Arc::new(clock.clone()));
        let registry = RegistryDouble::over(memory).before(move |call, _| {
            let fails = call.op() == RegistryOp::IsValid && down.load(Ordering::SeqCst);
            async move {
                if fails {
                    Step::Fail("the registry did not answer")
                } else {
                    Step::Forward
                }
            }
        });
        let service = AuthnService::builder(
            MockIdentityStore::new().with_clock(clock.clone()),
            MockFactorStore::new(),
        )
        .with_clock(clock.clone())
        .with_registry(registry.clone())
        .build();

        let (entities, context) = (Script::answering(), Script::answering());
        let documents = Documents(entities.clone());
        let provider: Arc<dyn RequestEntityProvider> = if cached {
            Arc::new(EntityCache::new(documents).with_clock(Arc::new(clock.clone())))
        } else {
            Arc::new(documents)
        };
        let gates = AuthzGates::new(
            Arc::new(PolicyStore::from_text(policy, SCHEMA).expect("the policy is valid")),
            provider,
            Some(Arc::new(Unblocked(context.clone()))),
            service.session_validator(),
            "App",
        )
        .expect("the gates have a context provider");

        let rows = Arc::new(Mutex::new(None));
        let ends = Arc::new(Ends::default());
        let sessions = Sessions::new(
            Rows {
                inner: MemorySessionStore::new().with_clock(Arc::new(clock.clone())),
                fault: rows.clone(),
            },
            axess::testing::test_signing_key(42),
            registry.clone().handle(),
            ends.clone(),
        )
        .with_unknown_liveness(unknown)
        .with_clock(clock.clone())
        .with_secure(false);

        let served = Arc::new(AtomicUsize::new(0));
        let app = serve(routes(&gates, &service, &served, registry), sessions);
        let cookie = sign_in(&app).await;
        Self {
            app,
            entities,
            context,
            registry_down,
            rows,
            ends,
            served,
            cookie,
        }
    }

    async fn get(&self, path: &str) -> Answer {
        let request = Request::get(path)
            .header(header::COOKIE, &self.cookie)
            .body(Body::empty())
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let (head, body) = response.into_parts();
        let body = axum::body::to_bytes(body, 64 * 1024).await.unwrap();
        Answer {
            status: head.status,
            headers: head.headers,
            body: String::from_utf8(body.to_vec()).unwrap(),
        }
    }

    /// `path` is answered as undecided, with nothing done to the session.
    async fn assert_undecided(&self, path: &str) {
        let served = self.served.load(Ordering::SeqCst);
        let answer = self.get(path).await;
        assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE, "{path}");
        assert!(answer.headers.contains_key(header::RETRY_AFTER), "{path}");
        assert!(!answer.headers.contains_key(header::SET_COOKIE), "{path}");
        assert_eq!(
            answer.body, r#"{"error":"service busy, retry later"}"#,
            "{path}: the body names nothing of what failed"
        );
        assert_eq!(self.served.load(Ordering::SeqCst), served, "{path}");
        assert!(self.ends.0.lock().unwrap().is_empty(), "{path}");
    }
}

/// One route per kind of gate, a route that reads the principal, and the
/// sign-in.
fn routes(
    gates: &AuthzGates,
    service: &AuthnService<MockIdentityStore, MockFactorStore>,
    served: &Arc<AtomicUsize>,
    registry: RegistryDouble,
) -> Router<Stacked<SessionOnly>> {
    let page = || {
        let served = served.clone();
        move || {
            served.fetch_add(1, Ordering::SeqCst);
            async { "ok" }
        }
    };
    let principal = {
        let served = served.clone();
        move |_: AuthPrincipal| {
            served.fetch_add(1, Ordering::SeqCst);
            async { "ok" }
        }
    };
    let to_login = AuthGate::authenticated().redirect_to("/login", "next");
    let signed_in = AuthGate::predicate(
        |session| Box::pin(async move { session.is_authenticated().await }),
        StatusCode::FORBIDDEN,
    );
    let routes: Router<Stacked<SessionOnly>> = Router::new()
        .route(
            "/authenticated",
            get(page()).gate(AuthGate::authenticated()),
        )
        .route("/redirect", get(page()).gate(to_login))
        .route("/predicate", get(page()).gate(signed_in))
        .route(
            "/live",
            get(page()).gate(AuthGate::live(service.session_validator())),
        )
        .route("/principal", get(principal))
        .route(
            "/login",
            get(move |session: AuthSession| {
                let registry = registry.clone();
                async move {
                    let user = axess::testing::user("alice");
                    session
                        .set_authenticated(
                            user,
                            axess::testing::tenant("acme"),
                            MockClock::reference_time(),
                        )
                        .await;
                    let key = session.session_key().await;
                    registry
                        .register(&user, &key, axess::Admission::immediate())
                        .await
                        .unwrap();
                    "in"
                }
            }),
        );
    axess::route_gate!(routes, "/docs/{id}",
        get(page()) => require_authz!(gates, "View", "Doc:{id}"),
    )
}

/// `routes` inside `sessions`, with CSRF opted out by name.
fn serve(routes: Router<Stacked<SessionOnly>>, sessions: Sessions<Rows>) -> Router {
    let stack = axess::AuthStack::new((), axess::testing::test_edge());
    let routes = stack
        .session_without_csrf(routes)
        .sessions(sessions, axess::SessionPrincipals::session())
        .expect("the test's session settings stand");
    stack
        .edge(routes)
        .serve()
        .into_test_router(std::net::SocketAddr::from(([127, 0, 0, 1], 40_000)))
}

async fn sign_in(app: &Router) -> String {
    let request = Request::get("/login").body(Body::empty()).unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let cookie = response.headers()[header::SET_COOKIE].to_str().unwrap();
    cookie.split(';').next().unwrap().to_owned()
}

/// The decision events so far whose fields hold `needle`.
fn decisions(capture: &TracingCapture, needle: &str) -> usize {
    capture
        .events()
        .iter()
        .filter(|e| e.target == "axess::authz::decision" && e.message.contains(needle))
        .count()
}

// ── The providers ───────────────────────────────────────────────────────────

/// The person the outage hit gets a 503 and, with the same request, the page:
/// a provider that did not answer once takes nothing away.
#[tokio::test]
async fn the_request_an_entity_provider_failed_passes_the_second_time() {
    let world = World::new(OPEN_DOCUMENTS).await;
    let capture = TracingCapture::install();

    world.entities.plan(Behaviour::Fails, 1);
    world.assert_undecided("/docs/open").await;
    assert_eq!(decisions(&capture, "decision=undecided"), 1);
    assert_eq!(decisions(&capture, "reason=entity_provider_error"), 1);
    assert_eq!(decisions(&capture, "decision=deny"), 0);

    assert_eq!(world.get("/docs/open").await.status, StatusCode::OK);
    assert_eq!(decisions(&capture, "decision=allow"), 1);
}

#[tokio::test]
async fn the_request_a_context_provider_failed_passes_the_second_time() {
    let world = World::new(OPEN_DOCUMENTS).await;
    let capture = TracingCapture::install();

    world.context.plan(Behaviour::Fails, 1);
    world.assert_undecided("/docs/open").await;
    assert_eq!(decisions(&capture, "decision=undecided"), 1);
    assert_eq!(decisions(&capture, "reason=context_error"), 1);
    assert_eq!(decisions(&capture, "decision=deny"), 0);

    assert_eq!(world.get("/docs/open").await.status, StatusCode::OK);
}

/// Whatever the policies say, and whichever provider errs, as a denial or as
/// a failure, with or without a cache around it: nothing is let through.
#[tokio::test]
async fn an_erring_provider_never_lets_a_request_through() {
    let policies = [
        "permit (principal, action, resource);",
        "permit (principal, action, resource) when { !context.blocked };",
        "forbid (principal, action, resource);",
        OPEN_DOCUMENTS,
    ];
    let errors = [
        (Behaviour::Denies, StatusCode::FORBIDDEN),
        (Behaviour::Fails, StatusCode::SERVICE_UNAVAILABLE),
    ];
    for policy in policies {
        for cached in [false, true] {
            for (behaviour, status) in errors {
                for of_entities in [true, false] {
                    let case = format!("{policy:?} {cached} {behaviour:?} {of_entities}");
                    let world = World::build(policy, UnknownLiveness::Accept, cached).await;
                    let script = if of_entities {
                        &world.entities
                    } else {
                        &world.context
                    };
                    script.plan(behaviour, 1);
                    assert_eq!(world.get("/docs/open").await.status, status, "{case}");
                    assert_eq!(world.served.load(Ordering::SeqCst), 0, "{case}");
                }
            }
        }
    }
}

/// A denial is counted as one and an outage as another: the count of refusals
/// does not rise with the outages, nor the other way round.
#[tokio::test]
async fn the_decision_events_count_denials_and_undecided_checks_apart() {
    let world = World::new(OPEN_DOCUMENTS).await;
    let capture = TracingCapture::install();

    for path in ["/docs/closed", "/docs/missing"] {
        assert_eq!(world.get(path).await.status, StatusCode::FORBIDDEN);
    }
    world.context.plan(Behaviour::Denies, 1);
    assert_eq!(world.get("/docs/open").await.status, StatusCode::FORBIDDEN);
    world.entities.plan(Behaviour::Fails, 3);
    for _ in 0..3 {
        world.assert_undecided("/docs/open").await;
    }
    world.context.plan(Behaviour::Fails, 2);
    for _ in 0..2 {
        world.assert_undecided("/docs/open").await;
    }
    assert_eq!(world.get("/docs/open").await.status, StatusCode::OK);

    assert_eq!(decisions(&capture, "decision=deny"), 3);
    assert_eq!(decisions(&capture, "reason=entity_provider_denied"), 1);
    assert_eq!(decisions(&capture, "reason=context_denied"), 1);
    assert_eq!(decisions(&capture, "decision=undecided"), 5);
    assert_eq!(decisions(&capture, "decision=allow"), 1);
}

/// A record that does not exist, which the provider denies, and one the
/// policies forbid get one answer, whatever else fails while they are asked,
/// and the context provider is asked for both.
#[tokio::test]
async fn a_missing_record_is_answered_as_a_forbidden_one() {
    let world = World::new(OPEN_DOCUMENTS).await;
    for (context, status) in [
        (Behaviour::Answers, StatusCode::FORBIDDEN),
        (Behaviour::Denies, StatusCode::FORBIDDEN),
        (Behaviour::Fails, StatusCode::SERVICE_UNAVAILABLE),
    ] {
        let before = world.context.asked();
        world.context.plan(context, 1);
        let forbidden = world.get("/docs/closed").await;
        let asked = world.context.asked();
        world.context.plan(context, 1);
        let missing = world.get("/docs/missing").await;

        assert_eq!(forbidden.status, status, "{context:?}");
        assert_eq!(missing, forbidden, "{context:?}");
        assert_eq!(asked - before, 1, "{context:?}");
        assert_eq!(world.context.asked() - asked, 1, "{context:?}");
    }
    world.entities.plan(Behaviour::Fails, 2);
    let forbidden = world.get("/docs/closed").await;
    assert_eq!(world.get("/docs/missing").await, forbidden);
    assert_eq!(forbidden.status, StatusCode::SERVICE_UNAVAILABLE);
}

// ── The session ─────────────────────────────────────────────────────────────

/// A registry that does not answer the validator: both gates that ask it
/// answer 503, the session is neither ended nor recorded as ended, and the
/// same cookie passes once the registry answers.
#[tokio::test]
async fn a_registry_that_does_not_answer_the_validator_ends_no_session() {
    let world = World::new(OPEN_DOCUMENTS).await;
    let capture = TracingCapture::install();

    world.registry_down.store(true, Ordering::SeqCst);
    world.assert_undecided("/live").await;
    assert_eq!(decisions(&capture, "decision="), 0, "it asks no policy");
    world.assert_undecided("/docs/open").await;
    assert_eq!(decisions(&capture, "reason=session_unverified"), 1);
    assert_eq!(decisions(&capture, "decision=undecided"), 1);
    assert_eq!(decisions(&capture, "decision=deny"), 0);
    assert_eq!(world.entities.asked(), 0, "nothing is asked for no one");

    world.registry_down.store(false, Ordering::SeqCst);
    for path in ["/live", "/docs/open"] {
        assert_eq!(world.get(path).await.status, StatusCode::OK, "{path}");
    }
}

/// Every route a guest would be refused on, however it refuses one.
const FOR_THE_SIGNED_IN: [&str; 6] = [
    "/authenticated",
    "/redirect",
    "/predicate",
    "/live",
    "/principal",
    "/docs/open",
];

/// The session layer could not ask the registry, and rejects such a session:
/// no gate says that the person is signed out.
#[tokio::test]
async fn no_gate_calls_a_session_signed_out_that_the_registry_could_not_judge() {
    let world = World::build(OPEN_DOCUMENTS, UnknownLiveness::Reject, false).await;
    world.registry_down.store(true, Ordering::SeqCst);
    for path in FOR_THE_SIGNED_IN {
        world.assert_undecided(path).await;
    }
    world.registry_down.store(false, Ordering::SeqCst);
    for path in FOR_THE_SIGNED_IN {
        assert_eq!(world.get(path).await.status, StatusCode::OK, "{path}");
    }
}

/// The same for a session store that does not answer.
#[tokio::test]
async fn no_gate_calls_a_session_signed_out_that_the_store_could_not_load() {
    let world = World::new(OPEN_DOCUMENTS).await;
    *world.rows.lock().unwrap() = Some(LoadError::Down);
    for path in FOR_THE_SIGNED_IN {
        world.assert_undecided(path).await;
    }
    *world.rows.lock().unwrap() = None;
    for path in FOR_THE_SIGNED_IN {
        assert_eq!(world.get(path).await.status, StatusCode::OK, "{path}");
    }
}

/// A row that does not read never will: its owner signs in again, and is not
/// told to retry.
#[tokio::test]
async fn a_session_whose_row_does_not_read_is_signed_out() {
    let world = World::new(OPEN_DOCUMENTS).await;
    *world.rows.lock().unwrap() = Some(LoadError::Unreadable);
    for path in ["/authenticated", "/live", "/principal", "/docs/open"] {
        let answer = world.get(path).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{path}");
    }
    let redirected = world.get("/redirect").await;
    assert_eq!(redirected.status, StatusCode::TEMPORARY_REDIRECT);
}

/// A request without a session is a guest's, outage or not: nothing had to be
/// asked about it.
#[tokio::test]
async fn a_request_without_a_cookie_is_a_guests_during_an_outage() {
    let world = World::build(OPEN_DOCUMENTS, UnknownLiveness::Reject, false).await;
    world.registry_down.store(true, Ordering::SeqCst);
    *world.rows.lock().unwrap() = Some(LoadError::Down);
    let request = Request::get("/authenticated").body(Body::empty()).unwrap();
    let response = world.app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}
