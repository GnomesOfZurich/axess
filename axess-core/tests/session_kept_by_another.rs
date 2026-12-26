//! What becomes of a session, and of its registry entries, when a request
//! that carries it cannot rotate or end it: another request rotated it
//! meanwhile, the store failed, or the audit sink did.

#![cfg(all(feature = "testing", feature = "memory"))]

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axess_core::Clock;
use axess_core::authn::ids::UserId;
use axess_core::authn::service::{AuthnService, RequestAuthnService};
use axess_core::authn::{AuditContext, RequestAudit};
use axess_core::session::extractor::AuthSession;
use axess_core::session::store::{
    ConditionalUpdate, CycleOutcome, MemorySessionRegistry, MemorySessionStore, SessionRegistry,
    SessionStore,
};
use axess_core::session::{
    LayerSessionEnded, SessionData, SessionEndAudit, SessionKey, SigningKey, layer::Sessions,
};
use axess_core::stack::{AuthGate, prelude::*};
use axess_core::testing::AuthSessionTestExt;
use axess_core::testing::fixtures as common;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode, header},
    routing::get,
};
use tokio::sync::Notify;
use tower::ServiceExt;

const KEY: [u8; 32] = [
    3, 9, 7, 1, 8, 2, 8, 1, 8, 2, 8, 4, 5, 9, 0, 4, 5, 2, 3, 5, 3, 6, 0, 2, 8, 7, 4, 7, 1, 3, 5, 6,
];

type Service = RequestAuthnService<MockIdentityStore, MockFactorStore>;

fn alice() -> UserId {
    common::uid("u1")
}

fn bob() -> UserId {
    common::uid("u2")
}

/// A place a request waits at: it says it is there, then waits to be let go.
#[derive(Default)]
struct Gate {
    entered: Notify,
    open: Notify,
}

impl Gate {
    async fn wait(&self) {
        self.entered.notify_one();
        self.open.notified().await;
    }
}

#[derive(Debug, thiserror::Error)]
#[error("the store did not answer")]
struct Unanswered;

/// A memory store that can be down, whose rotations can fail, and whose next
/// rotation can hang and then fail, as a call that ran into its timeout.
#[derive(Clone)]
struct FaultyStore {
    inner: MemorySessionStore,
    down: Arc<AtomicBool>,
    no_rotation: Arc<AtomicBool>,
    next_rotation_hangs: Arc<AtomicBool>,
    hung: Arc<Gate>,
}

impl FaultyStore {
    fn answers(&self) -> Result<(), Unanswered> {
        if self.down.load(Ordering::SeqCst) {
            Err(Unanswered)
        } else {
            Ok(())
        }
    }
}

impl SessionStore for FaultyStore {
    type Error = Unanswered;

    fn is_unreadable_row(_: &Unanswered) -> bool {
        false
    }

    async fn find_sessions_for_user(
        &self,
        user: &UserId,
        limit: usize,
    ) -> Result<Vec<(SessionKey, SessionData)>, Unanswered> {
        self.answers()?;
        self.inner
            .find_sessions_for_user(user, limit)
            .await
            .map_err(|_| Unanswered)
    }

    async fn load(&self, key: &SessionKey) -> Result<Option<SessionData>, Unanswered> {
        self.answers()?;
        self.inner.load(key).await.map_err(|_| Unanswered)
    }

    async fn save(
        &self,
        key: &SessionKey,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<(), Unanswered> {
        self.answers()?;
        self.inner
            .save(key, data, ttl)
            .await
            .map_err(|_| Unanswered)
    }

    async fn delete(&self, key: &SessionKey) -> Result<(), Unanswered> {
        self.answers()?;
        self.inner.delete(key).await.map_err(|_| Unanswered)
    }

    async fn update(
        &self,
        key: &SessionKey,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<bool, Unanswered> {
        self.answers()?;
        self.inner
            .update(key, data, ttl)
            .await
            .map_err(|_| Unanswered)
    }

    async fn update_if_revision(
        &self,
        key: &SessionKey,
        expected_revision: u64,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<ConditionalUpdate, Unanswered> {
        self.answers()?;
        self.inner
            .update_if_revision(key, expected_revision, data, ttl)
            .await
            .map_err(|_| Unanswered)
    }

    async fn cycle(
        &self,
        old: &SessionKey,
        new: &SessionKey,
        data: &SessionData,
        ttl: Duration,
        require_old: bool,
    ) -> Result<CycleOutcome, Unanswered> {
        self.answers()?;
        if self.no_rotation.load(Ordering::SeqCst) {
            return Err(Unanswered);
        }
        self.inner
            .cycle(old, new, data, ttl, require_old)
            .await
            .map_err(|_| Unanswered)
    }

    async fn cycle_if_revision(
        &self,
        old: &SessionKey,
        new: &SessionKey,
        data: &SessionData,
        ttl: Duration,
        require_old: bool,
        expected_revision: u64,
    ) -> Result<CycleOutcome, Unanswered> {
        self.answers()?;
        if self.no_rotation.load(Ordering::SeqCst) {
            return Err(Unanswered);
        }
        if self.next_rotation_hangs.swap(false, Ordering::SeqCst) {
            self.hung.wait().await;
            return Err(Unanswered);
        }
        self.inner
            .cycle_if_revision(old, new, data, ttl, require_old, expected_revision)
            .await
            .map_err(|_| Unanswered)
    }

    async fn prune_expired(&self) -> Result<u64, Unanswered> {
        self.inner.prune_expired().await.map_err(|_| Unanswered)
    }
}

/// The reasons the layer recorded, and whether the sink answers.
#[derive(Default)]
struct Ends {
    reasons: Mutex<Vec<&'static str>>,
    failing: AtomicBool,
}

impl Ends {
    fn reasons(&self) -> Vec<&'static str> {
        self.reasons.lock().unwrap().clone()
    }
}

impl SessionEndAudit for Ends {
    fn session_ended<'a>(
        &'a self,
        ended: &'a LayerSessionEnded,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            if self.failing.load(Ordering::SeqCst) {
                return Err("sink down".to_owned());
            }
            self.reasons.lock().unwrap().push(ended.reason.as_str());
            Ok(())
        })
    }
}

/// Who holds the registry the sessions stand in.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Registry {
    /// The session layer and the service.
    LayerAndService,
    /// The service alone, under a layer without one: `/valid` stands behind
    /// `AuthGate::live`.
    ServiceOnly,
}

struct World {
    app: Router,
    registry: MemorySessionRegistry,
    store: FaultyStore,
    ends: Arc<Ends>,
    gate: Arc<Gate>,
}

#[derive(Clone, Default)]
struct Browser {
    jar: Option<String>,
    cookie_set: bool,
    status: Option<StatusCode>,
}

impl World {
    fn new(held_by: Registry) -> Self {
        let clock = common::test_clock();
        let registry = MemorySessionRegistry::new().with_clock(Arc::new(clock.clone()));
        let store = FaultyStore {
            inner: MemorySessionStore::new().with_clock(Arc::new(clock.clone())),
            down: Arc::default(),
            no_rotation: Arc::default(),
            next_rotation_hangs: Arc::default(),
            hung: Arc::default(),
        };
        let identity = MockIdentityStore::new()
            .with_clock(clock.clone())
            .with_tenant(common::test_tenant())
            .with_user(common::test_user("u1", "alice"))
            .with_user(common::test_user("u2", "bob"));
        let svc: Arc<Service> = Arc::new(
            AuthnService::builder(identity, MockFactorStore::new())
                .with_clock(clock.clone())
                .with_registry(registry.clone())
                .build()
                .with_audit_context(RequestAudit::for_test(AuditContext::default())),
        );
        let ends = Arc::new(Ends::default());
        let sink: Arc<dyn SessionEndAudit> = ends.clone();
        let key = SigningKey::try_from(KEY).unwrap();
        let layer = match held_by {
            Registry::LayerAndService => {
                Sessions::new(store.clone(), key, registry.clone().handle(), sink)
                    .with_clock(clock.clone())
            }
            Registry::ServiceOnly => Sessions::without_registry_insecure(store.clone(), key, sink)
                .with_clock(clock.clone()),
        }
        .with_secure(false);
        let gate = Arc::new(Gate::default());

        let (login_registry, login_clock) = (registry.clone(), clock);
        let (rotate, slow_rotate, impersonate) = (svc.clone(), svc.clone(), svc.clone());
        let (rotate_gate, impersonate_gate) = (gate.clone(), gate.clone());
        let outage = store.down.clone();
        let app = common::serve_session_only(
            Router::new()
                .route(
                    "/login",
                    get(move |s: AuthSession| {
                        let (registry, now) = (login_registry.clone(), login_clock.now());
                        async move {
                            s.set_authenticated(alice(), common::tid("t1"), now).await;
                            let key = s.session_key().await;
                            registry
                                .register(&alice(), &key, axess_core::Admission::immediate())
                                .await
                                .unwrap();
                            "in"
                        }
                    }),
                )
                .route(
                    "/rotate",
                    get(move |s: AuthSession| async move {
                        match rotate.rotate_session(&s).await {
                            Ok(()) => "rotated",
                            Err(_) => "refused",
                        }
                    }),
                )
                .route(
                    "/wait-then-rotate",
                    get(move |s: AuthSession| async move {
                        rotate_gate.wait().await;
                        match slow_rotate.rotate_session(&s).await {
                            Ok(()) => "rotated",
                            Err(_) => "refused",
                        }
                    }),
                )
                .route(
                    "/wait-then-impersonate",
                    get(move |s: AuthSession| async move {
                        impersonate_gate.wait().await;
                        let admin = common::test_user("u1", "alice");
                        let target = common::test_user("u2", "bob");
                        match impersonate.begin_impersonation(&admin, &target, &s).await {
                            Ok(()) => "impersonating",
                            Err(_) => "refused",
                        }
                    }),
                )
                .route(
                    "/regenerate",
                    get(|s: AuthSession| async move {
                        s.regenerate().await;
                        "regenerated"
                    }),
                )
                .route(
                    "/regenerate-in-an-outage",
                    get(move |s: AuthSession| async move {
                        s.regenerate().await;
                        outage.store(true, Ordering::SeqCst);
                        "regenerated"
                    }),
                )
                .route(
                    "/whoami",
                    get(|s: AuthSession| async move {
                        if s.is_authenticated().await {
                            "user"
                        } else {
                            "guest"
                        }
                    }),
                )
                .route(
                    "/valid",
                    get(|| async { "valid" }).gate(AuthGate::live(svc.session_validator())),
                ),
            layer,
        );
        Self {
            app,
            registry,
            store,
            ends,
            gate,
        }
    }

    async fn get(&self, browser: &mut Browser, path: &str) -> String {
        let mut request = Request::get(path);
        if let Some(cookie) = browser.jar.as_deref() {
            request = request.header(header::COOKIE, cookie);
        }
        let answer = self
            .app
            .clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        browser.status = Some(answer.status());
        browser.cookie_set = false;
        if let Some(set) = answer.headers().get(header::SET_COOKIE) {
            let pair = set.to_str().unwrap().split(';').next().unwrap();
            browser.jar = Some(pair.to_owned());
            browser.cookie_set = true;
        }
        let body = axum::body::to_bytes(answer.into_body(), 1 << 16)
            .await
            .unwrap();
        String::from_utf8(body.to_vec()).unwrap()
    }

    async fn held(&self, user: &UserId) -> usize {
        self.registry.active_sessions(user).await.unwrap().len()
    }
}

/// Send `path` from a copy of `browser` in a task of its own.
fn send(
    w: &Arc<World>,
    browser: &Browser,
    path: &'static str,
) -> tokio::task::JoinHandle<(Browser, String)> {
    let (w, mut tab) = (w.clone(), browser.clone());
    tokio::spawn(async move {
        let body = w.get(&mut tab, path).await;
        (tab, body)
    })
}

/// Two tabs each ask the service for a rotation, and the second is through
/// before the first asks. The first is refused; nobody asked for the end of
/// the session, so it goes on under the second tab's cookie, whether the
/// layer or the service moves the entry.
#[tokio::test]
async fn a_rotation_that_lost_to_another_leaves_the_rotated_session() {
    for held_by in [Registry::LayerAndService, Registry::ServiceOnly] {
        let w = Arc::new(World::new(held_by));
        let mut first = Browser::default();
        assert_eq!(w.get(&mut first, "/login").await, "in");
        let slow = send(&w, &first, "/wait-then-rotate");
        w.gate.entered.notified().await;
        let mut second = first.clone();
        assert_eq!(w.get(&mut second, "/rotate").await, "rotated");
        assert!(second.cookie_set);
        w.gate.open.notify_one();
        let (first, _) = slow.await.unwrap();
        assert!(!first.cookie_set, "no cookie for a row that moved");

        assert_eq!(w.held(&alice()).await, 1, "the session is still held");
        assert_eq!(w.get(&mut second, "/valid").await, "valid");
        assert_eq!(w.ends.reasons(), Vec::<&str>::new(), "nothing ended");
    }
}

/// The live gate finds an impersonation whose administrator was cut off and
/// the audit sink does not answer: the session is kept as it was, and the
/// next request ends it for the reason it ends for.
#[tokio::test]
async fn an_ending_the_sink_refused_is_recorded_for_its_own_reason() {
    let w = World::new(Registry::ServiceOnly);
    let mut b = Browser::default();
    w.get(&mut b, "/login").await;
    w.gate.open.notify_one();
    assert_eq!(
        w.get(&mut b, "/wait-then-impersonate").await,
        "impersonating"
    );
    assert_eq!(w.get(&mut b, "/valid").await, "valid");
    w.registry.invalidate_user(&alice()).await.unwrap();

    w.ends.failing.store(true, Ordering::SeqCst);
    w.get(&mut b, "/valid").await;
    assert_eq!(b.status, Some(StatusCode::UNAUTHORIZED));
    assert_eq!(w.ends.reasons(), Vec::<&str>::new());
    assert!(!b.cookie_set, "the session is kept, and so is its cookie");

    w.ends.failing.store(false, Ordering::SeqCst);
    w.get(&mut b, "/valid").await;
    assert_eq!(b.status, Some(StatusCode::UNAUTHORIZED));
    assert_eq!(w.ends.reasons(), vec!["impersonation_not_registered"]);
    assert_eq!(w.held(&bob()).await, 0, "ended, so no longer listed");
}

/// The store cannot rotate and the audit sink does not answer: the session
/// stays as it was under its old cookie, its registry entry included.
#[tokio::test]
async fn a_failed_rotation_the_sink_refused_leaves_the_session_as_it_was() {
    let w = World::new(Registry::LayerAndService);
    let mut b = Browser::default();
    w.get(&mut b, "/login").await;
    w.store.no_rotation.store(true, Ordering::SeqCst);
    w.ends.failing.store(true, Ordering::SeqCst);
    w.get(&mut b, "/regenerate").await;
    assert!(!b.cookie_set, "the client keeps the cookie it had");
    w.store.no_rotation.store(false, Ordering::SeqCst);
    w.ends.failing.store(false, Ordering::SeqCst);

    assert_eq!(w.held(&alice()).await, 1, "the kept session is still held");
    assert_eq!(w.get(&mut b, "/whoami").await, "user");
    assert_eq!(w.ends.reasons(), Vec::<&str>::new());
}

/// The store does not answer at all while the session is to rotate: the
/// session is left to the store, unended, so it is there once it answers.
#[tokio::test]
async fn a_session_left_to_a_store_that_was_down_is_still_registered() {
    let w = World::new(Registry::LayerAndService);
    let mut b = Browser::default();
    w.get(&mut b, "/login").await;
    w.get(&mut b, "/regenerate-in-an-outage").await;
    assert!(!b.cookie_set, "the client keeps the cookie it had");
    w.store.down.store(false, Ordering::SeqCst);

    assert_eq!(w.held(&alice()).await, 1, "the kept session is still held");
    assert_eq!(w.get(&mut b, "/whoami").await, "user");
    assert_eq!(w.ends.reasons(), Vec::<&str>::new());
}

/// The first tab's rotation has read the row and hangs in the store; the
/// second tab's goes through; then the first one's call fails. The row is
/// gone because the second request moved it, so the first ends nothing.
#[tokio::test]
async fn a_rotation_that_fails_after_another_moved_the_row_ends_nothing() {
    let w = Arc::new(World::new(Registry::LayerAndService));
    let mut first = Browser::default();
    w.get(&mut first, "/login").await;
    w.store.next_rotation_hangs.store(true, Ordering::SeqCst);
    let slow = send(&w, &first, "/regenerate");
    w.store.hung.entered.notified().await;
    let mut second = first.clone();
    assert_eq!(w.get(&mut second, "/regenerate").await, "regenerated");
    assert!(second.cookie_set);
    w.store.hung.open.notify_one();
    slow.await.unwrap();

    assert_eq!(w.ends.reasons(), Vec::<&str>::new(), "nothing ended");
    assert_eq!(w.held(&alice()).await, 1, "the session is still held");
    assert_eq!(w.get(&mut second, "/whoami").await, "user");
}

/// An impersonation begun on a session another request rotated meanwhile is
/// refused: no entry of it is there, also under a layer without a registry,
/// and the administrator's own session goes on under the other's cookie.
#[tokio::test]
async fn an_impersonation_never_stored_leaves_no_entry_without_a_layer_registry() {
    let w = Arc::new(World::new(Registry::ServiceOnly));
    let mut first = Browser::default();
    w.get(&mut first, "/login").await;
    let slow = send(&w, &first, "/wait-then-impersonate");
    w.gate.entered.notified().await;
    let mut second = first.clone();
    assert_eq!(w.get(&mut second, "/rotate").await, "rotated");
    w.gate.open.notify_one();
    let (first, answer) = slow.await.unwrap();
    assert_eq!(answer, "refused");
    assert!(!first.cookie_set, "nobody holds the impersonation");

    assert_eq!(w.held(&bob()).await, 0, "the target's");
    assert_eq!(w.held(&alice()).await, 1, "the administrator's own");
    assert_eq!(w.get(&mut second, "/valid").await, "valid");
}
