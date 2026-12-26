//! A request whose service moved the registry entry itself (a session layer
//! without a registry) and whose rotation the store then fails, answers twice,
//! or is overtaken by a live gate: the entry this request moved is its own, not
//! another request's.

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
    LayerSessionEnded, SessionData, SessionEndAudit, SessionKey, layer::Sessions,
};
use axess_core::stack::{AuthGate, prelude::*};
use axess_core::testing::AuthSessionTestExt;
use axess_core::testing::fixtures as common;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_core::testing::registry_double::{RegistryCall, RegistryDouble, Step};
use axum::{
    Router,
    body::Body,
    http::{Request, header},
    routing::get,
};
use tokio::sync::Notify;
use tower::ServiceExt;

type Service = RequestAuthnService<MockIdentityStore, MockFactorStore>;

fn alice() -> UserId {
    common::uid("u1")
}

#[derive(Debug, thiserror::Error)]
#[error("the store did not answer")]
struct Unanswered;

/// A memory store that can be down, and that can lose a rotation between its
/// two steps: the old row is removed and the write of the new one fails, as the
/// Valkey store's does on a cluster whose two keys lie in different slots.
#[derive(Clone)]
struct TwoStepStore {
    inner: MemorySessionStore,
    down: Arc<AtomicBool>,
    loses_rotation: Arc<AtomicBool>,
}

impl TwoStepStore {
    fn answers(&self) -> Result<(), Unanswered> {
        if self.down.load(Ordering::SeqCst) {
            Err(Unanswered)
        } else {
            Ok(())
        }
    }

    /// Lose a rotation of the session under `old` when one is to be lost: its
    /// row is gone, and the store has not answered.
    async fn lose_rotation(&self, old: &SessionKey) -> Result<(), Unanswered> {
        if !self.loses_rotation.swap(false, Ordering::SeqCst) {
            return Ok(());
        }
        self.inner.delete(old).await.map_err(|_| Unanswered)?;
        Err(Unanswered)
    }
}

impl SessionStore for TwoStepStore {
    type Error = Unanswered;

    fn is_unreadable_row(_: &Self::Error) -> bool {
        // The store did not answer, which says nothing about a row.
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
        // The step that rotates a session under a layer without a registry
        // puts the trace of the move in the old row's place.
        if data.custom.get("axess.session.moved").is_some() {
            self.lose_rotation(key).await?;
        }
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
        self.lose_rotation(old).await?;
        self.inner
            .cycle_if_revision(old, new, data, ttl, require_old, expected_revision)
            .await
            .map_err(|_| Unanswered)
    }

    async fn prune_expired(&self) -> Result<u64, Unanswered> {
        self.inner.prune_expired().await.map_err(|_| Unanswered)
    }
}

/// The reasons the layer recorded.
#[derive(Default)]
struct Ends(Mutex<Vec<&'static str>>);

impl Ends {
    fn reasons(&self) -> Vec<&'static str> {
        self.0.lock().unwrap().clone()
    }
}

impl SessionEndAudit for Ends {
    fn session_ended<'a>(
        &'a self,
        ended: &'a LayerSessionEnded,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        self.0.lock().unwrap().push(ended.reason.as_str());
        Box::pin(async { Ok(()) })
    }
}

/// Who holds the registry the sessions stand in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Registry {
    LayerAndService,
    ServiceOnly,
}

#[derive(Default)]
struct Midway {
    moved: Notify,
    answers: Notify,
}

struct World {
    app: Router,
    registry: RegistryDouble,
    store: TwoStepStore,
    ends: Arc<Ends>,
    midway: Arc<Midway>,
    /// The next move reaches the registry twice: the answer of the first is
    /// lost with its connection, and the client sends the command again.
    move_sent_twice: Arc<AtomicBool>,
}

#[derive(Clone, Default)]
struct Browser {
    jar: Option<String>,
    cookie_set: bool,
}

impl World {
    fn new(held_by: Registry) -> Self {
        let clock = common::test_clock();
        let move_sent_twice = Arc::new(AtomicBool::new(false));
        let twice = move_sent_twice.clone();
        let registry =
            RegistryDouble::over(MemorySessionRegistry::new().with_clock(Arc::new(clock.clone())))
                .before(move |call, inner| {
                    let twice = twice.clone();
                    async move {
                        if let RegistryCall::MoveSession { user, old, new } = call
                            && twice.swap(false, Ordering::SeqCst)
                        {
                            let _ = inner.move_session(&user, &old, &new).await;
                        }
                        Step::Forward
                    }
                });
        let store = TwoStepStore {
            inner: MemorySessionStore::new().with_clock(Arc::new(clock.clone())),
            down: Arc::default(),
            loses_rotation: Arc::default(),
        };
        let identity = MockIdentityStore::new()
            .with_clock(clock.clone())
            .with_tenant(common::test_tenant())
            .with_user(common::test_user("u1", "alice"));
        let svc: Arc<Service> = Arc::new(
            AuthnService::builder(identity, MockFactorStore::new())
                .with_clock(clock.clone())
                .with_registry(registry.clone())
                .build()
                .with_audit_context(RequestAudit::for_test(AuditContext::default())),
        );
        let ends = Arc::new(Ends::default());
        let sink: Arc<dyn SessionEndAudit> = ends.clone();
        let key = axess_core::testing::test_signing_key(61);
        let layer = match held_by {
            Registry::LayerAndService => {
                Sessions::new(store.clone(), key, registry.clone().handle(), sink)
                    .with_clock(clock.clone())
            }
            Registry::ServiceOnly => Sessions::without_registry_insecure(store.clone(), key, sink)
                .with_clock(clock.clone()),
        }
        .with_secure(false);
        let midway = Arc::new(Midway::default());

        let log_in = {
            let registry = registry.clone();
            move |session: AuthSession| async move {
                session
                    .set_authenticated(alice(), common::tid("t1"), clock.now())
                    .await;
                let key = session.session_key().await;
                registry
                    .register(&alice(), &key, axess_core::Admission::immediate())
                    .await
                    .unwrap();
                "in"
            }
        };
        let rotate = {
            let svc = svc.clone();
            move |session: AuthSession| async move {
                match svc.rotate_session(&session).await {
                    Ok(()) => "rotated",
                    Err(_) => "refused",
                }
            }
        };
        let rotate_in_an_outage = {
            let (svc, down) = (svc.clone(), store.down.clone());
            move |session: AuthSession| async move {
                let rotated = svc.rotate_session(&session).await.is_ok();
                down.store(true, Ordering::SeqCst);
                if rotated { "rotated" } else { "refused" }
            }
        };
        let rotate_then_wait = {
            let (svc, midway) = (svc.clone(), midway.clone());
            move |session: AuthSession| async move {
                let rotated = svc.rotate_session(&session).await.is_ok();
                midway.moved.notify_one();
                midway.answers.notified().await;
                if rotated { "rotated" } else { "refused" }
            }
        };
        let app = common::serve_session_only(
            Router::new()
                .route("/login", get(log_in))
                .route("/rotate", get(rotate))
                .route("/rotate-in-an-outage", get(rotate_in_an_outage))
                .route("/rotate-then-wait", get(rotate_then_wait))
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
            midway,
            move_sent_twice,
        }
    }

    async fn get(&self, browser: &mut Browser, path: &str) -> String {
        let mut request = Request::get(path);
        if let Some(cookie) = browser.jar.as_deref() {
            request = request.header(header::COOKIE, cookie);
        }
        let request = request.body(Body::empty()).unwrap();
        let answer = self.app.clone().oneshot(request).await.unwrap();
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

    async fn held(&self) -> usize {
        let held = self.registry.inner().active_sessions(&alice()).await;
        held.unwrap().len()
    }
}

/// The store removes the old row and fails to write the new one. The session
/// is gone, and nobody else rotated it: its ending is recorded, no entry stays,
/// and the client's cookie is replaced, whoever moves the registry entry.
#[tokio::test]
async fn a_rotation_the_store_lost_midway_is_recorded() {
    for held_by in [Registry::LayerAndService, Registry::ServiceOnly] {
        let w = World::new(held_by);
        let mut b = Browser::default();
        assert_eq!(w.get(&mut b, "/login").await, "in");
        w.store.loses_rotation.store(true, Ordering::SeqCst);
        assert_eq!(w.get(&mut b, "/rotate").await, "rotated");

        assert_eq!(
            w.ends.reasons(),
            vec!["session_rotation_failed"],
            "{held_by:?}: the session is gone, so its ending is recorded"
        );
        assert!(b.cookie_set, "{held_by:?}: the cookie is replaced");
        assert_eq!(w.held().await, 0, "{held_by:?}");
    }
}

/// The store does not answer while a session that asked the service for a
/// rotation is written. The session is kept as it was stored, so it is there
/// once the store answers, whoever moves the registry entry.
#[tokio::test]
async fn a_session_kept_through_an_outage_keeps_the_entry_the_service_moved() {
    for held_by in [Registry::LayerAndService, Registry::ServiceOnly] {
        let w = World::new(held_by);
        let mut b = Browser::default();
        assert_eq!(w.get(&mut b, "/login").await, "in");
        assert_eq!(w.get(&mut b, "/rotate-in-an-outage").await, "rotated");
        assert!(!b.cookie_set, "{held_by:?}: the client keeps its cookie");
        w.store.down.store(false, Ordering::SeqCst);

        assert_eq!(w.held().await, 1, "{held_by:?}: still held");
        assert_eq!(w.get(&mut b, "/valid").await, "valid", "{held_by:?}");
        assert_eq!(w.ends.reasons(), Vec::<&str>::new(), "{held_by:?}");
    }
}

/// The client of the registry sends a move again when its connection closed
/// before the answer came. The second finds the entry moved, by this very
/// request: the rotation stands.
#[tokio::test]
async fn a_move_the_registry_got_twice_is_the_requests_own() {
    let w = World::new(Registry::ServiceOnly);
    let mut b = Browser::default();
    assert_eq!(w.get(&mut b, "/login").await, "in");
    w.move_sent_twice.store(true, Ordering::SeqCst);

    assert_eq!(w.get(&mut b, "/rotate").await, "rotated");
    assert_eq!(w.get(&mut b, "/valid").await, "valid");
    assert_eq!(w.held().await, 1);
    assert_eq!(w.ends.reasons(), Vec::<&str>::new());
}

/// A request behind a live gate arrives while another request of the browser
/// has moved the entry and not yet the row. It is refused and ends nothing: the
/// session goes on under the first request's cookie.
#[tokio::test]
async fn a_live_gate_between_the_two_moves_of_a_rotation_ends_nothing() {
    let w = Arc::new(World::new(Registry::ServiceOnly));
    let mut b = Browser::default();
    assert_eq!(w.get(&mut b, "/login").await, "in");
    let rotating = {
        let (w, mut tab) = (w.clone(), b.clone());
        tokio::spawn(async move {
            let answer = w.get(&mut tab, "/rotate-then-wait").await;
            (answer, tab)
        })
    };
    w.midway.moved.notified().await;
    let mut other = b.clone();
    w.get(&mut other, "/valid").await;
    w.midway.answers.notify_one();
    let (answer, mut tab) = rotating.await.unwrap();

    assert_eq!(answer, "rotated");
    assert_eq!(w.ends.reasons(), Vec::<&str>::new(), "nobody ended it");
    assert_eq!(w.held().await, 1);
    assert_eq!(w.get(&mut tab, "/valid").await, "valid");
}
