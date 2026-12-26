//! A request that brings a session nobody could check runs as a guest's, and
//! that guest never takes the session's place: whatever the handler does,
//! nothing is stored, the client's cookies stay as they are, and the person
//! is signed in again once the store or the registry answers.

#![cfg(feature = "testing")]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axess_clock::testing::MockClock;
use axess_core::authn::ids::UserId;
use axess_core::authn::service::{AuthnService, RequestAuthnService};
use axess_core::authn::{AuditContext, AuthnError, RequestAudit};
use axess_core::middleware::csrf::{
    CsrfConfig, CsrfFormToken, DEFAULT_CSRF_HEADER, FALLBACK_CSRF_COOKIE,
};
use axess_core::session::store::{
    ConditionalUpdate, CycleOutcome, MemorySessionRegistry, MemorySessionStore, SessionRegistry,
    SessionStore,
};
use axess_core::session::{SessionData, SessionKey, UnknownLiveness, layer::Sessions};
use axess_core::stack::prelude::*;
use axess_core::stack::{AuthGate, Guarded, Stacked};
use axess_core::testing::fixtures as common;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_core::testing::registry_double::{RegistryDouble, RegistryOp, Step};
use axess_core::testing::{AuthSessionTestExt, RecordingMetrics};
use axess_core::{AuthSession, ReadOnlySession};
use axess_testing::mock_tracing::TracingCapture;
use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
    response::IntoResponse,
    routing::get,
};
use tower::ServiceExt;

// ── What can fail ───────────────────────────────────────────────────────────

#[derive(Debug, thiserror::Error)]
#[error("the session store did not answer")]
struct StoreDown;

/// A memory store that counts its writes, and whose next loads can be made to
/// fail: it answers everything else meanwhile, as one that has recovered by
/// the time the response is written.
#[derive(Clone)]
struct Rows {
    inner: MemorySessionStore,
    failing_loads: Arc<AtomicUsize>,
    writes: Arc<AtomicUsize>,
}

impl Rows {
    fn write(&self) {
        self.writes.fetch_add(1, Ordering::SeqCst);
    }
}

impl SessionStore for Rows {
    type Error = StoreDown;

    fn is_unreadable_row(_: &StoreDown) -> bool {
        false
    }

    async fn load(&self, key: &SessionKey) -> Result<Option<SessionData>, StoreDown> {
        let failing = |left: usize| left.checked_sub(1);
        if self
            .failing_loads
            .try_update(Ordering::SeqCst, Ordering::SeqCst, failing)
            .is_ok()
        {
            return Err(StoreDown);
        }
        let Ok(row) = self.inner.load(key).await;
        Ok(row)
    }

    async fn save(
        &self,
        key: &SessionKey,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<(), StoreDown> {
        self.write();
        let Ok(()) = self.inner.save(key, data, ttl).await;
        Ok(())
    }

    async fn delete(&self, key: &SessionKey) -> Result<(), StoreDown> {
        self.write();
        let Ok(()) = self.inner.delete(key).await;
        Ok(())
    }

    async fn update(
        &self,
        key: &SessionKey,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<bool, StoreDown> {
        self.write();
        let Ok(updated) = self.inner.update(key, data, ttl).await;
        Ok(updated)
    }

    async fn update_if_revision(
        &self,
        key: &SessionKey,
        expected_revision: u64,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<ConditionalUpdate, StoreDown> {
        self.write();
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
    ) -> Result<CycleOutcome, StoreDown> {
        self.write();
        let Ok(outcome) = self.inner.cycle(old, new, data, ttl, require_old).await;
        Ok(outcome)
    }

    async fn prune_expired(&self) -> Result<u64, StoreDown> {
        let Ok(pruned) = self.inner.prune_expired().await;
        Ok(pruned)
    }

    async fn find_sessions_for_user(
        &self,
        user: &UserId,
        limit: usize,
    ) -> Result<Vec<(SessionKey, SessionData)>, StoreDown> {
        let Ok(found) = self.inner.find_sessions_for_user(user, limit).await;
        Ok(found)
    }
}

/// What does not answer while a request is loaded.
#[derive(Clone, Copy, Debug)]
enum Outage {
    Registry,
    Store,
}

const OUTAGES: [Outage; 2] = [Outage::Registry, Outage::Store];

// ── The application ─────────────────────────────────────────────────────────

type Service = RequestAuthnService<MockIdentityStore, MockFactorStore>;

/// A guarded application, and a browser signed in to it as alice.
struct World {
    app: Router,
    rows: Rows,
    registry: RegistryDouble,
    registry_down: Arc<AtomicBool>,
    metrics: Arc<RecordingMetrics>,
    jar: Mutex<BTreeMap<String, String>>,
}

/// What the browser is answered.
struct Answer {
    status: StatusCode,
    set_cookies: Vec<String>,
    retry_after: bool,
    body: String,
}

fn alice() -> UserId {
    common::uid("u1")
}

/// Sign `user` in on `session`, registered as a login registers it.
async fn sign_in(session: &AuthSession, registry: &RegistryDouble, user: UserId) {
    session
        .set_authenticated(user, common::tid("t1"), MockClock::reference_time())
        .await;
    let key = session.session_key().await;
    registry
        .inner()
        .register(&user, &key, axess_core::Admission::immediate())
        .await
        .unwrap();
}

async fn whoami(session: ReadOnlySession) -> &'static str {
    match session.snapshot().await {
        Some(snapshot) if snapshot.user_id == alice() => "alice",
        Some(_) => "another",
        None => "guest",
    }
}

/// What the application makes of a sign-out: `ended`, or the key and the user
/// of the session that was not.
async fn sign_out(service: &Service, session: &AuthSession) -> String {
    match service.logout(session).await {
        Ok(()) => "ended".to_owned(),
        Err(AuthnError::SessionNotEnded(session)) => {
            let user = session.user.map(|user| user.to_string());
            format!("{} {}", session.key, user.unwrap_or_default())
        }
        Err(other) => panic!("the audit store answers: {other}"),
    }
}

fn routes(registry: &RegistryDouble, service: Service) -> Router<Stacked<Guarded>> {
    let signing_in = |user: UserId| {
        let registry = registry.clone();
        get(move |session: AuthSession| async move {
            sign_in(&session, &registry, user).await;
            "in"
        })
    };
    let password = service.clone();
    Router::new()
        .route(
            "/sign-in-with-password",
            get(move |session: AuthSession| {
                let service = password.clone();
                async move {
                    let answer = service
                        .login_with_password("bob", "default", "Sample2+", &session)
                        .await;
                    match answer {
                        Ok(outcome) => format!("{outcome:?}").into_response(),
                        Err(AuthnError::SessionUnverified(error)) => error.into_response(),
                        Err(other) => panic!("{other}"),
                    }
                }
            }),
        )
        .route("/sign-in", signing_in(alice()))
        .route("/sign-in-as-bob", signing_in(common::uid("u2")))
        .route("/whoami", get(whoami).post(whoami))
        .route(
            "/form",
            get(|token: CsrfFormToken| async move { token.into_string() }),
        )
        .route(
            "/key",
            get(|session: ReadOnlySession| async move { session.session_key().await.to_string() }),
        )
        .route(
            "/write",
            get(|session: AuthSession| async move {
                assert!(session.set_custom("cart", serde_json::json!(1)).await);
                "written"
            }),
        )
        .route(
            "/rotate",
            get(|session: AuthSession| async move {
                session.regenerate().await;
                "rotated"
            }),
        )
        .route(
            "/sign-out",
            get(move |session: AuthSession| {
                let service = service.clone();
                async move { sign_out(&service, &session).await }
            }),
        )
        .route(
            "/clear",
            get(|session: AuthSession| async move {
                session.clear().await;
                "cleared"
            }),
        )
        .route(
            "/must",
            get(|session: AuthSession| async move {
                session.must_persist().await;
                "kept"
            }),
        )
        .route(
            "/gated",
            get(|| async { "in" }).gate(AuthGate::authenticated()),
        )
}

impl World {
    /// An application whose CSRF mints its token on every request, or only
    /// where a handler takes it.
    async fn new(mint_on_every_request: bool) -> Self {
        let clock = common::test_clock();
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
        let rows = Rows {
            inner: MemorySessionStore::new().with_clock(Arc::new(clock.clone())),
            failing_loads: Arc::default(),
            writes: Arc::default(),
        };
        let sessions = Sessions::new(
            rows.clone(),
            axess_core::testing::test_signing_key(42),
            registry.clone().handle(),
            axess_core::session::UnrecordedSessionEnds::insecure(),
        )
        .with_unknown_liveness(UnknownLiveness::Reject)
        .with_clock(clock.clone())
        .with_secure(false);
        let service = AuthnService::builder(
            MockIdentityStore::new().with_clock(clock.clone()),
            MockFactorStore::new(),
        )
        .with_clock(clock.clone())
        .with_registry(registry.clone())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
        let metrics = Arc::new(RecordingMetrics::default());
        let csrf = CsrfConfig::new([42u8; 32])
            .secure(false)
            .mint_on_every_request(mint_on_every_request)
            .with_metrics(axess_core::metrics::MetricSinks::all(metrics.clone()));
        let world = Self {
            app: common::serve_guarded(routes(&registry, service), csrf, sessions),
            rows,
            registry,
            registry_down,
            metrics,
            jar: Mutex::default(),
        };
        assert_eq!(world.get("/sign-in").await.body, "in");
        assert_eq!(world.get("/whoami").await.body, "alice");
        world
    }

    /// A request of the browser, with `token` in the CSRF header.
    async fn send(&self, method: Method, path: &str, token: Option<&str>) -> Answer {
        let cookies: Vec<String> = self
            .jar
            .lock()
            .unwrap()
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect();
        let mut request = Request::builder().method(method).uri(path);
        if !cookies.is_empty() {
            request = request.header(header::COOKIE, cookies.join("; "));
        }
        if let Some(token) = token {
            request = request.header(DEFAULT_CSRF_HEADER, token);
        }
        let request = request.body(Body::empty()).unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let (head, body) = response.into_parts();
        let set_cookies: Vec<String> = head
            .headers
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|value| value.to_str().unwrap().to_owned())
            .collect();
        for cookie in &set_cookies {
            let (name, value) = cookie.split(';').next().unwrap().split_once('=').unwrap();
            let mut jar = self.jar.lock().unwrap();
            if cookie.contains("Max-Age=0") {
                jar.remove(name);
            } else {
                jar.insert(name.to_owned(), value.to_owned());
            }
        }
        let body = axum::body::to_bytes(body, 64 * 1024).await.unwrap();
        Answer {
            status: head.status,
            set_cookies,
            retry_after: head.headers.contains_key(header::RETRY_AFTER),
            body: String::from_utf8(body.to_vec()).unwrap(),
        }
    }

    async fn get(&self, path: &str) -> Answer {
        self.send(Method::GET, path, None).await
    }

    /// The answer to one request while `outage` holds, which writes nothing.
    async fn during(
        &self,
        outage: Outage,
        method: Method,
        path: &str,
        token: Option<&str>,
    ) -> Answer {
        let writes = self.rows.writes.load(Ordering::SeqCst);
        match outage {
            Outage::Registry => self.registry_down.store(true, Ordering::SeqCst),
            Outage::Store => self.rows.failing_loads.store(1, Ordering::SeqCst),
        }
        let answer = self.send(method, path, token).await;
        self.registry_down.store(false, Ordering::SeqCst);
        assert_eq!(
            self.rows.writes.load(Ordering::SeqCst),
            writes,
            "{path} {outage:?}: nothing is stored"
        );
        answer
    }

    /// The browser is still signed in as alice, with the session it had.
    async fn assert_still_signed_in(&self, case: &str) {
        assert_eq!(self.get("/whoami").await.body, "alice", "{case}");
    }
}

// ── The tests ───────────────────────────────────────────────────────────────

/// Whatever a handler does with the session: the response sets no cookie, no
/// row is written, and the person is signed in with the session they had.
#[tokio::test]
async fn nothing_a_handler_does_replaces_a_session_that_could_not_be_checked() {
    for outage in OUTAGES {
        for path in ["/form", "/key", "/write", "/rotate", "/sign-in-as-bob"] {
            let world = World::new(false).await;
            let capture = TracingCapture::install();
            let answer = world.during(outage, Method::GET, path, None).await;
            let case = format!("{path} {outage:?}");
            assert_eq!(answer.status, StatusCode::OK, "{case}");
            assert_eq!(answer.set_cookies, Vec::<String>::new(), "{case}");
            assert_eq!(
                capture.contains("nothing of this request's session is stored"),
                path != "/form",
                "{case}: a dropped write is said"
            );
            drop(capture);
            world.assert_still_signed_in(&case).await;
        }
    }
}

/// A sign-in that is not kept leaves no registry entry behind either.
#[tokio::test]
async fn a_sign_in_on_an_unverified_session_leaves_no_registry_entry() {
    let world = World::new(false).await;
    world
        .during(Outage::Registry, Method::GET, "/sign-in-as-bob", None)
        .await;
    let registry = world.registry.inner();
    let bobs = registry.active_sessions(&common::uid("u2")).await.unwrap();
    assert!(bobs.is_empty(), "{bobs:?}");
}

/// A page of a single-page application whose CSRF mints on every request, its
/// gate's 503 included: one failed read signs nobody out.
#[tokio::test]
async fn minting_on_every_request_replaces_no_session_during_an_outage() {
    for outage in OUTAGES {
        let world = World::new(true).await;
        for (path, status) in [
            ("/gated", StatusCode::SERVICE_UNAVAILABLE),
            ("/whoami", StatusCode::OK),
        ] {
            let answer = world.during(outage, Method::GET, path, None).await;
            assert_eq!(answer.status, status, "{path} {outage:?}");
            assert_eq!(answer.set_cookies, Vec::<String>::new(), "{path}");
        }
        // A client that has no token yet gets none where no handler takes one.
        world.jar.lock().unwrap().remove(FALLBACK_CSRF_COOKIE);
        let answer = world.during(outage, Method::GET, "/whoami", None).await;
        assert_eq!(answer.set_cookies, Vec::<String>::new());
        world.assert_still_signed_in("minting").await;
        assert_eq!(world.metrics.count("csrf_rejected"), 0);
    }
}

/// A form rendered during an outage carries the token of the session the
/// client keeps, so it is good once the store answers.
#[tokio::test]
async fn a_form_rendered_during_an_outage_can_be_sent_after_it() {
    for outage in OUTAGES {
        let world = World::new(false).await;
        let before = world.get("/form").await.body;
        let during = world.during(outage, Method::GET, "/form", None).await;
        assert_eq!(during.body, before, "{outage:?}");
        let sent = world
            .send(Method::POST, "/whoami", Some(&during.body))
            .await;
        assert_eq!(sent.status, StatusCode::OK, "{outage:?}");
        assert_eq!(sent.body, "alice", "{outage:?}");
    }
}

/// A client that had no CSRF cookie gets the one its form needs, bound to the
/// session it keeps, and no other: it can send the form after the outage.
#[tokio::test]
async fn a_client_without_a_token_can_send_the_form_after_the_outage() {
    for outage in OUTAGES {
        let world = World::new(false).await;
        world.jar.lock().unwrap().remove(FALLBACK_CSRF_COOKIE);
        let form = world.during(outage, Method::GET, "/form", None).await;
        assert_eq!(form.set_cookies.len(), 1, "{outage:?}");
        assert!(form.set_cookies[0].starts_with(FALLBACK_CSRF_COOKIE));
        let sent = world.send(Method::POST, "/whoami", Some(&form.body)).await;
        assert_eq!((sent.status, sent.body.as_str()), (StatusCode::OK, "alice"));
    }
}

/// A handler that requires its write is not answered for as if it had it: 503
/// with a `Retry-After`, and the retry is served.
#[tokio::test]
async fn a_required_write_on_an_unverified_session_is_answered_503() {
    for outage in OUTAGES {
        let world = World::new(false).await;
        let answer = world.during(outage, Method::GET, "/must", None).await;
        assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE, "{outage:?}");
        assert!(answer.retry_after, "{outage:?}");
        assert_eq!(answer.set_cookies, Vec::<String>::new(), "{outage:?}");
        let again = world.get("/must").await;
        assert_eq!(
            (again.status, again.body.as_str()),
            (StatusCode::OK, "kept")
        );
    }
}

/// A state-changing request during an outage is answered 503 with a
/// `Retry-After` before any handler runs, with a good token and without one,
/// and is no CSRF refusal: nobody forged anything. The same request passes
/// once the store answers.
#[tokio::test]
async fn a_post_on_an_unverified_session_is_no_csrf_refusal() {
    for outage in OUTAGES {
        let world = World::new(false).await;
        let token = world.get("/form").await.body;
        for token in [Some(token.as_str()), None] {
            let capture = TracingCapture::install();
            let answer = world.during(outage, Method::POST, "/whoami", token).await;
            assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE, "{outage:?}");
            assert!(answer.retry_after, "{outage:?}");
            assert_eq!(answer.set_cookies, Vec::<String>::new(), "{outage:?}");
            assert!(capture.contains("could not be checked; answered 503"));
        }
        assert_eq!(world.metrics.count("csrf_rejected"), 0, "{outage:?}");

        let sent = world.send(Method::POST, "/whoami", Some(&token)).await;
        assert_eq!((sent.status, sent.body.as_str()), (StatusCode::OK, "alice"));
        let forged = world.send(Method::POST, "/whoami", None).await;
        assert_eq!(forged.status, StatusCode::FORBIDDEN);
        assert_eq!(world.metrics.count("csrf_rejected"), 1, "{outage:?}");
    }
}

/// A sign-out on a session nobody could check takes the cookie from the
/// browser and says that the session is still there, under the key it is
/// ended by once the store answers. It is never reported as done.
#[tokio::test]
async fn a_sign_out_during_an_outage_says_that_the_session_was_not_ended() {
    for outage in OUTAGES {
        let world = World::new(false).await;
        let stolen = world.jar.lock().unwrap().clone();
        let key = world.get("/key").await.body;

        let answer = world.during(outage, Method::GET, "/sign-out", None).await;
        // The row was read where the registry is what did not answer.
        let user = match outage {
            Outage::Registry => alice().to_string(),
            Outage::Store => String::new(),
        };
        assert_eq!(answer.body, format!("{key} {user}"), "{outage:?}");
        assert_eq!(answer.set_cookies.len(), 1, "{outage:?}");
        let cookie = &answer.set_cookies[0];
        assert!(cookie.contains("Max-Age=0"), "{outage:?}: {cookie}");
        assert_eq!(world.get("/whoami").await.body, "guest", "{outage:?}");

        // A copy of the cookie is still good, until the application ends the
        // session (`end_unchecked_session`).
        *world.jar.lock().unwrap() = stolen;
        world.assert_still_signed_in("a copy of the cookie").await;
    }
}

/// A sign-in on a session nobody could check is refused before it spends
/// anything, and its handler hands on a 503: nobody is told that they are
/// signed in, to go on as the person whose session the browser holds.
#[tokio::test]
async fn a_sign_in_on_an_unverified_session_is_refused() {
    for outage in OUTAGES {
        let world = World::new(false).await;
        let answer = world
            .during(outage, Method::GET, "/sign-in-with-password", None)
            .await;
        assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE, "{outage:?}");
        assert!(answer.retry_after, "{outage:?}");
        assert_eq!(answer.set_cookies, Vec::<String>::new(), "{outage:?}");
        world.assert_still_signed_in("a refused sign-in").await;
    }
}

/// `clear` cannot say that nothing was ended, and takes the cookie all the
/// same.
#[tokio::test]
async fn clear_during_an_outage_takes_the_cookie() {
    let world = World::new(false).await;
    let answer = world
        .during(Outage::Registry, Method::GET, "/clear", None)
        .await;
    assert_eq!(answer.set_cookies.len(), 1);
    assert_eq!(world.get("/whoami").await.body, "guest");
}

/// With the stores answering, a sign-out ends the session: a copy of the
/// cookie is good for nothing.
#[tokio::test]
async fn a_sign_out_with_the_stores_up_ends_the_session() {
    let world = World::new(false).await;
    let stolen = world.jar.lock().unwrap().clone();
    assert_eq!(world.get("/sign-out").await.body, "ended");
    *world.jar.lock().unwrap() = stolen;
    assert_eq!(world.get("/whoami").await.body, "guest");
}
