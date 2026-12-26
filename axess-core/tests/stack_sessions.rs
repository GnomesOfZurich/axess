//! The session assemblies of the stack: the guarded routes inside CSRF and
//! the sessions, the routes that opt out of CSRF by name, the slot between
//! the session and CSRF, the settings `sessions(..)` refuses, the sessions
//! an authentication service builds, and the test presenter.

#![cfg(all(feature = "memory", feature = "testing"))]

use axess_core::authn::RequestAudit;
use axess_core::authn::service::{AuthnService, NoSessionRegistryError};
use axess_core::authn::{Actor, AuditContext};
use axess_core::metrics::MetricSinks;
use axess_core::middleware::csrf::{CsrfConfig, CsrfFormToken};
use axess_core::session::extractor::{AuthSession, ReadOnlySession};
use axess_core::session::store::{MemorySessionRegistry, MemorySessionStore, SessionRegistry};
use axess_core::session::{SameSite, SessionEndAudit, Sessions, UserAgentBinding};
use axess_core::stack::{AuthStack, Guarded, Sessionless, StackError, Stacked, gate_fn};
use axess_core::testing::MockClock;
use axess_core::testing::fixtures::{
    self as common, TEST_PEER, serve_guarded, serve_presented, serve_session_only,
};
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_core::testing::{
    AuthSessionTestExt, RecordingMetrics, test_csrf, test_edge, test_sessions, test_signing_key,
};
use axum::Router;
use axum::body::Body;
use axum::extract::Request;
use axum::http::{StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

type Routes = Router<Stacked<Guarded>>;

/// Sessions over a fresh store on `clock`, on plain HTTP so the cookie
/// names are the unprefixed ones.
fn sessions(clock: &MockClock) -> Sessions<MemorySessionStore> {
    test_sessions(MemorySessionStore::new().with_clock(Arc::new(clock.clone())))
        .with_clock(clock.clone())
        .with_secure(false)
}

fn csrf() -> CsrfConfig {
    test_csrf().secure(false)
}

/// Every `Set-Cookie` of `res`, name and value only.
fn set_cookies(res: &Response) -> Vec<String> {
    res.headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_owned())
        .collect()
}

/// The session cookie `res` sets, as a `Cookie` header value.
fn session_cookie(res: &Response) -> Option<String> {
    set_cookies(res)
        .into_iter()
        .find(|c| c.starts_with("axess.sid="))
}

async fn send(app: &Router, request: Request) -> Response {
    app.clone().oneshot(request).await.unwrap()
}

async fn text(res: Response) -> String {
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 16)
        .await
        .unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

/// Sign the session in as `u1` of `t1`.
async fn sign_in(session: AuthSession) -> &'static str {
    session
        .set_authenticated(common::uid("u1"), common::tid("t1"), common::start())
        .await;
    "in"
}

async fn whoami(session: AuthSession) -> &'static str {
    if session.is_authenticated().await {
        "user"
    } else {
        "guest"
    }
}

// ── The guarded router and its fallback ───────────────────────────────────

/// A guarded router's fallback runs inside the sessions: a fallback that
/// takes `AuthSession` answers an unrouted path.
#[tokio::test]
async fn a_guarded_fallback_taking_the_session_answers_an_unrouted_path() {
    let clock = common::test_clock();
    let routes: Routes = Router::new()
        .route("/", get(|| async { "root" }))
        .fallback(whoami);
    let app = serve_guarded(routes, csrf(), sessions(&clock));
    let res = send(&app, Request::get("/nowhere").body(Body::empty()).unwrap()).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(text(res).await, "guest");
}

// ── Order ──────────────────────────────────────────────────────────────────

/// CSRF sees the session: a token minted for the session a request runs
/// under passes, and the same token under another session is refused.
#[tokio::test]
async fn csrf_binds_its_token_to_the_session_the_request_runs_under() {
    let clock = common::test_clock();
    let routes: Routes = Router::new()
        .route(
            "/form",
            get(|t: CsrfFormToken| async move { t.into_string() }),
        )
        .route("/change", post(|| async { "changed" }));
    let app = serve_guarded(routes, csrf(), sessions(&clock));

    let form = send(&app, Request::get("/form").body(Body::empty()).unwrap()).await;
    let cookies = set_cookies(&form).join("; ");
    let token = text(form).await;
    let post_with = |cookies: &str| {
        Request::post("/change")
            .header(header::COOKIE, cookies)
            .header("x-csrf-token", &token)
            .body(Body::empty())
            .unwrap()
    };
    assert_eq!(
        send(&app, post_with(&cookies)).await.status(),
        StatusCode::OK
    );

    let other = send(&app, Request::get("/form").body(Body::empty()).unwrap()).await;
    let other_session = session_cookie(&other).unwrap();
    let csrf_cookie = cookies
        .split("; ")
        .find(|c| c.starts_with("axess.csrf="))
        .unwrap()
        .to_owned();
    let replayed = format!("{other_session}; {csrf_cookie}");
    assert_eq!(
        send(&app, post_with(&replayed)).await.status(),
        StatusCode::FORBIDDEN
    );
}

/// A gate in the guarded slot runs after the session and before CSRF: an
/// anonymous `POST` gets the gate's 401, read through `ReadOnlySession`,
/// not CSRF's 403.
#[tokio::test]
async fn a_guarded_slot_gate_answers_an_anonymous_post_before_csrf() {
    let clock = common::test_clock();
    async fn signed_in_only(session: ReadOnlySession, request: Request, next: Next) -> Response {
        if session.is_authenticated().await {
            next.run(request).await
        } else {
            StatusCode::UNAUTHORIZED.into_response()
        }
    }
    let routes: Routes = Router::new().route("/change", post(|| async { "changed" }));
    let stack = AuthStack::new((), test_edge());
    let guarded = stack
        .guarded(routes)
        .csrf(csrf())
        .gate(gate_fn(signed_in_only))
        .sessions(
            sessions(&clock),
            axess_core::principal::SessionPrincipals::session(),
        )
        .unwrap();
    let app = stack.edge(guarded).serve().into_test_router(TEST_PEER);
    let res = send(&app, Request::post("/change").body(Body::empty()).unwrap()).await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
}

/// A tower layer in the guarded slot runs before CSRF: it sees the `POST`
/// without a token that CSRF then refuses.
#[tokio::test]
async fn a_guarded_slot_layer_sees_a_post_that_csrf_refuses() {
    let clock = common::test_clock();
    let seen = Arc::new(AtomicUsize::new(0));
    let counter = {
        let seen = seen.clone();
        tower::util::MapRequestLayer::new(move |request: Request| {
            seen.fetch_add(1, Ordering::SeqCst);
            request
        })
    };
    let routes: Routes = Router::new().route("/change", post(|| async { "changed" }));
    let stack = AuthStack::new((), test_edge());
    let guarded = stack
        .guarded(routes)
        .csrf(csrf())
        .layer(counter)
        .sessions(
            sessions(&clock),
            axess_core::principal::SessionPrincipals::session(),
        )
        .unwrap();
    let app = stack.edge(guarded).serve().into_test_router(TEST_PEER);
    let res = send(&app, Request::post("/change").body(Body::empty()).unwrap()).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert_eq!(seen.load(Ordering::SeqCst), 1);
}

/// A sessionless route merged after `sessions(..)` stands outside the
/// session and CSRF: a `POST` with no token is answered, and no session
/// cookie is set.
#[tokio::test]
async fn a_sessionless_route_merged_after_the_sessions_meets_neither() {
    let clock = common::test_clock();
    let routes: Routes = Router::new().route(
        "/form",
        get(|t: CsrfFormToken| async move { t.into_string() }),
    );
    let stack = AuthStack::new((), test_edge());
    let guarded = stack
        .guarded(routes)
        .csrf(csrf())
        .sessions(
            sessions(&clock),
            axess_core::principal::SessionPrincipals::session(),
        )
        .unwrap();
    let public: Router<Stacked<Sessionless>> =
        Router::new().route("/hook", post(|| async { "hooked" }));
    let app = stack
        .edge(guarded.merge(public))
        .serve()
        .into_test_router(TEST_PEER);
    let res = send(&app, Request::post("/hook").body(Body::empty()).unwrap()).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert!(set_cookies(&res).is_empty(), "{:?}", set_cookies(&res));
}

// ── The settings `sessions(..)` refuses ───────────────────────────────────

/// A `__Host-` session cookie without `Secure` is refused by `sessions(..)`
/// with the setting named, and nothing panics.
#[test]
fn a_host_prefixed_session_cookie_without_secure_is_refused_by_the_assembly() {
    let clock = common::test_clock();
    let made = std::panic::catch_unwind(|| {
        let routes: Routes = Router::new();
        AuthStack::new((), test_edge())
            .guarded(routes)
            .csrf(test_csrf())
            .sessions(
                test_sessions(MemorySessionStore::new().with_clock(Arc::new(clock.clone())))
                    .with_clock(clock.clone())
                    .with_cookie_name("__Host-app")
                    .with_secure(false),
                axess_core::principal::SessionPrincipals::session(),
            )
            .map(|_| ())
    });
    match made {
        Ok(Err(StackError::SessionSettings(message))) => {
            assert!(message.contains("__Host-app"), "{message}");
            assert!(message.contains("secure"), "{message}");
        }
        other => panic!("not refused by name: {other:?}"),
    }
}

/// A CSRF cookie `SameSite=None` without `Secure` is refused by the guarded
/// assembly's `sessions(..)`, with the setting named, and nothing panics.
#[test]
fn a_same_site_none_csrf_cookie_without_secure_is_refused_by_the_assembly() {
    let clock = common::test_clock();
    let made = std::panic::catch_unwind(|| {
        let routes: Routes = Router::new();
        AuthStack::new((), test_edge())
            .guarded(routes)
            .csrf(test_csrf().secure(false).same_site(SameSite::None))
            .sessions(
                test_sessions(MemorySessionStore::new().with_clock(Arc::new(clock.clone())))
                    .with_clock(clock.clone()),
                axess_core::principal::SessionPrincipals::session(),
            )
            .map(|_| ())
    });
    match made {
        Ok(Err(StackError::CsrfSettings(message))) => {
            assert!(message.contains("SameSite=None"), "{message}")
        }
        other => panic!("not refused by name: {other:?}"),
    }
}

// ── CSRF metrics ───────────────────────────────────────────────────────────

/// `CsrfConfig::with_metrics` counts one `csrf_rejected` with
/// `TokenInvalid` for a `POST` that carries no token.
#[tokio::test]
async fn the_csrf_step_counts_a_refused_post_on_its_metric_sink() {
    let clock = common::test_clock();
    let metrics = Arc::new(RecordingMetrics::default());
    let routes: Routes = Router::new().route("/change", post(|| async { "changed" }));
    let app = serve_guarded(
        routes,
        csrf().with_metrics(MetricSinks::all(metrics.clone())),
        sessions(&clock),
    );
    let res = send(&app, Request::post("/change").body(Body::empty()).unwrap()).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert_eq!(metrics.count("csrf_rejected:token_invalid"), 1);
    assert_eq!(metrics.count("csrf_rejected"), 1);
}

// ── The sessions an authentication service builds ─────────────────────────

fn identity(clock: &MockClock) -> MockIdentityStore {
    MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(common::test_tenant())
        .with_user(common::test_user("u1", "alice"))
}

/// Sessions built by `AuthnService::sessions` revoke through the service's
/// registry: a session registered there is served signed in, and once the
/// service ends the user's sessions it is served as a guest.
#[tokio::test]
async fn sessions_built_by_the_service_revoke_through_its_registry() {
    let clock = common::test_clock();
    let registry = MemorySessionRegistry::new().with_clock(Arc::new(clock.clone()));
    let service = AuthnService::builder(identity(&clock), MockFactorStore::new())
        .with_clock(clock.clone())
        .with_registry(registry.clone())
        .build();
    let sessions = service
        .sessions(
            MemorySessionStore::new().with_clock(Arc::new(clock.clone())),
            test_signing_key(5),
        )
        .expect("the service has a registry")
        .with_secure(false);
    let login = {
        let registry = registry.clone();
        move |session: AuthSession| {
            let registry = registry.clone();
            async move {
                sign_in(session.clone()).await;
                registry
                    .register(
                        &common::uid("u1"),
                        &session.session_key().await,
                        axess_core::Admission::immediate(),
                    )
                    .await
                    .unwrap();
                "in"
            }
        }
    };
    let routes = Router::new()
        .route("/login", get(login))
        .route("/whoami", get(whoami));
    let app = serve_session_only(routes, sessions);

    let res = send(&app, Request::get("/login").body(Body::empty()).unwrap()).await;
    let cookie = session_cookie(&res).expect("the login sets the cookie");
    let whoami_with = |cookie: &str| {
        Request::get("/whoami")
            .header(header::COOKIE, cookie)
            .body(Body::empty())
            .unwrap()
    };
    assert_eq!(text(send(&app, whoami_with(&cookie)).await).await, "user");

    service
        .with_audit_context(RequestAudit::for_test(AuditContext::default()))
        .invalidate_user_sessions(&common::uid("u1"), Actor::System)
        .await
        .unwrap();
    assert_eq!(text(send(&app, whoami_with(&cookie)).await).await, "guest");
}

/// A service built without a registry builds no sessions: they would
/// honour no revocation.
#[test]
fn a_service_without_a_registry_builds_no_sessions() {
    let clock = common::test_clock();
    let service = AuthnService::builder(identity(&clock), MockFactorStore::new())
        .with_clock(clock.clone())
        .build();
    let refused = service.sessions(
        MemorySessionStore::new().with_clock(Arc::new(clock.clone())),
        test_signing_key(5),
    );
    assert!(matches!(refused, Err(NoSessionRegistryError)));
}

// ── The test presenter ─────────────────────────────────────────────────────

/// A sink that keeps the reasons of the sessions the stack ends.
#[derive(Clone, Default)]
struct Endings(Arc<Mutex<Vec<&'static str>>>);

impl SessionEndAudit for Endings {
    fn session_ended<'a>(
        &'a self,
        ended: &'a axess_core::session::LayerSessionEnded,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
        self.0.lock().unwrap().push(ended.reason.as_str());
        Box::pin(std::future::ready(Ok(())))
    }
}

/// Routes that count the requests they answer and say who sent them; the
/// login signs `u1` in and registers the session in `registry`, keeping its
/// key in `key`.
fn counted(
    answered: &Arc<AtomicUsize>,
    registry: &MemorySessionRegistry,
    key: &Arc<Mutex<Option<axess_core::session::SessionKey>>>,
) -> Routes {
    let change = {
        let answered = answered.clone();
        move |session: AuthSession| {
            let answered = answered.clone();
            async move {
                answered.fetch_add(1, Ordering::SeqCst);
                whoami(session).await
            }
        }
    };
    let login = {
        let (registry, key) = (registry.clone(), key.clone());
        move |session: AuthSession| {
            let (registry, key) = (registry.clone(), key.clone());
            async move {
                sign_in(session.clone()).await;
                let session_key = session.session_key().await;
                registry
                    .register(
                        &common::uid("u1"),
                        &session_key,
                        axess_core::Admission::immediate(),
                    )
                    .await
                    .unwrap();
                *key.lock().unwrap() = Some(session_key);
                "in"
            }
        }
    };
    Router::new()
        .route("/login", post(login))
        .route("/change", post(change))
}

/// An unsafe request with no CSRF header is given a token for the session
/// it runs under: a guest's, a live session's, and the guest an ended
/// session's cookie becomes, which reaches the handler with the end
/// recorded on the same response. No request is sent besides the test's
/// own.
#[tokio::test]
async fn the_presenter_presents_a_token_for_the_session_the_request_runs_under() {
    let clock = common::test_clock();
    let answered = Arc::new(AtomicUsize::new(0));
    let key = Arc::default();
    let endings = Endings::default();
    let registry = MemorySessionRegistry::new().with_clock(Arc::new(clock.clone()));
    let sessions = Sessions::new(
        MemorySessionStore::new().with_clock(Arc::new(clock.clone())),
        test_signing_key(5),
        registry.clone().handle(),
        Arc::new(endings.clone()),
    )
    .with_clock(clock.clone())
    .with_secure(false);
    let app = serve_presented(counted(&answered, &registry, &key), csrf(), sessions);
    let post_with = |path: &str, cookie: Option<&str>| {
        let mut request = Request::post(path);
        if let Some(cookie) = cookie {
            request = request.header(header::COOKIE, cookie);
        }
        request.body(Body::empty()).unwrap()
    };

    let res = send(&app, post_with("/change", None)).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(text(res).await, "guest");

    let login = send(&app, post_with("/login", None)).await;
    assert_eq!(login.status(), StatusCode::OK);
    let cookie = session_cookie(&login).unwrap();
    let res = send(&app, post_with("/change", Some(&cookie))).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(text(res).await, "user");

    let session_key = key
        .lock()
        .unwrap()
        .expect("the login registered its session");
    registry
        .invalidate_session(&common::uid("u1"), &session_key)
        .await
        .unwrap();
    let res = send(&app, post_with("/change", Some(&cookie))).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert!(
        session_cookie(&res).is_some(),
        "the ended session's cookie is replaced"
    );
    assert_eq!(text(res).await, "guest");
    assert_eq!(*endings.0.lock().unwrap(), vec!["session_not_registered"]);
    assert_eq!(
        answered.load(Ordering::SeqCst),
        3,
        "only the test's own requests"
    );
}

/// A request that carries a header of its own is passed on untouched, so a
/// wrong token gets CSRF's 403; a form body is left to present its field.
#[tokio::test]
async fn the_presenter_leaves_a_presented_header_and_a_form_body_to_csrf() {
    let clock = common::test_clock();
    let answered = Arc::new(AtomicUsize::new(0));
    let app = serve_presented(
        counted(
            &answered,
            &MemorySessionRegistry::new().with_clock(Arc::new(clock.clone())),
            &Arc::default(),
        ),
        csrf(),
        sessions(&clock),
    );
    let wrong = Request::post("/change")
        .header("x-csrf-token", "not-a-token")
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&app, wrong).await.status(), StatusCode::FORBIDDEN);
    let form = Request::post("/change")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from("note=1"))
        .unwrap();
    assert_eq!(send(&app, form).await.status(), StatusCode::FORBIDDEN);
    assert_eq!(answered.load(Ordering::SeqCst), 0);
}

/// No response carries the CSRF cookie, so a login's first `Set-Cookie` is
/// the session's.
#[tokio::test]
async fn the_presenter_withholds_the_csrf_cookie_so_the_session_cookie_comes_first() {
    let clock = common::test_clock();
    let registry = MemorySessionRegistry::new().with_clock(Arc::new(clock.clone()));
    let sessions = Sessions::new(
        MemorySessionStore::new().with_clock(Arc::new(clock.clone())),
        test_signing_key(5),
        registry.clone().handle(),
        axess_core::session::UnrecordedSessionEnds::insecure(),
    )
    .with_clock(clock)
    .with_secure(false);
    let routes = counted(&Arc::new(AtomicUsize::new(0)), &registry, &Arc::default()).route(
        "/form",
        get(|t: CsrfFormToken| async move { t.into_string() }),
    );
    let app = serve_presented(routes, csrf(), sessions);
    let form = send(&app, Request::get("/form").body(Body::empty()).unwrap()).await;
    assert!(
        set_cookies(&form)
            .iter()
            .all(|c| !c.starts_with("axess.csrf="))
    );
    // A login rotates the session's key, so CSRF sets a token for the new
    // key; the presenter withholds it.
    let login = send(&app, Request::post("/login").body(Body::empty()).unwrap()).await;
    let cookies = set_cookies(&login);
    assert!(
        cookies.iter().all(|c| !c.starts_with("axess.csrf=")),
        "{cookies:?}"
    );
    let first = login.headers()[header::SET_COOKIE].to_str().unwrap();
    assert!(first.starts_with("axess.sid="), "{first}");
}

/// Under a User-Agent binding, a write with the bound User-Agent passes and
/// one with another runs as a guest, as without the presenter.
#[tokio::test]
async fn the_presenter_keeps_a_user_agent_binding() {
    let answered = Arc::new(AtomicUsize::new(0));
    let clock = common::test_clock();
    let registry = MemorySessionRegistry::new().with_clock(Arc::new(clock.clone()));
    let sessions = Sessions::new(
        MemorySessionStore::new().with_clock(Arc::new(clock.clone())),
        test_signing_key(5),
        registry.clone().handle(),
        axess_core::session::UnrecordedSessionEnds::insecure(),
    )
    .with_clock(clock)
    .with_secure(false)
    .with_binding(UserAgentBinding);
    let app = serve_presented(
        counted(&answered, &registry, &Arc::default()),
        csrf(),
        sessions,
    );
    let with_agent = |path: &str, agent: &str, cookie: Option<&str>| {
        let mut request = Request::post(path).header(header::USER_AGENT, agent);
        if let Some(cookie) = cookie {
            request = request.header(header::COOKIE, cookie);
        }
        request.body(Body::empty()).unwrap()
    };
    let login = send(&app, with_agent("/login", "agent-a", None)).await;
    let cookie = session_cookie(&login).unwrap();
    let res = send(&app, with_agent("/change", "agent-a", Some(&cookie))).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(text(res).await, "user", "the bound agent keeps its session");
    let res = send(&app, with_agent("/change", "agent-b", Some(&cookie))).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        text(res).await,
        "guest",
        "the binding refused another agent"
    );
}

/// The presenter adds its cookie to the request's own: a handler reads every
/// other cookie the client sent, and a CSRF cookie left from another session
/// gives way to the presented one.
#[tokio::test]
async fn the_presenter_keeps_the_other_cookies_and_replaces_a_stale_csrf_cookie() {
    let routes: Routes = Router::new().route(
        "/cookies",
        post(|headers: axum::http::HeaderMap| async move {
            headers[header::COOKIE].to_str().unwrap().to_owned()
        }),
    );
    let app = serve_presented(routes, csrf(), sessions(&common::test_clock()));
    let request = Request::post("/cookies")
        .header(header::COOKIE, "theme=dark; axess.csrf=stale; lang=en")
        .body(Body::empty())
        .unwrap();
    let res = send(&app, request).await;
    assert_eq!(res.status(), StatusCode::OK);
    let sent = text(res).await;
    let (presented, others): (Vec<&str>, Vec<&str>) = sent
        .split("; ")
        .partition(|pair| pair.starts_with("axess.csrf="));
    assert_eq!(others, ["theme=dark", "lang=en"]);
    assert_eq!(presented.len(), 1, "{sent}");
    assert_ne!(presented[0], "axess.csrf=stale");
}
