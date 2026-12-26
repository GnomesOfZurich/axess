//! An impersonation and the administrator's session it began on. The session
//! that ends as the impersonation begins, or later by a key it had before, takes
//! the impersonation with it.

#![cfg(all(feature = "testing", feature = "memory"))]

use std::sync::{Arc, Mutex};

use axess_clock::Clock;
use axess_core::Admission;
use axess_core::authn::service::AuthnService;
use axess_core::authn::{AuditContext, AuthnError, RequestAudit};
use axess_core::session::extractor::AuthSession;
use axess_core::session::store::{MemorySessionRegistry, MemorySessionStore, SessionRegistry};
use axess_core::session::{SessionKey, Sessions, UnrecordedSessionEnds};
use axess_core::testing::fixtures as common;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_core::testing::registry_double::{RegistryDouble, RegistryOp, Step};
use axess_core::testing::{AuthSessionTestExt, MockClock, test_session};
use axum::{
    Router,
    body::Body,
    http::{Request, header},
    routing::get,
};
use tower::ServiceExt;

async fn open(app: &Router, path: &str, cookie: Option<&str>) -> (String, Option<String>) {
    let mut request = Request::get(path);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let request = request.body(Body::empty()).unwrap();
    let answer = app.clone().oneshot(request).await.unwrap();
    let set = answer.headers().get(header::SET_COOKIE);
    let set = set.map(|set| set.to_str().unwrap().split(';').next().unwrap().to_owned());
    let body = axum::body::to_bytes(answer.into_body(), 1 << 16).await;
    (String::from_utf8(body.unwrap().to_vec()).unwrap(), set)
}

fn identity(clock: &MockClock) -> MockIdentityStore {
    MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_default_tenant(common::test_tenant())
        .with_user(common::test_user("u1", "alice"))
        .with_user(common::test_user("u2", "bob"))
}

/// Alice's routes behind a session layer over `registry`.
fn app(clock: &MockClock, registry: &RegistryDouble) -> Router {
    let factors = MockFactorStore::new()
        .with_factor(common::user_scope(), common::password_config("Sample2+"))
        .with_method(&common::uid("u1"), common::password_method());
    let service = AuthnService::builder(identity(clock), factors)
        .with_clock(clock.clone())
        .with_registry(registry.clone())
        .allow_plaintext_factor_secrets()
        .build();
    let service =
        Arc::new(service.with_audit_context(RequestAudit::for_test(AuditContext::default())));
    let store = MemorySessionStore::new().with_clock(Arc::new(clock.clone()));
    let sessions = Sessions::new(
        store,
        axess_core::testing::test_signing_key(48),
        registry.clone().handle(),
        UnrecordedSessionEnds::insecure(),
    )
    .with_clock(clock.clone())
    .with_secure(false);
    let login = {
        let service = service.clone();
        move |session: AuthSession| async move {
            let done = service.login_with_password("alice", "default", "Sample2+", &session);
            done.await.map_or("refused", |_| "signed in")
        }
    };
    let impersonate = move |session: AuthSession| async move {
        let alice = common::test_user("u1", "alice");
        let bob = common::test_user("u2", "bob");
        let begun = service.begin_impersonation(&alice, &bob, &session);
        begun.await.map_or("refused", |()| "impersonating")
    };
    let who = |session: AuthSession| async move {
        session.user_id().await.map_or("nobody", |_| "somebody")
    };
    let routes = Router::new()
        .route("/login", get(login))
        .route("/impersonate", get(impersonate))
        .route("/who", get(who));
    common::serve_session_only(routes, sessions)
}

fn over(clock: &MockClock) -> (MemorySessionRegistry, RegistryDouble) {
    let inner = MemorySessionRegistry::new().with_clock(Arc::new(clock.clone()));
    (inner.clone(), RegistryDouble::over(inner))
}

/// The administrator's one session is ended, as a logout token names it, while
/// the impersonation that began on it is being registered.
#[tokio::test]
async fn an_impersonation_whose_session_ends_as_it_begins_does_not_stand() {
    let clock = common::test_clock();
    let (inner, double) = over(&clock);
    let own: Arc<Mutex<Option<SessionKey>>> = Arc::default();
    let armed = own.clone();
    let double = double.before(move |call, registry| {
        let due = (call.op() == RegistryOp::Register)
            .then(|| armed.lock().unwrap().take())
            .flatten();
        async move {
            if let Some(key) = due {
                let ended = registry.invalidate_session(&common::uid("u1"), &key).await;
                assert!(ended.is_ok(), "the registry answers");
            }
            Step::Forward
        }
    });
    let app = app(&clock, &double);
    let (_, cookie) = open(&app, "/login", None).await;
    let held = inner.active_sessions(&common::uid("u1")).await.unwrap();
    *own.lock().unwrap() = Some(held[0]);
    clock.advance_secs(1);

    let (_, set) = open(&app, "/impersonate", cookie.as_deref()).await;
    assert!(
        own.lock().unwrap().is_none(),
        "the session was ended meanwhile"
    );
    let (who, _) = open(&app, "/who", set.or(cookie).as_deref()).await;
    assert_eq!(who, "nobody", "the session it began on was ended");
}

/// The same one step later: the impersonation has begun, and the provider ends
/// the administrator's session by the name it knows it under.
#[tokio::test]
async fn an_impersonation_ends_with_the_session_it_began_on() {
    let clock = common::test_clock();
    let (inner, double) = over(&clock);
    let app = app(&clock, &double);
    let (_, cookie) = open(&app, "/login", None).await;
    let own = inner.active_sessions(&common::uid("u1")).await.unwrap()[0];
    clock.advance_secs(1);
    let (begun, set) = open(&app, "/impersonate", cookie.as_deref()).await;
    assert_eq!(begun, "impersonating");
    let cookie = set.or(cookie);

    let alice = common::uid("u1");
    if let Some(now) = inner.current_key(&alice, &own).await.unwrap() {
        inner.invalidate_session(&alice, &now).await.unwrap();
    }
    let (who, _) = open(&app, "/who", cookie.as_deref()).await;
    assert_eq!(who, "nobody", "the session it began on was ended");
}

/// With no session layer the service holds the two entries itself: the
/// impersonation stands on the administrator's own entry, or not at all.
#[tokio::test]
async fn without_a_layer_the_impersonation_stands_on_the_same_session() {
    let (alice, bob) = (
        common::test_user("u1", "alice"),
        common::test_user("u2", "bob"),
    );
    for ended_before in [true, false] {
        let clock = common::test_clock();
        let (inner, double) = over(&clock);
        let service = AuthnService::builder(identity(&clock), MockFactorStore::new())
            .with_clock(clock.clone())
            .with_registry(double)
            .build()
            .with_audit_context(RequestAudit::for_test(AuditContext::default()));
        let session = test_session();
        session
            .set_authenticated(alice.id, alice.tenant_id, clock.now())
            .await;
        let own = session.registered_key().await;
        inner
            .register(&alice.id, &own, Admission::immediate())
            .await
            .unwrap();
        if ended_before {
            inner.invalidate_session(&alice.id, &own).await.unwrap();
        }

        let begun = service.begin_impersonation(&alice, &bob, &session).await;

        if ended_before {
            assert!(matches!(begun, Err(AuthnError::NoFlow)), "{begun:?}");
        } else {
            begun.expect("the administrator is signed in");
            let anchor = session.impersonation().await.unwrap();
            let anchor = anchor.registry_anchor(&bob.id);
            assert!(inner.is_valid(&alice.id, &anchor).await.unwrap());
            inner.invalidate_session(&alice.id, &own).await.unwrap();
        }
        let left = inner.active_sessions(&alice.id).await.unwrap();
        assert!(left.is_empty(), "ended before: {ended_before}: {left:?}");
    }
}
