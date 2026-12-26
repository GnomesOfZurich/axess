//! An impersonation that could not claim the administrator's session, because
//! the store did not answer or another request holds the session: it is refused
//! with a failed row, and the administrator stays signed in as themselves.

#![cfg(all(feature = "testing", feature = "memory"))]

use std::sync::{Arc, Mutex};

use axess_core::authn::event::{AuthEventStatus, AuthEventType};
use axess_core::authn::service::AuthnService;
use axess_core::authn::{AuditContext, AuthnError, RequestAudit};
use axess_core::session::Sessions;
use axess_core::session::UnrecordedSessionEnds;
use axess_core::session::extractor::AuthSession;
use axess_core::session::store::{MemorySessionRegistry, MemorySessionStore};
use axess_core::testing::fixtures as common;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_core::testing::store_double::{StoreDouble, StoreOp, StoreStep};
use axum::{
    Router,
    body::Body,
    http::{Request, header},
    routing::get,
};
use tower::ServiceExt;

/// Open `path` with `cookie`: the body, and the cookie the answer sets.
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

/// The store fails the write of the first claim, which it made all the same,
/// so the second request finds the session held by another.
#[tokio::test]
async fn an_impersonation_that_cannot_claim_the_session_leaves_a_failed_row() {
    let clock = common::test_clock();
    let registry = MemorySessionRegistry::new().with_clock(Arc::new(clock.clone()));
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_default_tenant(common::test_tenant())
        .with_user(common::test_user("u1", "alice"))
        .with_user(common::test_user("u2", "bob"));
    let factors = MockFactorStore::new()
        .with_factor(common::user_scope(), common::password_config("Sample2+"))
        .with_method(&common::uid("u1"), common::password_method());
    let service = AuthnService::builder(identity.clone(), factors)
        .with_clock(clock.clone())
        .with_registry(registry.clone())
        .allow_plaintext_factor_secrets()
        .build();
    let service =
        Arc::new(service.with_audit_context(RequestAudit::for_test(AuditContext::default())));
    let fails = Arc::new(Mutex::new(false));
    let armed = fails.clone();
    let rows = MemorySessionStore::new().with_clock(Arc::new(clock.clone()));
    let rows = StoreDouble::over(rows).before(move |op| {
        let failed = op == StoreOp::UpdateIfRevision && std::mem::take(&mut *armed.lock().unwrap());
        async move {
            match failed {
                true => StoreStep::FailAfter("the answer is lost"),
                false => StoreStep::Forward,
            }
        }
    });
    let sessions = Sessions::new(
        rows,
        axess_core::testing::test_signing_key(48),
        registry.handle(),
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
        let (alice, bob) = (
            common::test_user("u1", "alice"),
            common::test_user("u2", "bob"),
        );
        match service.begin_impersonation(&alice, &bob, &session).await {
            Ok(()) => "impersonating",
            Err(AuthnError::ExternalService(_)) => "not answered",
            Err(AuthnError::NoFlow) => "no flow",
            Err(_) => "something else",
        }
    };
    let who = |session: AuthSession| async move {
        let user = session.user_id().await;
        match user == Some(common::uid("u1")) && session.impersonator().await.is_none() {
            true => "alice",
            false => "somebody else",
        }
    };
    let routes = Router::new()
        .route("/login", get(login))
        .route("/impersonate", get(impersonate))
        .route("/who", get(who));
    let app = common::serve_session_only(routes, sessions);
    let (done, cookie) = open(&app, "/login", None).await;
    assert_eq!(done, "signed in");
    let cookie = cookie.expect("a session");
    *fails.lock().unwrap() = true;

    for (answers, refused) in [("not answered", 1), ("no flow", 2)] {
        let (answer, set) = open(&app, "/impersonate", Some(&cookie)).await;
        assert_eq!((answer.as_str(), set), (answers, None));
        let mut events = identity.events();
        events.retain(|event| event.event_type == AuthEventType::Impersonation);
        assert_eq!(events.len(), refused, "{answers}: {events:?}");
        for event in events {
            assert_eq!(event.event_status, AuthEventStatus::Failure);
            assert_eq!(event.actor_id, Some(common::uid("u1")));
            assert_eq!(event.user_id, Some(common::uid("u2")));
            let reason = event.error.map(|reason| reason.to_string());
            assert_eq!(reason.as_deref(), Some("session_not_claimed"));
        }
    }

    let (who, _) = open(&app, "/who", Some(&cookie)).await;
    assert_eq!(who, "alice");
    clock.advance_secs(30);
    let (answer, _) = open(&app, "/impersonate", Some(&cookie)).await;
    assert_eq!(answer, "impersonating", "once the claim has lapsed");
}
