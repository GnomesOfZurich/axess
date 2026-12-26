//! An administrator whose session was ended cannot begin an impersonation on
//! it, which would stand under entries of its own: the registry is asked for
//! their session first.

#![cfg(all(feature = "testing", feature = "memory"))]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axess_core::authn::event::AuthEventType;
use axess_core::authn::service::AuthnService;
use axess_core::authn::{AuditContext, AuthnError, RequestAudit};
use axess_core::session::Sessions;
use axess_core::session::UnrecordedSessionEnds;
use axess_core::session::extractor::AuthSession;
use axess_core::session::store::{MemorySessionRegistry, MemorySessionStore, SessionRegistry};
use axess_core::testing::fixtures as common;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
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

/// When the administrator's session is ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ended {
    Never,
    /// Before the request that begins the impersonation.
    Before,
    /// While its handler runs.
    Meanwhile,
}

/// The session layer has no registry, so nothing before the service asks
/// whether the administrator is still signed in.
#[tokio::test]
async fn an_administrator_whose_session_was_ended_begins_no_impersonation() {
    let cases = [Ended::Never, Ended::Before, Ended::Meanwhile];
    begin_impersonations(false, &cases).await;
}

/// A layer with a registry asked as the request came in, and not since.
#[tokio::test]
async fn an_administrator_whose_session_ends_meanwhile_begins_no_impersonation() {
    begin_impersonations(true, &[Ended::Never, Ended::Meanwhile]).await;
}

async fn begin_impersonations(layer_registry: bool, cases: &[Ended]) {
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
    let store = MemorySessionStore::new().with_clock(Arc::new(clock.clone()));
    let key = axess_core::testing::test_signing_key(48);
    let unrecorded = UnrecordedSessionEnds::insecure();
    let sessions = if layer_registry {
        let registry = registry.clone().handle();
        Sessions::new(store, key, registry, unrecorded).with_clock(clock.clone())
    } else {
        Sessions::without_registry_insecure(store, key, unrecorded).with_clock(clock.clone())
    }
    .with_secure(false);
    let login = {
        let service = service.clone();
        move |session: AuthSession| async move {
            let done = service.login_with_password("alice", "default", "Sample2+", &session);
            done.await.map_or("refused", |_| "signed in")
        }
    };
    let meanwhile = Arc::new(AtomicBool::new(false));
    let (ends, users, time) = (meanwhile.clone(), registry.clone(), clock.clone());
    let impersonate = move |session: AuthSession| async move {
        if ends.load(Ordering::SeqCst) {
            users.invalidate_user(&common::uid("u1")).await.unwrap();
            time.advance_secs(1);
        }
        let (alice, bob) = (
            common::test_user("u1", "alice"),
            common::test_user("u2", "bob"),
        );
        match service.begin_impersonation(&alice, &bob, &session).await {
            Ok(()) => "impersonating",
            Err(AuthnError::NoFlow) => "no flow",
            Err(_) => "something else",
        }
    };
    let who = |session: AuthSession| async move {
        match session.user_id().await {
            Some(_) => "somebody",
            None => "nobody",
        }
    };
    let routes = Router::new()
        .route("/login", get(login))
        .route("/impersonate", get(impersonate))
        .route("/who", get(who));
    let app = common::serve_session_only(routes, sessions);

    let mut rows = 0;
    for when in cases {
        let ended = *when != Ended::Never;
        let answers = if ended { "no flow" } else { "impersonating" };
        rows += 1;
        let (done, cookie) = open(&app, "/login", None).await;
        assert_eq!(done, "signed in");
        let mut cookie = cookie.expect("a session");
        let [alice, bob] = ["u1", "u2"].map(common::uid);
        if *when == Ended::Before {
            registry.invalidate_user(&alice).await.unwrap();
        }
        meanwhile.store(*when == Ended::Meanwhile, Ordering::SeqCst);
        clock.advance_secs(1);

        let (answer, set) = open(&app, "/impersonate", Some(&cookie)).await;

        assert_eq!(answer, answers, "{when:?}");
        cookie = set.unwrap_or(cookie);
        let mut events = identity.events();
        events.retain(|event| event.event_type == AuthEventType::Impersonation);
        assert_eq!(events.len(), rows, "{events:?}");
        let event = events.last().expect("a row");
        assert_eq!(event.actor_id, Some(alice));
        assert_eq!(event.user_id, Some(bob));
        let reason = event.error.as_ref().map(|reason| reason.to_string());
        assert_eq!(reason.as_deref(), ended.then_some("session_not_claimed"));
        let (who, _) = open(&app, "/who", Some(&cookie)).await;
        assert_eq!(who, if ended { "nobody" } else { "somebody" });
        for user in [&alice, &bob] {
            let held = registry.active_sessions(user).await.unwrap().len();
            assert_eq!(held, usize::from(!ended), "{user}");
            registry.invalidate_user(user).await.unwrap();
        }
        clock.advance_secs(1);
    }
}
