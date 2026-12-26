//! The tenant a login was begun for holds at its completion whatever the
//! session's custom data has grown to: a session over its limit loses that
//! data at the next write, and taking the claim lock is a write.
//!
//! Run with: `cargo test -p axess-core --features testing,oauth,jwt-aws-lc --test oauth_login_tenant`

#![cfg(all(feature = "testing", feature = "oauth"))]

use axess_core::testing::fixtures as common;

use axess_core::authn::service::{AuthnService, OAuthCallbackRoute};
use axess_core::authn::types::{Tenant, User};
use axess_core::authn::{AuditContext, RequestAudit};
use axess_core::session::extractor::AuthSession;
use axess_core::session::{Sessions, UnrecordedSessionEnds, store::MemorySessionStore};
use axess_core::stack::{SessionOnly, Stacked};
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_factors::oauth::{MockOAuthProvider, OAuthLoginOptions, keys};
use axum::{
    Router,
    body::Body,
    http::{Request, header},
    routing::get,
};
use std::sync::Arc;
use tower::ServiceExt;

/// The limit the sessions of these tests hold their custom data to.
const LIMIT: usize = 2048;

/// Send `path` with `cookie`; the body, and the cookie the browser holds next.
async fn send(app: &Router, path: &str, cookie: Option<String>) -> (String, Option<String>) {
    let mut request = Request::get(path);
    if let Some(cookie) = &cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let next = response
        .headers()
        .get(header::SET_COOKIE)
        .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_owned())
        .or(cookie);
    let body = axum::body::to_bytes(response.into_body(), 1 << 16)
        .await
        .unwrap();
    (String::from_utf8(body.to_vec()).unwrap(), next)
}

/// Begin a login for tenant `t1`, finish it at the callback, and complete it
/// for `user` in a third request, before which `padding` bytes of the
/// application's data are stored in the session under a higher limit.
async fn complete_for(user: User, padding: usize) -> String {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(common::test_tenant())
        // Active too, so that nothing but the login's tenant refuses its users.
        .with_tenant(Tenant {
            id: common::tid("t2"),
            identifier: "other".into(),
            ..common::test_tenant()
        })
        .with_user(user.clone());
    let svc = Arc::new(
        AuthnService::builder(identity, MockFactorStore::new())
            .with_clock(clock.clone())
            .with_oauth_provider(
                MockOAuthProvider::new("idp")
                    .with_clock(Arc::new(clock.clone()))
                    .with_user("alice", "a@example.com", vec![], vec![]),
            )
            .build()
            .with_audit_context(RequestAudit::for_test(AuditContext::default())),
    );
    let finished = Arc::new(tokio::sync::Mutex::new(None));

    let begin = {
        let svc = svc.clone();
        move |session: AuthSession| async move {
            svc.begin_oauth_login_in_tenant(
                "idp",
                &OAuthLoginOptions::default(),
                &common::tid("t1"),
                &session,
            )
            .await
            .expect("begin");
            "begun"
        }
    };
    let callback = {
        let (svc, finished) = (svc.clone(), finished.clone());
        move |session: AuthSession| async move {
            let state = session
                .get_custom(keys::CSRF_STATE)
                .await
                .and_then(|v| v.as_str().map(str::to_owned))
                .expect("the ceremony's state");
            let claims = svc
                .finish_oauth_login(
                    OAuthCallbackRoute::global("idp"),
                    "code",
                    &state,
                    None,
                    &session,
                )
                .await
                .expect("finish");
            *finished.lock().await = Some(claims);
            "finished"
        }
    };
    let complete = move |session: AuthSession| async move {
        let claims = finished.lock().await.take().expect("the callback's claims");
        let held = session.get_custom("app.draft").await.expect("the draft");
        assert_eq!(held.as_str().map(str::len), Some(padding));
        let outcome = svc.complete_oauth_login(&user, &claims, &session).await;
        let signed_in = session.is_authenticated().await;
        match outcome {
            Ok(()) => format!("completed signed_in={signed_in}"),
            Err(e) => format!("{e:?} signed_in={signed_in}"),
        }
    };
    let store = MemorySessionStore::new().with_clock(Arc::new(clock.clone()));
    let sessions = |limit: usize| {
        Sessions::without_registry_insecure(
            store.clone(),
            axess_core::testing::test_signing_key(45),
            UnrecordedSessionEnds::insecure(),
        )
        .with_clock(clock.clone())
        .with_secure(false)
        .with_max_custom_bytes(limit)
    };
    let app = common::serve_session_only(
        Router::<Stacked<SessionOnly>>::new()
            .route("/begin", get(begin))
            .route("/callback", get(callback))
            .route("/complete", get(complete)),
        sessions(LIMIT),
    );
    let draft = move |session: AuthSession| async move {
        let draft = "x".repeat(padding);
        let kept = session.set_custom("app.draft", draft.into()).await;
        if kept { "kept" } else { "refused" }
    };
    let higher = common::serve_session_only(
        Router::<Stacked<SessionOnly>>::new().route("/draft", get(draft)),
        sessions(4 * LIMIT),
    );

    let (begun, cookie) = send(&app, "/begin", None).await;
    assert_eq!(begun, "begun");
    let (called_back, cookie) = send(&app, "/callback", cookie).await;
    assert_eq!(called_back, "finished");
    let (drafted, cookie) = send(&higher, "/draft", cookie).await;
    assert_eq!(drafted, "kept");
    send(&app, "/complete", cookie).await.0
}

/// A user of another tenant is refused, also when the application's data has
/// taken the stored session over its limit.
#[tokio::test]
async fn a_user_of_another_tenant_is_refused_when_the_session_is_over_its_limit() {
    for padding in [0, 2 * LIMIT] {
        let outcome = complete_for(
            common::test_user_in_tenant("u2", "a@example.com", "t2"),
            padding,
        )
        .await;
        assert_eq!(
            outcome, "CrossTenant signed_in=false",
            "with {padding} bytes of the application's data in the session"
        );
    }
}

/// A user of the login's tenant completes it in the same session.
#[tokio::test]
async fn a_user_of_the_logins_tenant_completes_it_when_the_session_is_over_its_limit() {
    for padding in [0, 2 * LIMIT] {
        let outcome = complete_for(common::test_user("u1", "a@example.com"), padding).await;
        assert_eq!(
            outcome, "completed signed_in=true",
            "with {padding} bytes of the application's data in the session"
        );
    }
}
