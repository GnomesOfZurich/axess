//! A login the handler gave up leaves a guest under the key the sign-in
//! minted, and the CSRF cookie of that response is one for that key.

#![cfg(all(feature = "oauth", feature = "testing", feature = "memory"))]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use axess_core::authn::service::{AuthnService, RequestAuthnService};
use axess_core::authn::{AuditContext, FederatedProvider, RequestAudit};
use axess_core::middleware::csrf::{CsrfConfig, CsrfFormToken};
use axess_core::session::extractor::AuthSession;
use axess_core::session::store::{MemorySessionRegistry, MemorySessionStore};
use axess_core::session::{Sessions, UnrecordedSessionEnds};
use axess_core::testing::fixtures as common;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_core::testing::oauth_provider::{BegunFor, FinishedLogin, leave_finished_login};
use axess_factors::oauth::OAuthClaims;
use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
    routing::{get, post},
};
use tower::ServiceExt;

const CSRF_COOKIE: &str = "__Host-axess.csrf";

type Service = Arc<RequestAuthnService<MockIdentityStore, MockFactorStore>>;

fn claims(sid: &str) -> OAuthClaims {
    OAuthClaims {
        provider: "idp".into(),
        subject: "idp-alice".into(),
        email: None,
        email_verified: None,
        name: None,
        groups: vec![],
        roles: vec![],
        access_token: None,
        refresh_token: None,
        oidc_sid: Some(sid.to_owned()),
        id_token_hint: None,
        additional_claims: serde_json::Value::Null,
        nonce: None,
        dpop_key: None,
    }
}

/// Complete a login of Alice, waiting a quarter of a second for it.
async fn log_in(service: Service, session: AuthSession, sid: &'static str) -> &'static str {
    let claims = claims(sid);
    let login = FinishedLogin {
        claims: &claims,
        at: common::start(),
        issuer: Some("https://idp.example.org"),
        kind: FederatedProvider::Custom("idp".into()),
        begun_for: BegunFor::NoTenant,
    };
    leave_finished_login(&session, login).await;
    let user = common::test_user("u1", "alice");
    let work = service.complete_oauth_login(&user, &claims, &session);
    match tokio::time::timeout(Duration::from_millis(250), work).await {
        Ok(Ok(())) => "done",
        Ok(Err(_)) => "refused",
        Err(_) => "gave up",
    }
}

/// A browser: its cookies, and the token of the CSRF cookie sent beside it.
struct Browser {
    app: Router,
    jar: BTreeMap<String, String>,
}

impl Browser {
    async fn send(&mut self, method: Method, path: &str) -> (StatusCode, String) {
        let cookies: Vec<String> = self.jar.iter().map(|(k, v)| format!("{k}={v}")).collect();
        let mut request = Request::builder().method(method).uri(path);
        if !cookies.is_empty() {
            request = request.header(header::COOKIE, cookies.join("; "));
        }
        if let Some(token) = self.jar.get(CSRF_COOKIE) {
            request = request.header("x-csrf-token", token);
        }
        let request = request.body(Body::empty()).unwrap();
        let answer = self.app.clone().oneshot(request).await.unwrap();
        for set in answer.headers().get_all(header::SET_COOKIE) {
            let pair = set.to_str().unwrap().split(';').next().unwrap();
            let (name, value) = pair.split_once('=').unwrap();
            self.jar.insert(name.to_owned(), value.to_owned());
        }
        let status = answer.status();
        let body = axum::body::to_bytes(answer.into_body(), 1 << 16)
            .await
            .unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }
}

#[tokio::test(start_paused = true)]
async fn a_post_after_a_login_given_up_passes_the_csrf_check() {
    let clock = common::test_clock();
    let registry = MemorySessionRegistry::new().with_clock(Arc::new(clock.clone()));
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(common::test_tenant())
        .with_user(common::test_user("u1", "alice"));
    let service: Service = Arc::new(
        AuthnService::builder(identity.clone(), MockFactorStore::new())
            .with_clock(clock.clone())
            .with_registry(registry.clone())
            .build()
            .with_audit_context(RequestAudit::for_test(AuditContext::default())),
    );
    let again = service.clone();
    let app = common::serve_guarded(
        Router::new()
            .route(
                "/in",
                get(
                    move |session: AuthSession| async move { log_in(service, session, "s1").await },
                ),
            )
            .route(
                "/page",
                get(|token: CsrfFormToken| async move { token.into_string() }),
            )
            .route(
                "/in-again",
                post(move |session: AuthSession| async move { log_in(again, session, "s2").await }),
            )
            .route("/note", post(|| async { "noted" })),
        CsrfConfig::new([42u8; 32]),
        Sessions::new(
            MemorySessionStore::new().with_clock(Arc::new(clock.clone())),
            axess_core::testing::test_signing_key(47),
            registry.handle(),
            UnrecordedSessionEnds::insecure(),
        )
        .with_clock(clock)
        .with_secure(false),
    );
    let mut browser = Browser {
        app,
        jar: BTreeMap::new(),
    };
    assert_eq!(browser.send(Method::GET, "/in").await.1, "done");
    assert_eq!(browser.send(Method::GET, "/page").await.0, StatusCode::OK);
    assert_eq!(browser.send(Method::POST, "/note").await.1, "noted");

    identity.arm_record_event_hang();
    assert_eq!(browser.send(Method::POST, "/in-again").await.1, "gave up");
    identity.disarm_record_event_hang();

    assert_eq!(
        browser.send(Method::POST, "/note").await,
        (StatusCode::OK, "noted".to_owned()),
        "the CSRF cookie of that answer fits the session it left"
    );
}
