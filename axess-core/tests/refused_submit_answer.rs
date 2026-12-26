//! What the handler of the refused one of two submits of a login does after
//! the refusal, while the other request holds the login: it renders the form
//! again with a fresh CSRF token, or clears the session.

#![cfg(all(feature = "testing", feature = "memory"))]

use std::collections::BTreeMap;
use std::sync::Arc;

use axess_core::authn::factor::{FactorCredential, ZeroizedString};
use axess_core::authn::service::{AuthnService, FactorOutcome, RequestAuthnService};
use axess_core::authn::{AuditContext, RequestAudit};
use axess_core::blocking::KdfExecutor;
use axess_core::middleware::csrf::{CsrfConfig, CsrfTokenIssuer};
use axess_core::session::extractor::AuthSession;
use axess_core::session::store::{MemorySessionRegistry, MemorySessionStore};
use axess_core::session::{Sessions, UnrecordedSessionEnds};
use axess_core::testing::fixtures as common;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
    response::Response,
    routing::{get, post},
};
use tokio::sync::Notify;
use tower::ServiceExt;

const CSRF_COOKIE: &str = "__Host-axess.csrf";

type Service = RequestAuthnService<MockIdentityStore, MockFactorStore>;

/// Where the request that signs in waits before it answers.
#[derive(Default)]
struct Held {
    verified: Notify,
    answers: Notify,
}

async fn verified(service: &Service, session: &AuthSession) -> bool {
    let password = FactorCredential::Password(ZeroizedString::new("Sample2+"));
    matches!(
        service.verify_factor(&password, session).await,
        Ok(FactorOutcome::Authenticated)
    )
}

fn app(held: &Arc<Held>) -> Router {
    let clock = common::test_clock();
    let registry = MemorySessionRegistry::new().with_clock(Arc::new(clock.clone()));
    let service = AuthnService::builder(
        MockIdentityStore::new()
            .with_clock(clock.clone())
            .with_default_tenant(common::test_tenant())
            .with_user(common::test_user("u1", "alice")),
        MockFactorStore::new()
            .with_factor(common::user_scope(), common::password_config("Sample2+"))
            .with_method(&common::uid("u1"), common::password_method()),
    )
    .with_clock(clock.clone())
    .with_registry(registry.clone())
    .with_kdf_executor(Arc::new(KdfExecutor::inline()))
    .allow_plaintext_factor_secrets()
    .build();
    let service: Arc<Service> =
        Arc::new(service.with_audit_context(RequestAudit::for_test(AuditContext::default())));
    let begin = {
        let service = service.clone();
        move |session: AuthSession| async move {
            let begun = service.begin_login("alice", "default", &session).await;
            begun.map_or("refused", |_| "begun")
        }
    };
    let first = {
        let (service, held) = (service.clone(), held.clone());
        move |session: AuthSession| async move {
            let signed_in = verified(&service, &session).await;
            held.verified.notify_one();
            held.answers.notified().await;
            if signed_in { "signed in" } else { "refused" }
        }
    };
    // Renders the form again, with the token of the session as it is now.
    let second_or_form = {
        let service = service.clone();
        move |session: AuthSession, issuer: CsrfTokenIssuer| async move {
            if verified(&service, &session).await {
                "signed in".to_owned()
            } else {
                issuer.token().await.into_string()
            }
        }
    };
    // Ends what is left of a login that was refused.
    let second_or_clear = move |session: AuthSession| async move {
        if verified(&service, &session).await {
            "signed in"
        } else {
            session.clear().await;
            "refused"
        }
    };
    let who = |session: AuthSession| async move {
        if session.is_authenticated().await {
            "alice"
        } else {
            "guest"
        }
    };
    common::serve_guarded(
        Router::new()
            .route("/begin", get(begin))
            .route("/first", get(first))
            .route("/second-or-form", get(second_or_form))
            .route("/second-or-clear", get(second_or_clear))
            .route("/who", post(who)),
        CsrfConfig::new([43u8; 32]),
        Sessions::new(
            MemorySessionStore::new().with_clock(Arc::new(clock.clone())),
            axess_core::testing::test_signing_key(50),
            registry.handle(),
            UnrecordedSessionEnds::insecure(),
        )
        .with_clock(clock)
        .with_secure(false),
    )
}

/// The cookies of one browser.
#[derive(Clone, Default)]
struct Jar(BTreeMap<String, String>);

impl Jar {
    fn keep(&mut self, answer: &Response) {
        for set in answer.headers().get_all(header::SET_COOKIE) {
            let pair = set.to_str().unwrap().split(';').next().unwrap();
            let (name, value) = pair.split_once('=').unwrap();
            self.0.insert(name.to_owned(), value.to_owned());
        }
    }

    /// A request that presents `token`, or that of the cookie.
    fn request(&self, method: Method, path: &str, token: Option<&str>) -> Request<Body> {
        let cookies: Vec<_> = self.0.iter().map(|(k, v)| format!("{k}={v}")).collect();
        let mut request = Request::builder().method(method).uri(path);
        if !cookies.is_empty() {
            request = request.header(header::COOKIE, cookies.join("; "));
        }
        let cookie = self.0.get(CSRF_COOKIE).map(String::as_str);
        if let Some(token) = token.or(cookie) {
            request = request.header("x-csrf-token", token);
        }
        request.body(Body::empty()).unwrap()
    }
}

async fn text(answer: Response) -> String {
    let body = axum::body::to_bytes(answer.into_body(), 1 << 16).await;
    String::from_utf8(body.unwrap().to_vec()).unwrap()
}

async fn begun(app: &Router) -> Jar {
    let mut jar = Jar::default();
    let request = jar.request(Method::GET, "/begin", None);
    jar.keep(&app.clone().oneshot(request).await.unwrap());
    jar
}

/// The first request has verified the password and has not answered. The form
/// that the refused second one renders can be submitted: its token is the one
/// of the cookie the browser holds.
#[tokio::test]
async fn the_form_a_refused_submit_renders_again_can_be_submitted() {
    let held = Arc::new(Held::default());
    let app = app(&held);
    let mut jar = begun(&app).await;
    let first = app
        .clone()
        .oneshot(jar.request(Method::GET, "/first", None));
    let rest = async {
        held.verified.notified().await;
        let request = jar.request(Method::GET, "/second-or-form", None);
        let answer = app.clone().oneshot(request).await.unwrap();
        jar.keep(&answer);
        let token = text(answer).await;
        assert_ne!(token, "signed in");
        let request = jar.request(Method::POST, "/who", Some(&token));
        let submitted = app.clone().oneshot(request).await.unwrap();
        held.answers.notify_one();
        submitted.status()
    };
    let (first, submitted) = tokio::join!(first, rest);
    assert_eq!(text(first.unwrap()).await, "signed in");
    assert_eq!(submitted, StatusCode::OK);
}

/// The handler clears the session after every refusal. Its answer reaches the
/// browser after that of the request that signed in, and leaves it that
/// request's cookies.
#[tokio::test]
async fn a_refused_submit_that_clears_the_session_leaves_the_browser_signed_in() {
    let held = Arc::new(Held::default());
    let app = app(&held);
    let mut jar = begun(&app).await;
    let first = app
        .clone()
        .oneshot(jar.request(Method::GET, "/first", None));
    let second = async {
        held.verified.notified().await;
        let request = jar.request(Method::GET, "/second-or-clear", None);
        let answer = app.clone().oneshot(request).await.unwrap();
        held.answers.notify_one();
        answer
    };
    let (first, second) = tokio::join!(first, second);
    let (first, second) = (first.unwrap(), second);
    jar.keep(&first);
    jar.keep(&second);
    assert_eq!(text(first).await, "signed in");
    assert_eq!(text(second).await, "refused");

    let request = jar.request(Method::POST, "/who", None);
    let who = app.clone().oneshot(request).await.unwrap();
    assert_eq!(text(who).await, "alice");
}
