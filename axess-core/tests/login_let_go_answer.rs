//! What the browser holds after the refused one of two submits of a login:
//! the refusal leaves the session to the other request, so its answer carries
//! nothing that fits a session nobody was given, and a login the handler
//! begins in its place stands.

#![cfg(all(feature = "oauth", feature = "testing", feature = "memory"))]

use std::collections::BTreeMap;
use std::sync::Arc;

use axess_core::authn::factor::{FactorCredential, ZeroizedString};
use axess_core::authn::service::{AuthnService, FactorOutcome, RequestAuthnService};
use axess_core::authn::{AuditContext, RequestAudit};
use axess_core::blocking::KdfExecutor;
use axess_core::middleware::csrf::CsrfConfig;
use axess_core::session::extractor::AuthSession;
use axess_core::session::store::{MemorySessionRegistry, MemorySessionStore};
use axess_core::session::{Sessions, UnrecordedSessionEnds};
use axess_core::testing::fixtures as common;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_factors::oauth::{MockOAuthProvider, OAuthLoginOptions};
use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use tokio::sync::Notify;
use tower::ServiceExt;

const CSRF_COOKIE: &str = "__Host-axess.csrf";

type Service = RequestAuthnService<MockIdentityStore, MockFactorStore>;

/// The points two requests of one login wait for each other at.
#[derive(Default)]
struct Gates {
    /// The second request has loaded the session.
    second_loaded: Notify,
    /// The first has verified the password, and with it taken the stamp.
    first_verified: Notify,
    /// The first may answer.
    first_answers: Notify,
    /// The second may verify.
    second_verifies: Notify,
}

async fn verified(service: &Service, session: &AuthSession) -> bool {
    let password = FactorCredential::Password(ZeroizedString::new("Sample2+"));
    matches!(
        service.verify_factor(&password, session).await,
        Ok(FactorOutcome::Authenticated)
    )
}

fn app(gates: &Arc<Gates>) -> Router {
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
    .with_oauth_provider(MockOAuthProvider::new("idp").with_clock(Arc::new(clock.clone())))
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
        let (service, gates) = (service.clone(), gates.clone());
        move |session: AuthSession| async move {
            let signed_in = verified(&service, &session).await;
            gates.first_verified.notify_one();
            gates.first_answers.notified().await;
            if signed_in { "signed in" } else { "refused" }
        }
    };
    let second = {
        let (service, gates) = (service.clone(), gates.clone());
        move |session: AuthSession| async move {
            gates.second_loaded.notify_one();
            gates.second_verifies.notified().await;
            if verified(&service, &session).await {
                "signed in"
            } else {
                "refused"
            }
        }
    };
    // A refused password sends the browser to the identity provider instead.
    let second_or_idp = {
        let (service, gates) = (service.clone(), gates.clone());
        move |session: AuthSession| async move {
            gates.second_loaded.notify_one();
            gates.second_verifies.notified().await;
            if verified(&service, &session).await {
                return "signed in".into_response();
            }
            let options = OAuthLoginOptions::default();
            match service.begin_oauth_login("idp", &options, &session).await {
                Ok((url, _)) => Redirect::to(url.as_str()).into_response(),
                Err(_) => "no provider".into_response(),
            }
        }
    };
    let save = |session: AuthSession| async move {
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
            .route("/second", get(second))
            .route("/second-or-idp", get(second_or_idp))
            .route("/save", post(save)),
        CsrfConfig::new([42u8; 32]),
        Sessions::new(
            MemorySessionStore::new().with_clock(Arc::new(clock.clone())),
            axess_core::testing::test_signing_key(48),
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

    fn request(&self, method: Method, path: &str) -> Request<Body> {
        let cookies: Vec<_> = self.0.iter().map(|(k, v)| format!("{k}={v}")).collect();
        let mut request = Request::builder().method(method).uri(path);
        if !cookies.is_empty() {
            request = request.header(header::COOKIE, cookies.join("; "));
        }
        if let Some(token) = self.0.get(CSRF_COOKIE) {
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
    let answer = app.clone().oneshot(jar.request(Method::GET, "/begin"));
    jar.keep(&answer.await.unwrap());
    jar
}

/// Both requests have loaded the session. The first signs in and answers,
/// then the second is refused. The browser is signed in, and its next post
/// is not refused for the CSRF token the second answer left it.
#[tokio::test]
async fn a_refused_second_submit_leaves_the_browser_its_csrf_token() {
    let gates = Arc::new(Gates::default());
    let app = app(&gates);
    let mut jar = begun(&app).await;
    let first = app.clone().oneshot(jar.request(Method::GET, "/first"));
    let second = app.clone().oneshot(jar.request(Method::GET, "/second"));

    let first = async {
        gates.second_loaded.notified().await;
        gates.first_answers.notify_one();
        let answer = first.await.unwrap();
        gates.second_verifies.notify_one();
        answer
    };
    let (second, first) = tokio::join!(second, first);
    let second = second.unwrap();
    jar.keep(&first);
    jar.keep(&second);
    assert_eq!(text(first).await, "signed in");
    assert_eq!(text(second).await, "refused");

    let saved = app
        .oneshot(jar.request(Method::POST, "/save"))
        .await
        .unwrap();
    assert_eq!(saved.status(), StatusCode::OK);
    assert_eq!(text(saved).await, "alice");
}

/// The second request is refused while the first, which took the stamp, has
/// not answered, and its handler begins a login at the identity provider. The
/// answer is that login's redirect.
#[tokio::test]
async fn an_oauth_login_begun_after_the_refusal_is_stored() {
    let gates = Arc::new(Gates::default());
    let app = app(&gates);
    let jar = begun(&app).await;
    let first = app.clone().oneshot(jar.request(Method::GET, "/first"));
    let second = app
        .clone()
        .oneshot(jar.request(Method::GET, "/second-or-idp"));

    let first = async {
        gates.second_loaded.notified().await;
        first.await.unwrap()
    };
    let second = async {
        let answer = second.await.unwrap();
        gates.first_answers.notify_one();
        answer
    };
    let verifies = async {
        gates.first_verified.notified().await;
        gates.second_verifies.notify_one();
    };
    let (second, first, ()) = tokio::join!(second, first, verifies);
    assert_eq!(text(first).await, "signed in");
    assert_eq!(second.status(), StatusCode::SEE_OTHER);
}
