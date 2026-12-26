//! An administrator acting as a user cannot enrol a second factor in that
//! user's name: neither the enrolment page nor its form takes the session.

use axess::authn::{
    AuditContext, AuthnScope, AuthnService, FactorKind, FactorStore, IdentityLookup, RequestAudit,
    TenantId,
};
use axess::csrf::CsrfFormToken;
use axess::testing::{AuthSessionTestExt, test_session};
use axess::{App, AuthSession, CompositeHealthCheck};
use axess_clock::Clock as _;
use axess_clock::testing::MockClock;
use axess_example_sqlite::models::backend::{OurBackend, SEED_PASSWORD, seed};
use axess_example_sqlite::web::app::{AppMetrics, AppState, factor_secret_cipher_on};
use axess_example_sqlite::web::auth::{SetupTotpForm, post_setup_totp, setup_totp_page};
use axum::Form;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use sqlx::sqlite::SqlitePoolOptions;
use std::sync::Arc;

/// The application's state over the seeded database, and its tenant.
async fn seeded(clock: &MockClock) -> (AppState, TenantId) {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .expect("connect");
    sqlx::migrate!().run(&pool).await.expect("migrations");
    let factor_cipher = factor_secret_cipher_on(Arc::new(clock.clone())).expect("cipher");
    seed(clock, &pool, &factor_cipher).await.expect("seed");
    let backend = OurBackend::new(pool).with_clock(Arc::new(clock.clone()));
    let tenant = backend.find_tenant("default").await.expect("the store");
    let tenant = tenant.expect("the seeded tenant").id;
    let service = AuthnService::builder_from_backend(backend.clone())
        .with_clock(clock.clone())
        .build();
    let state = AppState {
        service: Arc::new(service),
        backend,
        health: Arc::new(CompositeHealthCheck::new()),
        metrics: Arc::new(AppMetrics::new()),
        factor_cipher,
    };
    (state, tenant)
}

async fn page(state: &AppState, session: &AuthSession) -> Response {
    let csrf = CsrfFormToken::for_test("token");
    let answer = setup_totp_page(App(state.clone()), session.clone(), csrf).await;
    answer.into_response()
}

async fn form(state: &AppState, session: &AuthSession, code: String) -> Response {
    let csrf = CsrfFormToken::for_test("token");
    let current_password = SEED_PASSWORD.into();
    let form = Form(SetupTotpForm {
        code,
        current_password,
    });
    let answer = post_setup_totp(App(state.clone()), session.clone(), csrf, form).await;
    answer.into_response()
}

fn code_of(secret: &str) -> String {
    let secret = totp_rs::Secret::try_from_base32(secret).expect("base32");
    let totp = totp_rs::Builder::new().with_secret(secret).build();
    let now = u64::try_from(MockClock::reference_time().unix_seconds()).expect("after 1970");
    totp.expect("totp").generate(now).to_string()
}

#[tokio::test]
async fn an_impersonated_session_cannot_enrol_totp() {
    let clock = MockClock::at_reference();
    let (state, tenant) = seeded(&clock).await;
    let user = async |name: &str| {
        let found = state.backend.find_user(name, &tenant).await;
        found.expect("the store").expect("a seeded user")
    };
    let (alice, bob) = (user("alice").await, user("bob").await);
    let scope = AuthnScope::User {
        tenant_id: tenant,
        user_id: alice.id,
    };
    let enrolled = async || {
        let factor = state.backend.load_factor(&scope, FactorKind::Totp).await;
        factor.expect("the store").is_some()
    };

    // Bob acts as alice.
    let session = test_session();
    session.set_authenticated(bob.id, tenant, clock.now()).await;
    state
        .service
        .with_audit_context(RequestAudit::for_test(AuditContext::default()))
        .begin_impersonation(&bob, &alice, &session)
        .await
        .expect("bob acts as alice");
    assert_eq!(page(&state, &session).await.status(), StatusCode::FORBIDDEN);
    let pending = session.get_custom("pending_totp_secret").await;
    assert!(pending.is_none(), "no secret is made for the session");

    // A secret the session holds already does not help the form.
    let secret = axess::generate_totp_secret(&axess::SystemRng);
    assert!(
        session
            .set_custom("pending_totp_secret", secret.clone().into())
            .await
    );
    let refused = form(&state, &session, code_of(&secret)).await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert!(!enrolled().await);

    // Alice's own session enrols with the same form.
    let session = test_session();
    session
        .set_authenticated(alice.id, tenant, clock.now())
        .await;
    assert_eq!(page(&state, &session).await.status(), StatusCode::OK);
    let secret = session.get_custom("pending_totp_secret").await;
    let secret = secret.expect("the page made a secret");
    let code = code_of(secret.as_str().expect("text"));
    let taken = form(&state, &session, code).await;
    assert!(taken.status().is_success(), "{}", taken.status());
    assert!(enrolled().await);
}
