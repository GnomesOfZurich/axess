//! The signup handler spends the same Argon2 work whether the username is
//! free or taken: one run at the service's current cost, the strict
//! profile's here, counted run by run with the parameters each ran at. It
//! writes nothing before the address is verified, and a verification whose
//! auth method cannot be stored leaves no account behind. A signup an
//! earlier release began, which stored the account, its password and its
//! auth method at the start, completes with them.

use axess::authn::{
    AuditContext, AuthnService, BreachedPasswordList, FactorSecretCipher, RequestAudit,
};
use axess::blocking::KdfExecutor;
use axess::csrf::CsrfFormToken;
use axess::profile::SecurityProfile;
use axess::{App, CompositeHealthCheck, MetricSinks};
use axess_clock::testing::MockClock;
use axess_core::testing::password_recording::{self, Parameters};
use axess_core::testing::test_session;
use axess_example_sqlite::models::backend::{OurBackend, seed};
use axess_example_sqlite::web::app::{AppMetrics, AppState};
use axess_example_sqlite::web::auth::{SignupForm, VerifyEmailQuery, post_signup, verify_email};
use axum::extract::Form;
use axum::response::IntoResponse;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use std::str::FromStr;
use std::sync::Arc;

/// The example's state on a seeded in-memory database, its service under
/// the strict profile with password hashing on the calling thread.
async fn state() -> AppState {
    let clock = MockClock::at_reference();
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::from_str("sqlite::memory:")
                .unwrap()
                .create_if_missing(true),
        )
        .await
        .expect("connect in-memory sqlite");
    sqlx::migrate!().run(&pool).await.expect("migrations");
    let cipher = Arc::new(
        FactorSecretCipher::new(*b"0123456789abcdef0123456789abcdeF")
            .with_clock(Arc::new(clock.clone())),
    );
    seed(&clock, &pool, &cipher).await.expect("seed");
    let backend = OurBackend::new(pool).with_clock(Arc::new(clock.clone()));
    let metrics = Arc::new(AppMetrics::new());
    let builder = AuthnService::builder(backend.clone(), backend.clone())
        .with_clock(Arc::new(clock.clone()))
        .with_kdf_executor(Arc::new(KdfExecutor::inline()))
        .with_factor_secret_cipher(cipher.clone())
        .with_metrics(MetricSinks::all(metrics.clone()))
        .with_breached_password_check(BreachedPasswordList::new(["Password1234"]));
    let service = SecurityProfile::Strict
        .values()
        .authn_service_builder(builder)
        .build();
    AppState {
        service: Arc::new(service),
        backend,
        health: Arc::new(CompositeHealthCheck::new()),
        metrics,
        factor_cipher: cipher,
    }
}

/// The Argon2 runs one signup of `username` spends, sorted.
async fn signup_runs(state: &AppState, username: &str) -> Vec<Parameters> {
    let recording = password_recording::start();
    let response = post_signup(
        App(state.clone()),
        test_session(),
        CsrfFormToken::for_test("token"),
        RequestAudit::for_test(AuditContext::default()),
        Form(SignupForm {
            username: username.to_owned(),
            fullname: "Carol Example".to_owned(),
            email: "carol@example.com".to_owned(),
            password: "Sample2+LongEnough".to_owned(),
        }),
    )
    .await
    .into_response();
    assert!(response.status().is_success(), "{}", response.status());
    let mut runs = recording.take();
    runs.sort_unstable();
    runs
}

/// How many users hold `username`.
async fn users_named(state: &AppState, username: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM users WHERE identifier = ?1")
        .bind(username)
        .fetch_one(state.backend.pool())
        .await
        .expect("count")
}

#[tokio::test]
async fn either_signup_path_spends_one_run_at_the_current_cost() {
    let state = state().await;
    let strict = SecurityProfile::Strict.values().argon2_cost;
    let one_run = vec![(strict.m_cost_kib(), strict.t_cost(), strict.p_cost())];

    assert_eq!(
        signup_runs(&state, "carol").await,
        one_run,
        "a free username"
    );
    assert_eq!(
        signup_runs(&state, "alice").await,
        one_run,
        "a taken username"
    );
}

/// A signup writes no user and no credential before the address is
/// verified: the username stays free and nothing refers to a user that does
/// not exist.
#[tokio::test]
async fn a_signup_writes_nothing_before_the_address_is_verified() {
    let state = state().await;
    signup_runs(&state, "carol").await;

    assert_eq!(users_named(&state, "carol").await, 0);
    let orphans: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM factor_configs WHERE user_id NOT IN (SELECT id FROM users)",
    )
    .fetch_one(state.backend.pool())
    .await
    .expect("count");
    assert_eq!(orphans, 0);
}

/// The verification link creates the account; when the example cannot store
/// its auth method, the account and its password are removed again and the
/// session signed out, so the person can sign up again.
#[tokio::test]
async fn a_verification_whose_method_cannot_be_stored_leaves_no_account() {
    use axess::authn::{EntityState, SignupOutcome, User};
    let state = state().await;
    sqlx::query(
        "CREATE TRIGGER refuse_methods BEFORE INSERT ON auth_methods
         BEGIN SELECT RAISE(ABORT, 'refused'); END",
    )
    .execute(state.backend.pool())
    .await
    .expect("trigger");
    let session = test_session();
    let user = User::new(
        "00000000-0000-0000-0000-0000000000c1",
        axess::authn::TenantId::system().to_string(),
        "carol",
        "Carol Example",
        EntityState::Candidate,
        axess::authn::UserId::system(),
        state.backend.clock().now(),
    )
    .expect("a valid user");
    let SignupOutcome::Started(Some(verification)) = state
        .service
        .with_audit_context(RequestAudit::for_test(AuditContext::default()))
        .begin_signup(user, Some("Sample2+LongEnough"), "default", &session)
        .await
        .expect("the signup begins")
    else {
        panic!("a free username carries its secret");
    };

    let response = verify_email(
        App(state.clone()),
        session.clone(),
        RequestAudit::for_test(AuditContext::default()),
        axum::extract::Query(VerifyEmailQuery {
            token: verification.secret().to_owned(),
        }),
    )
    .await;

    assert!(!response.status().is_redirection(), "{}", response.status());
    assert_eq!(
        users_named(&state, "carol").await,
        0,
        "the account was removed"
    );
    let left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM factor_configs WHERE user_id = '00000000-0000-0000-0000-0000000000c1'",
    )
    .fetch_one(state.backend.pool())
    .await
    .expect("count");
    assert_eq!(left, 0, "the password was removed with the account");
    assert!(!session.is_authenticated().await);
}

/// An earlier release of this example stored the account at the start of a
/// signup, as a candidate, with its password and its auth method, and left
/// the session pending it. Submitted again from that session, the signup is
/// resumed, and its verification link signs the person in with the account,
/// the password and the one auth method that release stored.
#[tokio::test]
async fn a_signup_an_earlier_release_began_completes_with_its_auth_method() {
    use axess::authn::{
        AuthnScope, EntityState, FactorConfig, FactorStore, IdentityAdmin, IdentityLookup,
        PasswordConfig, PasswordRules, SignupOutcome, User, ZeroizedString,
    };
    use axess_core::session::data::{WorkflowKind, WorkflowState};
    const PASSWORD: &str = "Sample2+LongEnough";
    let state = state().await;
    let tenant: String = sqlx::query_scalar("SELECT id FROM tenants WHERE identifier = 'default'")
        .fetch_one(state.backend.pool())
        .await
        .expect("the seeded tenant");
    let now = state.backend.clock().now();
    let user = |id: &str| {
        User::new(
            id,
            tenant.as_str(),
            "carol",
            "Carol Example",
            EntityState::Candidate,
            axess::authn::UserId::system(),
            now,
        )
        .expect("a valid user")
    };

    // What the earlier release wrote when the signup began.
    let earlier = user("00000000-0000-0000-0000-0000000000c1");
    state
        .backend
        .create_user(earlier.clone())
        .await
        .expect("the candidate");
    let hash = state
        .service
        .hash_chosen_password(PASSWORD, &PasswordRules::default())
        .await
        .expect("the password hashes");
    state
        .backend
        .save_factor(
            &AuthnScope::User {
                tenant_id: earlier.tenant_id,
                user_id: earlier.id,
            },
            FactorConfig::Password(PasswordConfig {
                hash: ZeroizedString::new(hash),
                rules: PasswordRules::default(),
                password_id: None,
            }),
        )
        .await
        .expect("the password");
    sqlx::query(
        "INSERT INTO auth_methods (id, name, steps_json, user_id, tenant_id, enabled)
         VALUES ('00000000-0000-0000-0000-0000000000d1', 'password', ?1, ?2, ?3, 1)",
    )
    .bind(serde_json::json!([{"Required": "Password"}]).to_string())
    .bind(earlier.id.to_string())
    .bind(earlier.tenant_id.to_string())
    .execute(state.backend.pool())
    .await
    .expect("the auth method");
    let session = test_session();
    session
        .set_pending_workflow(
            earlier.id,
            earlier.tenant_id,
            WorkflowState::new(WorkflowKind::Signup, 1, now)
                .with_verification("0".repeat(64), axess_clock::Until::At(now)),
        )
        .await;

    let SignupOutcome::Started(Some(verification)) = state
        .service
        .with_audit_context(RequestAudit::for_test(AuditContext::default()))
        .begin_signup(
            user("00000000-0000-0000-0000-0000000000c2"),
            Some(PASSWORD),
            "default",
            &session,
        )
        .await
        .expect("the signup is resubmitted")
    else {
        panic!("the earlier signup is resumed with a secret");
    };
    let response = verify_email(
        App(state.clone()),
        session.clone(),
        RequestAudit::for_test(AuditContext::default()),
        axum::extract::Query(VerifyEmailQuery {
            token: verification.secret().to_owned(),
        }),
    )
    .await;

    assert!(response.status().is_redirection(), "{}", response.status());
    assert!(session.is_authenticated().await);
    let account = state
        .backend
        .find_user("carol", &earlier.tenant_id)
        .await
        .expect("the lookup")
        .expect("the account is kept");
    assert_eq!(account.id, earlier.id);
    assert!(
        matches!(account.status, EntityState::Active),
        "{:?}",
        account.status
    );
    let methods: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_methods WHERE user_id = ?1")
        .bind(earlier.id.to_string())
        .fetch_one(state.backend.pool())
        .await
        .expect("count");
    assert_eq!(methods, 1);
}
