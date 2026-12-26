//! What a sign-in the handler gave up leaves behind: the session the request
//! ended before it, the registry entry it made, the step-up it was finishing,
//! and the sign-ins that do not go through the login's audit row.

#![cfg(all(feature = "oauth", feature = "testing", feature = "memory"))]

mod hotp_code;
mod totp_code;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axess_clock::{Clock, testing::MockClock};
use axess_core::authn::event::AuthEventType;
use axess_core::authn::factor::{FactorCredential, FactorKind};
use axess_core::authn::service::{AuthnService, FactorOutcome, RequestAuthnService, SignupOutcome};
use axess_core::authn::store::{FactorStore, IdentityLookup};
use axess_core::authn::types::{AuthnScope, EntityState, User};
use axess_core::authn::{AuditContext, FederatedProvider, RequestAudit};
use axess_core::session::extractor::AuthSession;
use axess_core::session::store::{MemorySessionRegistry, MemorySessionStore, SessionRegistry};
use axess_core::session::{Sessions, UnrecordedSessionEnds};
use axess_core::testing::AuthSessionTestExt;
use axess_core::testing::fixtures as common;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_core::testing::oauth_provider::{BegunFor, FinishedLogin, leave_finished_login};
use axess_core::testing::registry_double::{RegistryCall, RegistryDouble};
use axess_factors::oauth::OAuthClaims;
use axum::{
    Router,
    body::Body,
    extract::Path,
    http::{Request, header},
    routing::get,
};
use totp_code::generate_totp_code;
use tower::ServiceExt;

const SECRET: &str = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
const PASSWORD: &str = "Sample2+longer-than-twelve";
const PATIENCE: Duration = Duration::from_millis(250);

type Service = Arc<RequestAuthnService<MockIdentityStore, MockFactorStore>>;

/// Who keeps the session registry.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Registry {
    Both,
    Service,
    Nobody,
}

struct World {
    app: Router,
    authn: AuthnService<MockIdentityStore, MockFactorStore>,
    clock: MockClock,
    identity: MockIdentityStore,
    factors: MockFactorStore,
    registry: RegistryDouble,
    /// While set, a registration is made and its answer never arrives.
    answers_lost: Arc<AtomicBool>,
    jar: Option<String>,
}

fn person(label: &str) -> User {
    let name = match label {
        "u1" => "alice",
        "u2" => "bob",
        _ => "ops",
    };
    common::test_user(label, name)
}

fn claims(user: &str, sid: &str) -> OAuthClaims {
    OAuthClaims {
        provider: "idp".into(),
        subject: format!("idp-{user}"),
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

/// What a handler that waits no longer than [`PATIENCE`] for `work` answers.
async fn at_most<T, E>(work: impl Future<Output = Result<T, E>>) -> &'static str {
    match tokio::time::timeout(PATIENCE, work).await {
        Ok(Ok(_)) => "done",
        Ok(Err(_)) => "refused",
        Err(_) => "gave up",
    }
}

/// Complete a provider's login of `user` whose callback is finished.
async fn complete(service: Service, session: AuthSession, user: String, sid: String) -> String {
    let claims = claims(&user, &sid);
    let login = FinishedLogin {
        claims: &claims,
        at: common::start(),
        issuer: Some("https://idp.example.org"),
        kind: FederatedProvider::Custom("idp".into()),
        begun_for: BegunFor::NoTenant,
    };
    leave_finished_login(&session, login).await;
    let user = person(&user);
    at_most(service.complete_oauth_login(&user, &claims, &session))
        .await
        .to_owned()
}

async fn who(session: AuthSession) -> &'static str {
    if !session.is_authenticated().await {
        return "guest";
    }
    let user = session.user_id().await;
    if user == Some(common::uid("u1")) {
        "alice"
    } else if user == Some(common::uid("u2")) {
        "bob"
    } else {
        "another"
    }
}

impl World {
    fn new(kept: Registry) -> Self {
        let clock = common::test_clock();
        let answers_lost = Arc::new(AtomicBool::new(false));
        let lost = answers_lost.clone();
        let registry =
            RegistryDouble::over(MemorySessionRegistry::new().with_clock(Arc::new(clock.clone())))
                .after(move |call, _| {
                    let lost = lost.clone();
                    async move {
                        if matches!(call, RegistryCall::Register { .. })
                            && lost.load(Ordering::SeqCst)
                        {
                            std::future::pending::<()>().await;
                        }
                    }
                });
        let identity = MockIdentityStore::new()
            .with_clock(clock.clone())
            .with_tenant(common::test_tenant())
            .with_user(person("u1"))
            .with_user(person("u2"))
            .with_user(person("admin"));
        let factors =
            MockFactorStore::new().with_factor(common::user_scope(), common::totp_config(SECRET));
        let mut builder = AuthnService::builder(identity.clone(), factors.clone())
            .with_clock(clock.clone())
            .allow_plaintext_factor_secrets();
        if kept != Registry::Nobody {
            builder = builder.with_registry(registry.clone());
        }
        let authn = builder.build();
        let service: Service =
            Arc::new(authn.with_audit_context(RequestAudit::for_test(AuditContext::default())));
        let store = MemorySessionStore::new().with_clock(Arc::new(clock.clone()));
        let key = axess_core::testing::test_signing_key(47);
        let sessions = if kept == Registry::Both {
            Sessions::new(
                store,
                key,
                registry.clone().handle(),
                UnrecordedSessionEnds::insecure(),
            )
            .with_clock(clock.clone())
        } else {
            Sessions::without_registry_insecure(store, key, UnrecordedSessionEnds::insecure())
                .with_clock(clock.clone())
        };
        let app = common::serve_session_only(
            Router::new()
                .route("/who", get(who))
                .route(
                    "/in/{user}/{sid}",
                    get({
                        let service = service.clone();
                        move |session: AuthSession, Path((user, sid)): Path<(String, String)>| async move {
                            complete(service, session, user, sid).await
                        }
                    }),
                )
                // The application clears the session before it signs in.
                .route(
                    "/clear-then-in/{user}/{sid}",
                    get({
                        let service = service.clone();
                        move |session: AuthSession, Path((user, sid)): Path<(String, String)>| async move {
                            session.clear().await;
                            complete(service, session, user, sid).await
                        }
                    }),
                )
                // The application logs one person out and another in; the
                // audit store stops answering between the two.
                .route(
                    "/log-out-then-in/{user}/{sid}",
                    get({
                        let (service, identity) = (service.clone(), identity.clone());
                        move |session: AuthSession, Path((user, sid)): Path<(String, String)>| async move {
                            service.logout(&session).await.expect("logged out");
                            identity.arm_record_event_hang();
                            complete(service, session, user, sid).await
                        }
                    }),
                )
                .route(
                    "/step-up",
                    get({
                        let service = service.clone();
                        move |session: AuthSession| async move {
                            at_most(service.begin_step_up(&session, vec![FactorKind::Totp])).await
                        }
                    }),
                )
                .route(
                    "/verify/{code}",
                    get({
                        let service = service.clone();
                        move |session: AuthSession, Path(code): Path<String>| async move {
                            let code = FactorCredential::OtpCode(code.into());
                            let verified =
                                tokio::time::timeout(PATIENCE, service.verify_factor(&code, &session))
                                    .await;
                            match verified {
                                Ok(Ok(FactorOutcome::Authenticated)) => "done",
                                Ok(_) => "refused",
                                Err(_) => "gave up",
                            }
                        }
                    }),
                )
                .route(
                    "/sign-up",
                    get({
                        let service = service.clone();
                        move |session: AuthSession| async move {
                            let mut user = common::test_user("u3", "carol@example.org");
                            user.status = EntityState::Candidate;
                            match service.begin_signup(user, None, "default", &session).await {
                                Ok(SignupOutcome::Started(Some(sent))) => sent.secret().to_owned(),
                                other => panic!("expected a secret, got {other:?}"),
                            }
                        }
                    }),
                )
                .route(
                    "/sign-up-with-password",
                    get({
                        let service = service.clone();
                        move |session: AuthSession| async move {
                            let user = common::test_user("u3", "carol@example.org");
                            let password = Some(PASSWORD);
                            match service
                                .begin_signup(user, password, "default", &session)
                                .await
                            {
                                Ok(SignupOutcome::Started(Some(sent))) => sent.secret().to_owned(),
                                other => panic!("expected a secret, got {other:?}"),
                            }
                        }
                    }),
                )
                .route(
                    "/sign-up/{secret}",
                    get({
                        let service = service.clone();
                        move |session: AuthSession, Path(secret): Path<String>| async move {
                            at_most(service.complete_signup(&session, &secret)).await
                        }
                    }),
                )
                .route(
                    "/impersonate",
                    get({
                        let service = service.clone();
                        move |session: AuthSession| async move {
                            let (admin, target) = (person("admin"), person("u1"));
                            at_most(service.begin_impersonation(&admin, &target, &session)).await
                        }
                    }),
                )
                // A test's own login, planted with the testing helpers.
                .route(
                    "/plant",
                    get({
                        let clock = clock.clone();
                        move |session: AuthSession| async move {
                            session
                                .begin_authenticating(
                                    common::uid("u1"),
                                    common::tid("t1"),
                                    Arc::from("password"),
                                    vec![FactorKind::Password],
                                )
                                .await;
                            session
                                .advance_factor(&FactorKind::Password, clock.now())
                                .await;
                            "planted"
                        }
                    }),
                ),
            sessions.with_secure(false),
        );
        Self {
            app,
            authn,
            clock,
            identity,
            factors,
            registry,
            answers_lost,
            jar: None,
        }
    }

    /// Open `path` as a browser that keeps the cookie it is given.
    async fn open(&mut self, path: &str) -> String {
        let mut request = Request::get(path);
        if let Some(cookie) = &self.jar {
            request = request.header(header::COOKIE, cookie);
        }
        let request = request.body(Body::empty()).unwrap();
        let answer = self.app.clone().oneshot(request).await.unwrap();
        if let Some(set) = answer.headers().get(header::SET_COOKIE) {
            let pair = set.to_str().unwrap().split(';').next().unwrap();
            self.jar = Some(pair.to_owned());
        }
        let body = axum::body::to_bytes(answer.into_body(), 1 << 16)
            .await
            .unwrap();
        String::from_utf8(body.to_vec()).unwrap()
    }

    /// [`open`](Self::open) while the audit store does not answer.
    async fn open_unrecorded(&mut self, path: &str) -> String {
        self.identity.arm_record_event_hang();
        let answer = self.open(path).await;
        self.identity.disarm_record_event_hang();
        answer
    }

    /// The path that presents the code of the step the clock stands in.
    fn verify(&self) -> String {
        let now = self.clock.now().try_into().unwrap();
        format!("/verify/{}", generate_totp_code(SECRET, now))
    }

    async fn entries(&self) -> usize {
        let user = common::uid("u1");
        let held = self.registry.inner().active_sessions(&user).await;
        held.unwrap().len()
    }

    fn rows(&self, kind: AuthEventType) -> usize {
        let events = self.identity.events();
        events.iter().filter(|e| e.event_type == kind).count()
    }
}

/// The handler ended the session the request arrived with; giving up the
/// login that follows does not bring it back.
#[tokio::test(start_paused = true)]
async fn a_login_given_up_after_a_clear_leaves_the_session_cleared() {
    let mut w = World::new(Registry::Both);
    assert_eq!(w.open("/in/u1/s1").await, "done");
    assert_eq!(w.open("/who").await, "alice");

    assert_eq!(w.open_unrecorded("/clear-then-in/u1/s2").await, "gave up");

    assert_eq!(w.open("/who").await, "guest", "the clear stands");
}

/// The same with a logout, where nothing but the session's row says that
/// Alice is signed out.
#[tokio::test(start_paused = true)]
async fn a_login_given_up_after_a_logout_does_not_undo_the_logout() {
    let mut w = World::new(Registry::Nobody);
    assert_eq!(w.open("/in/u1/s1").await, "done");

    assert_eq!(w.open("/log-out-then-in/u2/s2").await, "gave up");
    w.identity.disarm_record_event_hang();

    assert_eq!(w.rows(AuthEventType::LogoutAttempt), 1);
    assert_eq!(w.open("/who").await, "guest", "Alice was logged out");
}

/// So does a login of the same person, by the same session at the provider.
#[tokio::test(start_paused = true)]
async fn a_login_again_that_is_given_up_ends_the_session() {
    let mut w = World::new(Registry::Both);
    assert_eq!(w.open("/in/u1/s1").await, "done");
    assert_eq!(w.open("/who").await, "alice");

    assert_eq!(w.open_unrecorded("/in/u1/s1").await, "gave up");
    assert_eq!(w.authn.drain_owed_ends(Duration::from_secs(5)).await, 0);

    assert_eq!(w.open("/who").await, "guest");
    assert_eq!(w.entries().await, 0);
}

/// The entry of a login that is not stored goes, also where the sessions
/// keep no registry of their own.
#[tokio::test(start_paused = true)]
async fn a_login_given_up_leaves_no_entry_in_the_services_registry() {
    let mut w = World::new(Registry::Service);
    assert_eq!(w.open_unrecorded("/in/u1/s1").await, "gave up");
    assert_eq!(w.open("/who").await, "guest");
    assert_eq!(w.entries().await, 0, "no entry for a session never stored");
}

/// The same when the handler gave up on the registry itself: the entry was
/// made and its answer did not arrive.
#[tokio::test(start_paused = true)]
async fn a_login_given_up_at_its_registration_leaves_no_entry() {
    let mut w = World::new(Registry::Both);
    w.answers_lost.store(true, Ordering::SeqCst);
    assert_eq!(w.open("/in/u1/s1").await, "gave up");
    w.answers_lost.store(false, Ordering::SeqCst);
    assert_eq!(w.open("/who").await, "guest");
    assert_eq!(w.entries().await, 0, "no entry for a session never stored");
}

/// A step-up given up ends the session it was made in, as one whose row the
/// store refuses does.
#[tokio::test(start_paused = true)]
async fn a_step_up_given_up_ends_the_session() {
    let mut w = World::new(Registry::Both);
    assert_eq!(w.open("/in/u1/s1").await, "done");
    assert_eq!(w.open("/step-up").await, "done");
    w.clock.advance_secs(60);
    let verify = w.verify();
    assert_eq!(w.open_unrecorded(&verify).await, "gave up");
    assert_eq!(w.open("/who").await, "guest");
    assert_eq!(w.entries().await, 0);
}

/// A signup signs its session in as a login does, and its row is the one that
/// records it.
#[tokio::test(start_paused = true)]
async fn a_signup_the_handler_gave_up_signs_nobody_in() {
    let mut w = World::new(Registry::Both);
    let secret = w.open("/sign-up").await;
    let path = format!("/sign-up/{secret}");
    assert_eq!(w.open_unrecorded(&path).await, "gave up");
    assert_eq!(w.rows(AuthEventType::SignupCompleted), 0);
    assert_eq!(w.open("/who").await, "guest", "no row records this sign-in");
}

/// Whether Carol's account is stored, and whether her password is.
async fn stored_of_carol(w: &World) -> (bool, bool) {
    let (user_id, tenant_id) = (common::uid("u3"), common::tid("t1"));
    let account = w.identity.get_user(&user_id).await.unwrap();
    let scope = AuthnScope::User { tenant_id, user_id };
    let password = w.factors.load_factor(&scope, FactorKind::Password).await;
    (account.is_some(), password.unwrap().is_some())
}

/// The handler gives a sign-up up while the store is saving the password. The
/// account is finished without it: one left without its password would hold
/// the identifier, and nobody could sign in to it or sign up for it again.
#[tokio::test(start_paused = true)]
async fn a_signup_given_up_while_its_password_is_stored_leaves_a_whole_account() {
    let mut w = World::new(Registry::Both);
    let secret = w.open("/sign-up-with-password").await;
    w.factors.arm_save_factor_delay(4 * PATIENCE);
    assert_eq!(w.open(&format!("/sign-up/{secret}")).await, "gave up");
    assert_eq!(w.open("/who").await, "guest");
    tokio::time::sleep(4 * PATIENCE).await;

    assert_eq!(stored_of_carol(&w).await, (true, true));
}

/// A sign-up given up while the registry is asked, before the account is
/// written, leaves none.
#[tokio::test(start_paused = true)]
async fn a_signup_given_up_before_its_account_is_written_leaves_none() {
    let mut w = World::new(Registry::Both);
    let secret = w.open("/sign-up-with-password").await;
    w.answers_lost.store(true, Ordering::SeqCst);
    assert_eq!(w.open(&format!("/sign-up/{secret}")).await, "gave up");
    assert_eq!(w.open("/who").await, "guest");
    tokio::time::sleep(4 * PATIENCE).await;

    assert_eq!(stored_of_carol(&w).await, (false, false));
}

/// A password the store refuses takes the new account with it, whether the
/// handler still waits or gave up: the identifier stays free.
#[tokio::test(start_paused = true)]
async fn a_signup_whose_password_is_refused_leaves_no_account() {
    for (delay, answer) in [
        (std::time::Duration::ZERO, "refused"),
        (4 * PATIENCE, "gave up"),
    ] {
        let mut w = World::new(Registry::Both);
        let secret = w.open("/sign-up-with-password").await;
        w.factors.arm_save_factor_delay(delay);
        w.factors.arm_save_factor_failure();
        assert_eq!(w.open(&format!("/sign-up/{secret}")).await, answer);
        assert_eq!(w.open("/who").await, "guest");
        tokio::time::sleep(4 * PATIENCE).await;

        assert_eq!(stored_of_carol(&w).await, (false, false), "{answer}");
        assert_eq!(w.entries().await, 0, "{answer}");
    }
}

/// So does an impersonation, whose row alone names the administrator.
#[tokio::test(start_paused = true)]
async fn an_impersonation_the_handler_gave_up_does_not_stand() {
    let mut w = World::new(Registry::Nobody);
    assert_eq!(w.open("/in/admin/s1").await, "done");
    assert_eq!(w.open_unrecorded("/impersonate").await, "gave up");
    assert_eq!(w.rows(AuthEventType::Impersonation), 0);
    assert_ne!(
        w.open("/who").await,
        "alice",
        "no row records that the administrator acts as Alice"
    );
}

/// A session a test signs in with the testing helpers is stored.
#[tokio::test(start_paused = true)]
async fn a_login_planted_by_its_factors_is_stored() {
    let mut w = World::new(Registry::Nobody);
    assert_eq!(w.open("/plant").await, "planted");
    assert_eq!(w.open("/who").await, "alice");
}
