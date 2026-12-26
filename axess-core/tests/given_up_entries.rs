//! The registry entries of a sign-in that did not stand: the entry of the key
//! it was to replace, the entry of the person who was signed in before, and
//! what a second attempt in the same request takes the noted entry for.

#![cfg(all(feature = "oauth", feature = "testing", feature = "memory"))]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axess_core::authn::service::{AuthnService, FactorOutcome, RequestAuthnService};
use axess_core::authn::types::User;
use axess_core::authn::{AuditContext, FederatedProvider, RequestAudit};
use axess_core::blocking::KdfExecutor;
use axess_core::session::extractor::AuthSession;
use axess_core::session::store::{MemorySessionRegistry, MemorySessionStore, SessionRegistry};
use axess_core::session::{Sessions, UnrecordedSessionEnds};
use axess_core::testing::fixtures as common;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_core::testing::oauth_provider::{BegunFor, FinishedLogin, leave_finished_login};
use axess_core::testing::registry_double::{RegistryCall, RegistryDouble, Step};
use axess_factors::oauth::OAuthClaims;
use axum::{
    Router,
    body::Body,
    extract::Path,
    http::{Request, header},
    routing::get,
};
use tower::ServiceExt;

const PATIENCE: Duration = Duration::from_millis(250);

type Service = Arc<RequestAuthnService<MockIdentityStore, MockFactorStore>>;

struct World {
    app: Router,
    identity: MockIdentityStore,
    registry: RegistryDouble,
    /// The next registration is answered with an error.
    refuse_register: Arc<AtomicBool>,
    /// The next ending of a session is never made nor answered.
    hang_ending: Arc<AtomicBool>,
    jar: Option<String>,
}

fn person(label: &str) -> User {
    common::test_user(label, if label == "u1" { "alice" } else { "bob" })
}

async fn complete(service: &Service, session: &AuthSession, user: &str, sid: &str) -> &'static str {
    let claims = OAuthClaims {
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
    };
    let login = FinishedLogin {
        claims: &claims,
        at: common::start(),
        issuer: Some("https://idp.example.org"),
        kind: FederatedProvider::Custom("idp".into()),
        begun_for: BegunFor::NoTenant,
    };
    leave_finished_login(session, login).await;
    let user = person(user);
    let work = service.complete_oauth_login(&user, &claims, session);
    match tokio::time::timeout(PATIENCE, work).await {
        Ok(Ok(())) => "done",
        Ok(Err(_)) => "refused",
        Err(_) => "gave up",
    }
}

async fn enter(service: &Service, session: &AuthSession) -> bool {
    matches!(
        service
            .login_with_password("alice", "default", "Sample2+", session)
            .await,
        Ok(FactorOutcome::Authenticated)
    )
}

async fn who(session: AuthSession) -> &'static str {
    if !session.is_authenticated().await {
        "guest"
    } else if session.user_id().await == Some(common::uid("u1")) {
        "alice"
    } else {
        "bob"
    }
}

impl World {
    fn new() -> Self {
        let clock = common::test_clock();
        let refuse_register = Arc::new(AtomicBool::new(false));
        let hang_ending = Arc::new(AtomicBool::new(false));
        let (refuse, hang) = (refuse_register.clone(), hang_ending.clone());
        let registry =
            RegistryDouble::over(MemorySessionRegistry::new().with_clock(Arc::new(clock.clone())))
                .before(move |call, _| {
                    let step = match call {
                        RegistryCall::Register { .. } if refuse.swap(false, Ordering::SeqCst) => {
                            Step::Fail("not now")
                        }
                        RegistryCall::InvalidateSession { .. }
                            if hang.swap(false, Ordering::SeqCst) =>
                        {
                            Step::Hang
                        }
                        _ => Step::Forward,
                    };
                    async move { step }
                });
        let identity = MockIdentityStore::new()
            .with_clock(clock.clone())
            .with_default_tenant(common::test_tenant())
            .with_user(person("u1"))
            .with_user(person("u2"));
        let factors = MockFactorStore::new()
            .with_factor(common::user_scope(), common::password_config("Sample2+"))
            .with_method(&common::uid("u1"), common::password_method());
        let service = AuthnService::builder(identity.clone(), factors)
            .with_clock(clock.clone())
            .with_registry(registry.clone())
            .with_kdf_executor(Arc::new(KdfExecutor::inline()))
            .allow_plaintext_factor_secrets()
            .build();
        let service: Service =
            Arc::new(service.with_audit_context(RequestAudit::for_test(AuditContext::default())));
        let sessions = Sessions::new(
            MemorySessionStore::new().with_clock(Arc::new(clock.clone())),
            axess_core::testing::test_signing_key(51),
            registry.clone().handle(),
            UnrecordedSessionEnds::insecure(),
        )
        .with_clock(clock.clone());
        let log_in = {
            let service = service.clone();
            move |session: AuthSession, Path((user, sid)): Path<(String, String)>| async move {
                complete(&service, &session, &user, &sid).await
            }
        };
        let clear_then_in = {
            let service = service.clone();
            move |session: AuthSession, Path((user, sid)): Path<(String, String)>| async move {
                session.clear().await;
                complete(&service, &session, &user, &sid).await
            }
        };
        // A login that is refused is tried once more before the answer.
        let enter_twice = {
            let service = service.clone();
            move |session: AuthSession| async move {
                if enter(&service, &session).await || enter(&service, &session).await {
                    "signed in"
                } else {
                    "refused"
                }
            }
        };
        // The login form ends whatever session the browser has first.
        let log_out_then_enter = {
            let service = service.clone();
            move |session: AuthSession| async move {
                service.logout(&session).await.expect("logged out");
                if enter(&service, &session).await {
                    "signed in"
                } else {
                    "refused"
                }
            }
        };
        let app = common::serve_session_only(
            Router::new()
                .route("/who", get(who))
                .route("/in/{user}/{sid}", get(log_in))
                .route("/clear-then-in/{user}/{sid}", get(clear_then_in))
                .route("/enter-twice", get(enter_twice))
                .route("/log-out-then-enter", get(log_out_then_enter)),
            sessions.with_secure(false),
        );
        Self {
            app,
            identity,
            registry,
            refuse_register,
            hang_ending,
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

    async fn entries(&self, label: &str) -> usize {
        let user = common::uid(label);
        let held = self.registry.inner().active_sessions(&user).await;
        held.unwrap().len()
    }
}

/// Alice is signed in and goes through the provider again, which starts a
/// provider session of its own. The login is given up: the browser is a
/// guest's, so the registry holds nothing of hers.
#[tokio::test(start_paused = true)]
async fn a_second_provider_login_given_up_leaves_no_entry() {
    let mut w = World::new();
    assert_eq!(w.open("/in/u1/s1").await, "done");
    w.identity.arm_record_event_hang();
    assert_eq!(w.open("/in/u1/s2").await, "gave up");
    w.identity.disarm_record_event_hang();
    assert_eq!(w.open("/who").await, "guest");
    assert_eq!(w.entries("u1").await, 0, "her ended session is not listed");
}

/// The same where the audit store refuses the row.
#[tokio::test(start_paused = true)]
async fn a_second_provider_login_refused_leaves_no_entry() {
    let mut w = World::new();
    assert_eq!(w.open("/in/u1/s1").await, "done");
    w.identity.arm_record_event_failure();
    assert_eq!(w.open("/in/u1/s2").await, "refused");
    w.identity.disarm_record_event_failure();
    assert_eq!(w.open("/who").await, "guest");
    assert_eq!(w.entries("u1").await, 0, "her ended session is not listed");
}

/// The handler cleared the session before the login it gave up. A clear alone
/// removes the entry.
#[tokio::test(start_paused = true)]
async fn a_login_given_up_after_a_clear_leaves_no_entry() {
    let mut w = World::new();
    assert_eq!(w.open("/in/u1/s1").await, "done");
    w.identity.arm_record_event_hang();
    assert_eq!(w.open("/clear-then-in/u1/s2").await, "gave up");
    w.identity.disarm_record_event_hang();
    assert_eq!(w.open("/who").await, "guest");
    assert_eq!(w.entries("u1").await, 0, "her ended session is not listed");
}

/// Alice's login on the session Bob is signed in on is given up while the
/// registry ends Bob's entry. Bob's session is gone, and so is his entry.
#[tokio::test(start_paused = true)]
async fn a_login_given_up_while_the_other_persons_entry_ends_leaves_none() {
    let mut w = World::new();
    assert_eq!(w.open("/in/u2/s1").await, "done");
    w.hang_ending.store(true, Ordering::SeqCst);
    assert_eq!(w.open("/in/u1/s2").await, "gave up");
    assert_eq!(w.open("/who").await, "guest");
    assert_eq!(w.entries("u1").await, 0);
    assert_eq!(
        w.entries("u2").await,
        0,
        "Bob's ended session is not listed"
    );
}

/// The registry fails one registration. The attempt after it, in the same
/// request, is registered and signs in.
#[tokio::test(start_paused = true)]
async fn a_login_tried_again_after_a_failed_registration_signs_in() {
    let mut w = World::new();
    w.refuse_register.store(true, Ordering::SeqCst);
    assert_eq!(w.open("/enter-twice").await, "signed in");
    assert_eq!(w.open("/who").await, "alice");
    assert_eq!(w.entries("u1").await, 1);
}

/// A handler that logs out before it signs the same person in again.
#[tokio::test(start_paused = true)]
async fn a_logout_and_a_login_of_the_same_person_in_one_request_signs_in() {
    let mut w = World::new();
    assert_eq!(w.open("/in/u1/s1").await, "done");
    assert_eq!(w.open("/log-out-then-enter").await, "signed in");
    assert_eq!(w.open("/who").await, "alice");
    assert_eq!(w.entries("u1").await, 1);
}
