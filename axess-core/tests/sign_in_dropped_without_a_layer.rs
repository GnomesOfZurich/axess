//! A sign-in whose caller goes away before it stands, on a session no layer
//! stands behind: it leaves a guest and no entry of the session, whatever the
//! session was before, and a second try on the same session works.

#![cfg(all(feature = "oauth", feature = "testing", feature = "memory"))]

use std::future::Future;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use axess_clock::{Clock, testing::MockClock};
use axess_core::Admission;
use axess_core::authn::event::AuthEventType;
use axess_core::authn::factor::{FactorCredential, FactorKind, ZeroizedString};
use axess_core::authn::service::{AuthnService, FactorOutcome, RequestAuthnService, SignupOutcome};
use axess_core::authn::{AuditContext, FederatedProvider, RequestAudit};
use axess_core::session::extractor::AuthSession;
use axess_core::session::store::{MemorySessionRegistry, SessionRegistry};
use axess_core::session::{SessionId, SessionKey};
use axess_core::testing::fixtures as common;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_core::testing::oauth_provider::{BegunFor, FinishedLogin, leave_finished_login};
use axess_core::testing::registry_double::{RegistryDouble, RegistryOp, Step};
use axess_core::testing::{MockRng, test_session};
use axess_factors::oauth::OAuthClaims;
use axess_testing::stall::{Gate, settle_spawned};
use common::{password_config, password_method, test_tenant, test_user, uid, user_scope};

/// How long the caller waits for a sign-in before it goes away.
const PATIENCE: Duration = Duration::from_secs(1);

/// How alice signs in.
#[derive(Debug, Clone, Copy)]
enum By {
    Password,
    Provider,
}

const EVERY_WAY: [By; 2] = [By::Password, By::Provider];

/// Alice (`u1`), who may have two sessions, and bob (`u2`).
struct World {
    clock: MockClock,
    registry: MemorySessionRegistry,
    people: MockIdentityStore,
    svc: RequestAuthnService<MockIdentityStore, MockFactorStore>,
}

impl World {
    fn new() -> Self {
        Self::over(|double| double)
    }

    /// The same over the registry `double` makes of the one that holds the
    /// sessions.
    fn over(double: impl FnOnce(RegistryDouble) -> RegistryDouble) -> Self {
        let clock = common::test_clock();
        let registry = MemorySessionRegistry::new().with_clock(Arc::new(clock.clone()));
        let people = MockIdentityStore::new()
            .with_clock(clock.clone())
            .with_tenant(test_tenant())
            .with_user(test_user("u1", "alice"))
            .with_user(test_user("u2", "bob"));
        let factors = MockFactorStore::new()
            .with_factor(user_scope(), password_config("Sample2+"))
            .with_method(&uid("u1"), password_method());
        let svc = AuthnService::builder(people.clone(), factors)
            .with_clock(clock.clone())
            .with_registry(double(RegistryDouble::over(registry.clone())))
            .with_max_sessions_per_user(NonZeroUsize::new(2).unwrap())
            .build()
            .with_audit_context(RequestAudit::for_test(AuditContext::default()));
        Self {
            clock,
            registry,
            people,
            svc,
        }
    }

    /// Begin a login of alice on `session`, up to the step that completes it.
    async fn begin(&self, by: By, session: &AuthSession) {
        self.clock.advance_secs(1);
        match by {
            By::Password => {
                let begun = self.svc.begin_login("alice", "default", session).await;
                begun.unwrap();
            }
            By::Provider => {
                let login = FinishedLogin {
                    claims: &claims(),
                    at: self.clock.now(),
                    issuer: Some("https://idp.example.org"),
                    kind: FederatedProvider::Custom("idp".to_owned()),
                    begun_for: BegunFor::NoTenant,
                };
                leave_finished_login(session, login).await;
            }
        }
    }

    /// The step that completes a login; whether it signed alice in.
    async fn finish(&self, by: By, session: &AuthSession) -> bool {
        match by {
            By::Password => {
                let password = FactorCredential::Password(ZeroizedString::new("Sample2+"));
                let outcome = self.svc.verify_factor(&password, session).await;
                matches!(outcome, Ok(FactorOutcome::Authenticated))
            }
            By::Provider => {
                let (alice, claims) = (test_user("u1", "alice"), claims());
                let done = self.svc.complete_oauth_login(&alice, &claims, session);
                done.await.is_ok()
            }
        }
    }

    /// Alice signed in on a session of its own, and the key of that.
    async fn signed_in(&self, by: By) -> (AuthSession, SessionKey) {
        let session = test_session();
        self.begin(by, &session).await;
        assert!(self.finish(by, &session).await, "{by:?}");
        let key = session.session_key().await;
        (session, key)
    }

    /// Run `sign_in` while the audit store does not answer, and go away.
    async fn go_away(&self, sign_in: impl Future<Output: std::fmt::Debug>) {
        self.people.arm_record_event_hang();
        let done = tokio::time::timeout(PATIENCE, sign_in).await;
        self.people.disarm_record_event_hang();
        assert!(done.is_err(), "it was answered: {done:?}");
    }

    async fn held(&self, user: &str) -> Vec<SessionKey> {
        self.registry.active_sessions(&uid(user)).await.unwrap()
    }

    /// The sessions the audit trail says ended.
    fn ended(&self) -> Vec<SessionKey> {
        let events = self.people.events();
        let ends = events
            .iter()
            .filter(|e| e.event_type == AuthEventType::SessionInvalidated);
        ends.filter_map(|e| e.session_key).collect()
    }
}

/// What the provider vouches for alice with.
fn claims() -> OAuthClaims {
    OAuthClaims {
        provider: Arc::from("idp"),
        subject: "idp-alice".to_owned(),
        email: None,
        email_verified: None,
        name: None,
        groups: vec![],
        roles: vec![],
        access_token: None,
        refresh_token: None,
        oidc_sid: None,
        id_token_hint: None,
        additional_claims: serde_json::Value::Null,
        nonce: None,
        dpop_key: None,
    }
}

/// A login again on a session its user is signed in on: the session ends, as it
/// does when the login is refused, and the other device stays.
#[tokio::test(start_paused = true)]
async fn a_login_again_whose_caller_goes_away_ends_the_session() {
    for by in EVERY_WAY {
        let world = World::new();
        let (_, other) = world.signed_in(By::Password).await;
        let (session, before) = world.signed_in(by).await;

        world.begin(by, &session).await;
        world.go_away(world.finish(by, &session)).await;
        assert!(!session.is_authenticated().await, "{by:?}: a guest at once");
        settle_spawned().await;

        assert_eq!(world.held("u1").await, [other], "{by:?}");
        assert!(world.ended().contains(&before), "{by:?}: not recorded");
    }
}

/// The caller tries again on the same session: that is a login like any other,
/// and costs the other device nothing.
#[tokio::test(start_paused = true)]
async fn a_second_try_on_the_same_session_signs_in() {
    for by in EVERY_WAY {
        for again in EVERY_WAY {
            let world = World::new();
            let (_, other) = world.signed_in(By::Password).await;
            let session = test_session();
            world.begin(by, &session).await;
            world.go_away(world.finish(by, &session)).await;

            let case = format!("{by:?}, then {again:?}");
            world.begin(again, &session).await;
            assert!(world.finish(again, &session).await, "{case}");
            settle_spawned().await;
            let now = session.session_key().await;
            assert_eq!(world.held("u1").await, [other, now], "{case}");
        }
    }
}

/// A step-up ends the session it was made in, as it does behind a layer.
#[tokio::test(start_paused = true)]
async fn a_step_up_whose_caller_goes_away_ends_the_session() {
    let world = World::new();
    let (_, other) = world.signed_in(By::Password).await;
    let (session, before) = world.signed_in(By::Provider).await;
    let factors = vec![FactorKind::Password];
    world.svc.begin_step_up(&session, factors).await.unwrap();

    world.go_away(world.finish(By::Password, &session)).await;
    assert!(!session.is_authenticated().await);
    settle_spawned().await;

    assert_eq!(world.held("u1").await, [other]);
    assert!(world.ended().contains(&before), "not recorded");
}

/// An impersonation ends the administrator's session it was begun on, and
/// leaves no entry under either of the two.
#[tokio::test(start_paused = true)]
async fn an_impersonation_whose_caller_goes_away_ends_the_session() {
    let world = World::new();
    let (_, other) = world.signed_in(By::Password).await;
    let (session, before) = world.signed_in(By::Password).await;
    let (alice, bob) = (test_user("u1", "alice"), test_user("u2", "bob"));

    let begun = world.svc.begin_impersonation(&alice, &bob, &session);
    world.go_away(begun).await;
    assert!(!session.is_authenticated().await);
    settle_spawned().await;

    assert_eq!(world.held("u1").await, [other]);
    assert_eq!(world.held("u2").await, []);
    assert!(world.ended().contains(&before), "not recorded");
}

/// Once an impersonation stands, a caller that goes away while the
/// administrator's sessions over the limit end takes nothing back.
#[tokio::test(start_paused = true)]
async fn an_impersonation_that_stands_outlives_its_caller() {
    let gate = Gate::new();
    let held_back = gate.clone();
    let world = World::over(|double| {
        double.before(move |call, _| {
            let ending = call.op() == RegistryOp::InvalidateSession;
            let gate = held_back.clone();
            async move {
                if ending {
                    gate.wait().await;
                }
                Step::Forward
            }
        })
    });
    let (session, _) = world.signed_in(By::Password).await;
    // Signed in since, one more than the limit allows.
    let [over, newest] = [71, 72].map(|n| SessionKey::of(&SessionId::new(&MockRng::new(n))));
    let admin = uid("u1");
    for key in [&over, &newest] {
        let entered = world.registry.register(&admin, key, Admission::immediate());
        entered.await.unwrap();
    }
    let (alice, bob) = (test_user("u1", "alice"), test_user("u2", "bob"));

    tokio::select! {
        done = world.svc.begin_impersonation(&alice, &bob, &session) => {
            panic!("the registry was held: {done:?}")
        }
        () = gate.until_entered() => {}
    }
    gate.open();
    settle_spawned().await;

    assert_eq!(session.impersonator().await, Some(uid("u1")));
    assert_eq!(world.held("u2").await, [session.session_key().await]);
    let held = world.held("u1").await;
    assert_eq!(held.len(), 2, "the entry it stands on, and the newest");
    assert!(!held.contains(&over) && held.contains(&newest));
}

/// A signup signs its session in as a login does.
#[tokio::test(start_paused = true)]
async fn a_signup_whose_caller_goes_away_leaves_no_entry() {
    let world = World::new();
    let session = test_session();
    let carol = test_user("u3", "carol@example.org");
    let begun = world.svc.begin_signup(carol, None, "default", &session);
    let Ok(SignupOutcome::Started(Some(sent))) = begun.await else {
        panic!("a secret was expected");
    };

    let completed = world.svc.complete_signup(&session, sent.secret());
    world.go_away(completed).await;
    assert!(!session.is_authenticated().await);
    settle_spawned().await;

    assert_eq!(world.held("u3").await, []);
}
