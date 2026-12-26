//! The concurrent session limit over an OAuth login: it holds as for any
//! login, a login takes the place of the sessions it replaces before it costs
//! another one its own, and a refused login ends nobody's session.

use crate::authn::FederatedProvider;
use crate::authn::error::AuthnError;
use crate::authn::event::{AuthEventStatus, AuthEventType};
use crate::authn::service::{AuthnService, RequestAuthnService};
use crate::authn::types::User;
use crate::session::MemorySessionRegistry;
use crate::session::extractor::AuthSession;
use crate::session::id::SessionKey;
use crate::session::store::{Admission, SessionRegistry};
use crate::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use crate::testing::oauth_provider::{BegunFor, FinishedLogin, leave_finished_login};
use crate::testing::registry_double::{RegistryCall, RegistryDouble, Step};
use crate::testing::{tenant_record_at, test_session, user_record_at};
use axess_clock::{Clock, testing::MockClock};
use axess_factors::oauth::OAuthClaims;
use axess_testing::stall::{Gate, abort_inside, eventually};
use std::num::NonZeroUsize;
use std::sync::Arc;

/// The row of a login that was refused. One refused under the limit has the row
/// of its success before it, since the limit is taken once that is written.
const REFUSED: (AuthEventType, AuthEventStatus) =
    (AuthEventType::LoginAttempt, AuthEventStatus::Failure);

/// One user, and a service with a session limit over a registry.
struct World {
    user: User,
    identity: MockIdentityStore,
    registry: RegistryDouble,
    svc: RequestAuthnService<MockIdentityStore, MockFactorStore>,
    clock: MockClock,
}

/// A registry on the clock the service reads.
fn registry(clock: &MockClock) -> RegistryDouble {
    RegistryDouble::over(MemorySessionRegistry::new().with_clock(Arc::new(clock.clone())))
}

fn world(limit: impl Into<Option<usize>>, registry: RegistryDouble, clock: &MockClock) -> World {
    let at = MockClock::reference_time();
    let user = user_record_at("u1", "t1", at);
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(tenant_record_at("t1", at))
        .with_user(user.clone());
    let mut builder = AuthnService::builder(identity.clone(), MockFactorStore::new())
        .with_clock(clock.clone())
        .with_registry(registry.clone());
    if let Some(limit) = limit.into() {
        builder = builder.with_max_sessions_per_user(NonZeroUsize::new(limit).expect("a limit"));
    }
    let svc = builder
        .build()
        .with_audit_context(crate::authn::RequestAudit::for_test(
            crate::authn::event::AuditContext::default(),
        ));
    World {
        user,
        identity,
        registry,
        svc,
        clock: clock.clone(),
    }
}

impl World {
    /// An OAuth login of the user on `session`, whose provider names its own
    /// session `sid`.
    async fn login(
        &self,
        session: &AuthSession,
        sid: Option<&str>,
    ) -> Result<SessionKey, AuthnError<crate::testing::mock_authn::MockStoreError>> {
        let claims = OAuthClaims {
            provider: "test".into(),
            subject: "external-sub".into(),
            email: None,
            email_verified: None,
            name: None,
            groups: vec![],
            roles: vec![],
            access_token: None,
            refresh_token: None,
            oidc_sid: sid.map(str::to_string),
            id_token_hint: None,
            additional_claims: serde_json::Value::Null,
            nonce: None,
            dpop_key: None,
        };
        let login = FinishedLogin {
            claims: &claims,
            at: self.clock.now(),
            issuer: Some("https://idp.example.org"),
            kind: FederatedProvider::Custom("test".to_owned()),
            begun_for: BegunFor::NoTenant,
        };
        leave_finished_login(session, login).await;
        self.svc
            .complete_oauth_login(&self.user, &claims, session)
            .await?;
        Ok(session.session_key().await)
    }

    async fn held(&self) -> Vec<SessionKey> {
        self.registry
            .inner()
            .active_sessions(&self.user.id)
            .await
            .unwrap()
    }

    /// The last row of the audit trail: what it tells of, and how it went.
    fn last_row(&self) -> (AuthEventType, AuthEventStatus) {
        let events = self.identity.events();
        let last = events.last().expect("a row");
        (last.event_type.clone(), last.event_status.clone())
    }
}

/// At the limit the oldest session goes and the new login stays.
#[tokio::test]
async fn an_oauth_login_is_held_to_the_session_limit() {
    let clock = MockClock::at_reference();
    let w = world(2, registry(&clock), &clock);
    let mut keys = Vec::new();
    for _ in 0..3 {
        keys.push(w.login(&test_session(), None).await.expect("a login"));
    }
    assert_eq!(w.held().await, keys[1..]);
}

/// A user who logs in again on the session they are signed in on has one
/// session: it takes its own place, and the other device keeps its own.
#[tokio::test]
async fn a_login_again_on_one_session_costs_no_other_session() {
    let clock = MockClock::at_reference();
    let w = world(2, registry(&clock), &clock);
    let other = w.login(&test_session(), None).await.expect("the other");
    let here = test_session();
    w.login(&here, None).await.expect("the first login here");
    let again = w.login(&here, None).await.expect("the second login here");
    assert_eq!(w.held().await, [other, again]);
}

/// The same without a limit: the entry of the login before does not stay
/// listed beside the new one.
#[tokio::test]
async fn a_login_again_on_one_session_leaves_one_entry() {
    let clock = MockClock::at_reference();
    let w = world(None, registry(&clock), &clock);
    let here = test_session();
    w.login(&here, None).await.expect("the first login");
    let again = w.login(&here, None).await.expect("the second login");
    assert_eq!(w.held().await, [again]);
}

/// A login again that is refused signs its own browser out and leaves no
/// entry of it, so the next login costs the other device nothing.
#[tokio::test]
async fn a_refused_login_again_takes_no_slot_from_the_next_login() {
    let clock = MockClock::at_reference();
    let w = world(2, registry(&clock), &clock);
    let other = w.login(&test_session(), None).await.expect("the other");
    let here = test_session();
    w.login(&here, None).await.expect("the first login here");
    w.identity.arm_record_event_failure();
    assert!(w.login(&here, None).await.is_err());
    let recovered = world(2, w.registry.clone(), &clock);
    let next = recovered.login(&here, None).await.expect("the next login");
    assert_eq!(w.held().await, [other, next]);
}

/// A session in use keeps its `sid` mapping past the time a mapping is kept,
/// so the login that looks after the old mappings ends nothing for its age:
/// the session counts like any other, and the oldest one goes.
#[tokio::test]
async fn a_live_session_with_an_old_mapping_counts_like_any_other() {
    let clock = MockClock::at_reference();
    let w = world(2, registry(&clock), &clock);
    let oldest = w.login(&test_session(), None).await.expect("the oldest");
    let aged = w
        .login(&test_session(), Some("idp-sid-1"))
        .await
        .expect("the session whose mapping grows old");
    for _ in 0..14 {
        clock.advance_secs(13 * 3600);
        for used in [&oldest, &aged] {
            assert!(w.registry.inner().is_valid(&w.user.id, used).await.unwrap());
        }
    }
    let new = w
        .login(&test_session(), Some("idp-sid-2"))
        .await
        .expect("a login");
    assert_eq!(w.held().await, [aged, new]);
}

/// A login under a provider session that is mapped already ends the session
/// it displaces, which makes the room it needs.
#[tokio::test]
async fn a_login_that_displaces_a_session_costs_no_other_one() {
    let clock = MockClock::at_reference();
    let w = world(2, registry(&clock), &clock);
    let other = w.login(&test_session(), None).await.expect("the other");
    w.login(&test_session(), Some("idp-sid-1"))
        .await
        .expect("the session to displace");
    let new = w
        .login(&test_session(), Some("idp-sid-1"))
        .await
        .expect("the login that displaces it");
    assert_eq!(w.held().await, [other, new]);
}

/// A login refused after it was registered, here since its audit row cannot
/// be written, leaves the user the session they had.
#[tokio::test]
async fn a_refused_login_at_the_limit_ends_nobodys_session() {
    let clock = MockClock::at_reference();
    let w = world(1, registry(&clock), &clock);
    let before = w.login(&test_session(), None).await.expect("a login");
    w.identity.arm_record_event_failure();
    let refused = test_session();
    assert!(w.login(&refused, None).await.is_err());
    assert!(!refused.is_authenticated().await);
    assert_eq!(w.held().await, [before]);
}

/// A registry that cannot list the user's sessions cannot hold the limit,
/// so the login is refused, with nothing of it left.
#[tokio::test]
async fn a_login_whose_sessions_cannot_be_listed_is_refused() {
    let clock = MockClock::at_reference();
    let registry = registry(&clock).before(|call, _| async move {
        match call {
            RegistryCall::ActiveSessions { .. } => Step::Fail("listing refused"),
            _ => Step::Forward,
        }
    });
    let w = world(1, registry, &clock);
    let session = test_session();
    let refused = w.login(&session, None).await;
    assert!(matches!(refused, Err(AuthnError::NoFlow)), "{refused:?}");
    assert!(!session.is_authenticated().await);
    assert!(w.held().await.is_empty());
    assert_eq!(w.last_row(), REFUSED);
}

/// The same for a registry that cannot say under which key a session the
/// login replaces is now: counted as another one, it would cost a device.
#[tokio::test]
async fn a_login_whose_replaced_session_cannot_be_read_is_refused() {
    let clock = MockClock::at_reference();
    let registry = registry(&clock).before(|call, _| async move {
        match call {
            RegistryCall::CurrentKey { .. } => Step::Fail("no answer"),
            _ => Step::Forward,
        }
    });
    let w = world(2, registry, &clock);
    let other = w.login(&test_session(), None).await.expect("the other");
    w.login(&test_session(), Some("idp-sid-1"))
        .await
        .expect("the session to displace");
    let refused = w.login(&test_session(), Some("idp-sid-1")).await;
    assert!(matches!(refused, Err(AuthnError::NoFlow)), "{refused:?}");
    assert!(w.held().await.contains(&other));
}

/// A login that a newer one has ended already, before it read the user's
/// sessions, is refused: it is not among them.
#[tokio::test]
async fn a_login_another_one_has_ended_already_is_refused() {
    let clock = MockClock::at_reference();
    let registry = registry(&clock).after(|call, inner| async move {
        if let RegistryCall::Register { user, session, .. } = call {
            inner.invalidate_session(&user, &session).await.unwrap();
        }
    });
    let w = world(1, registry, &clock);
    let session = test_session();
    let refused = w.login(&session, None).await;
    assert!(matches!(refused, Err(AuthnError::NoFlow)), "{refused:?}");
    assert!(!session.is_authenticated().await);
    assert_eq!(w.last_row(), REFUSED);
}

/// A login cut short while it ends the sessions over the limit still ends
/// them: its own session stays signed in when only the handler was cut.
#[tokio::test]
async fn a_login_cut_short_still_ends_the_sessions_over_the_limit() {
    let clock = MockClock::at_reference();
    let gate = Gate::new();
    let held = gate.clone();
    let registry = registry(&clock).before(move |call, _| {
        let gate = held.clone();
        async move {
            if matches!(call, RegistryCall::InvalidateSession { .. }) {
                gate.wait().await;
            }
            Step::Forward
        }
    });
    let w = Arc::new(world(1, registry, &clock));
    w.login(&test_session(), None).await.expect("a login");
    let session = test_session();
    let task = tokio::spawn({
        let (w, session) = (Arc::clone(&w), session.clone());
        async move { w.login(&session, None).await.is_ok() }
    });
    abort_inside(&gate, task).await;
    gate.open();
    let new = session.session_key().await;
    assert!(eventually(|| async { w.held().await == [new] }).await);
}

/// Of two logins that race for the last slot the newer registration stays,
/// and the login that lost is refused and ends nothing: the session from
/// before both stays for the winner to end.
#[tokio::test]
async fn a_login_that_lost_the_race_for_the_last_slot_is_refused() {
    let clock = MockClock::at_reference();
    let rival = SessionKey::from_bytes([7; 32]);
    let registry = registry(&clock).after(move |call, inner| async move {
        if let RegistryCall::Register { user, .. } = call {
            inner
                .register(&user, &rival, Admission::immediate())
                .await
                .unwrap();
        }
    });
    let w = world(1, registry, &clock);
    let before = SessionKey::from_bytes([5; 32]);
    w.registry
        .inner()
        .register(&w.user.id, &before, Admission::immediate())
        .await
        .unwrap();
    let session = test_session();
    let refused = w.login(&session, None).await;
    assert!(matches!(refused, Err(AuthnError::NoFlow)), "{refused:?}");
    assert!(!session.is_authenticated().await);
    assert_eq!(w.held().await, [before, rival]);
    assert_eq!(w.last_row(), REFUSED);
}
