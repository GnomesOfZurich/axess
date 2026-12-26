//! A logout by `sub` alone reaches every session an OAuth login of that user
//! established, with or without an ID-token `sid`, and capacity eviction of
//! the `sid` map never hides a live session from it.

use super::claim_lock::leave_finished;
use crate::authn::service::AuthnService;
use crate::federation::backchannel_logout::{BackChannelLogoutHandler, LogoutParams};
use crate::session::id::SessionKey;
use crate::session::{MemorySessionRegistry, SessionRegistryAdapter, store::SessionRegistry};
use crate::testing::registry_double::{RegistryDouble, RegistryOp, Step};
use crate::testing::{
    mock_authn::{MockFactorStore, MockIdentityStore},
    tenant_record_at, test_session, user_record_at,
};
use axess_clock::testing::MockClock;
use axess_factors::oauth::{MockOAuthProvider, OAuthClaims, OAuthProvider};
use axum::{extract::State, http::StatusCode};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// The mock provider's name; its issuer is `https://test-idp.example.com`.
const PROVIDER: &str = "test-idp";
const ISSUER: &str = "https://test-idp.example.com";

/// A registry that answers `is_valid` and `current_key` with an error while
/// `failing` is set, and `invalidate_session` with an error while
/// `invalidate_failing` is set.
fn flaky_registry(failing: Arc<AtomicBool>, invalidate_failing: Arc<AtomicBool>) -> RegistryDouble {
    RegistryDouble::new().before(move |call, _| {
        let down = match call.op() {
            RegistryOp::IsValid | RegistryOp::CurrentKey => failing.load(Ordering::SeqCst),
            RegistryOp::InvalidateSession => invalidate_failing.load(Ordering::SeqCst),
            _ => false,
        };
        async move {
            if down {
                Step::Fail("registry unreachable")
            } else {
                Step::Forward
            }
        }
    })
}

struct Harness {
    failing: Arc<std::sync::atomic::AtomicBool>,
    invalidate_failing: Arc<std::sync::atomic::AtomicBool>,
    svc: AuthnService<MockIdentityStore, MockFactorStore>,
    /// The registry the service asks, with its record of the calls.
    asked: RegistryDouble,
    registry: MemorySessionRegistry,
    clock: MockClock,
    user: crate::authn::types::User,
    jti: std::cell::Cell<u32>,
}

fn harness(capacity: usize) -> Harness {
    let user = user_record_at(
        "u1",
        "t1",
        axess_clock::testing::MockClock::reference_time(),
    );
    let identity = MockIdentityStore::new()
        .with_tenant(tenant_record_at(
            "t1",
            axess_clock::testing::MockClock::reference_time(),
        ))
        .with_user(user.clone());
    let clock = MockClock::at_reference();
    let failing = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let invalidate_failing = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flaky = flaky_registry(failing.clone(), invalidate_failing.clone());
    let registry = flaky.inner().clone();
    let svc = AuthnService::builder(identity, MockFactorStore::new())
        .with_registry(flaky.clone())
        .with_clock(clock.clone())
        .with_sid_map_capacity(capacity)
        .with_oauth_provider(MockOAuthProvider::new(PROVIDER))
        .build();
    Harness {
        failing,
        invalidate_failing,
        svc,
        asked: flaky,
        registry,
        clock,
        user,
        jti: std::cell::Cell::new(0),
    }
}

impl Harness {
    /// Log in once; returns the new session's id.
    async fn login(&self, sid: Option<&str>) -> SessionKey {
        let claims = OAuthClaims {
            provider: PROVIDER.into(),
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
        let session = test_session();
        leave_finished(
            &self.svc,
            &session,
            PROVIDER,
            &claims.subject,
            Some(ISSUER),
            None,
        )
        .await;
        let req = self
            .svc
            .with_audit_context(crate::authn::RequestAudit::for_test(
                crate::authn::event::AuditContext::default(),
            ));
        req.complete_oauth_login(&self.user, &claims, &session)
            .await
            .expect("login");
        self.clock.advance_secs(1);
        session.session_key().await
    }

    async fn live(&self, id: &SessionKey) -> bool {
        self.registry.is_valid(&self.user.id, id).await.unwrap()
    }

    /// POST an unsigned logout token (the mock provider skips signature
    /// verification) carrying `sub` and/or `sid`.
    async fn logout(&self, sub: bool, sid: Option<&str>) {
        let providers: Vec<Arc<dyn OAuthProvider>> =
            vec![Arc::new(MockOAuthProvider::new(PROVIDER))];
        let handler = BackChannelLogoutHandler::new(
            &providers,
            Arc::new(SessionRegistryAdapter(self.registry.clone())),
            self.svc.sid_map(),
            Arc::new(axess_clock::testing::MockClock::at_reference()),
        )
        .expect("handler");
        self.jti.set(self.jti.get() + 1);
        let mut payload = serde_json::json!({
            "iss": ISSUER,
            "aud": "mock-client-id",
            "iat": axess_clock::testing::MockClock::reference_time().unix_seconds(),
            "jti": format!("jti-{}", self.jti.get()),
            "events": { axess_factors::oidc::logout_token::BACKCHANNEL_LOGOUT_EVENT: {} },
        });
        if sub {
            // The IdP's own subject, which is not the local user id.
            payload["sub"] = "external-sub".into();
        }
        if let Some(sid) = sid {
            payload["sid"] = sid.into();
        }
        let token = format!(
            "{}.{}.",
            URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#),
            URL_SAFE_NO_PAD.encode(payload.to_string().as_bytes()),
        );
        let status = BackChannelLogoutHandler::handle_outcome(
            State(handler),
            axum::extract::Form(LogoutParams {
                logout_token: token,
            }),
        )
        .await;
        assert_eq!(status, Ok(StatusCode::OK));
    }
}

/// A login whose ID token carried no `sid` has no `sid` mapping, and a
/// `sub`-only logout token still ends it. The token names the IdP's subject
/// (`external-sub`), not the local user id the session is registered under.
#[tokio::test]
async fn sid_less_login_is_ended_by_a_sub_only_logout() {
    let h = harness(100);
    let session = h.login(None).await;
    assert!(h.svc.sid_map().is_empty(), "no sid, so no sid mapping");
    assert_eq!(h.svc.sid_map().subject_len(), 1);
    assert!(h.live(&session).await);

    h.logout(true, None).await;

    assert!(!h.live(&session).await);
    assert_eq!(h.svc.sid_map().subject_len(), 0);
}

/// A mapping dropped at capacity leaves the live session reachable: a token
/// carrying the evicted `sid` and a `sub` ends it through the `sub` path,
/// while a `sid`-only token for the evicted mapping finds nothing.
#[tokio::test]
async fn evicted_sid_mapping_is_still_ended_through_sub() {
    let h = harness(2);
    let first = h.login(Some("sid-0")).await;
    let second = h.login(Some("sid-1")).await;
    let third = h.login(Some("sid-2")).await;
    let map = h.svc.sid_map();
    let key = |sid: &str| (ISSUER.to_string(), sid.to_string());
    assert!(!map.contains_key(&key("sid-0")), "sid-0 was evicted");
    assert_eq!(map.subject_len(), 3, "live sessions stay in the registry");

    h.logout(false, Some("sid-0")).await;
    assert!(h.live(&first).await, "a sid-only token has nothing to find");

    h.logout(true, Some("sid-0")).await;
    for session in [&first, &second, &third] {
        assert!(!h.live(session).await, "the sub path ends it");
    }
}

/// Eviction forgets a subject entry only when its session is already gone.
/// The eviction is called on its own: a login sweeps the subject registry
/// before it evicts, and the sweep would have forgotten the gone session.
#[tokio::test]
async fn capacity_eviction_forgets_only_sessions_that_are_gone() {
    let h = harness(2);
    let gone = h.login(Some("sid-0")).await;
    let live = h.login(Some("sid-1")).await;
    h.registry
        .invalidate_session(&h.user.id, &gone)
        .await
        .unwrap();

    h.svc.evict_for_capacity(&h.svc.sid_store(), 2).await;

    let map = h.svc.sid_map();
    assert!(map.is_empty(), "both mappings were evicted");
    assert_eq!(
        map.subject_len(),
        1,
        "the dead session left, the live stays"
    );
    assert!(
        !map.forget_subject_session(ISSUER, &h.user.id, &gone),
        "the gone session was already forgotten"
    );
    assert!(map.forget_subject_session(ISSUER, &h.user.id, &live));
}

/// Sessions that ended on their own are swept out of the registry by later
/// logins, so sid-less logins do not accumulate.
#[tokio::test]
async fn sessions_that_ended_are_swept_from_the_registry() {
    let h = harness(100);
    let old = h.login(None).await;
    h.registry
        .invalidate_session(&h.user.id, &old)
        .await
        .unwrap();
    assert_eq!(h.svc.sid_map().subject_len(), 1);

    let fresh = h.login(None).await;

    assert_eq!(h.svc.sid_map().subject_len(), 1, "only the fresh login");
    assert!(h.live(&fresh).await);
}

/// A `sid` logout removes the subject entry with the session it ends.
#[tokio::test]
async fn sid_logout_drops_the_subject_entry() {
    let h = harness(100);
    let session = h.login(Some("sid-0")).await;

    h.logout(false, Some("sid-0")).await;

    assert!(!h.live(&session).await);
    assert_eq!(h.svc.sid_map().subject_len(), 0);
}

/// While the registry cannot answer, neither capacity eviction nor the
/// per-login sweep forgets a live session; once it recovers, a `sub`-only
/// logout still ends every one of them.
#[tokio::test]
async fn registry_outage_does_not_drop_live_subject_entries() {
    let h = harness(2);
    let first = h.login(Some("sid-0")).await;
    let second = h.login(None).await;
    h.failing.store(true, std::sync::atomic::Ordering::SeqCst);
    let asked_before = h.asked.count(RegistryOp::CurrentKey);

    // Capacity eviction and the sweep both run during these logins, and the
    // registry errors on every liveness question.
    let mut sessions = vec![first, second];
    for n in 1..4 {
        sessions.push(h.login(Some(&format!("sid-{n}"))).await);
    }
    assert_eq!(
        h.svc.sid_map().subject_len(),
        sessions.len(),
        "nothing was forgotten on an unknown answer"
    );
    assert!(
        h.asked.count(RegistryOp::CurrentKey) > asked_before,
        "the logins asked for the sessions during the outage"
    );

    h.failing.store(false, std::sync::atomic::Ordering::SeqCst);
    h.logout(true, None).await;
    for session in &sessions {
        assert!(!h.live(session).await, "the sub logout still reaches it");
    }
}

/// A login displaces the `sid` mapping of an earlier login with the same
/// `sid` and owes that session an end. When the registry cannot end it, the
/// session is still live and must stay in the subject registry, where the
/// next `sub` logout finds it; forgotten on the failed end, it would be
/// out of reach of every logout.
#[tokio::test]
async fn a_session_the_registry_could_not_end_stays_reachable_by_sub() {
    let h = harness(8);
    let first = h.login(Some("sid-0")).await;
    assert!(h.live(&first).await);

    h.invalidate_failing
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let second = h.login(Some("sid-0")).await;
    assert!(h.live(&first).await, "the registry refused to end it");
    assert!(h.live(&second).await);
    assert_eq!(
        h.svc.sid_map().subject_len(),
        2,
        "the session the registry could not end is still owed a logout"
    );

    h.invalidate_failing
        .store(false, std::sync::atomic::Ordering::SeqCst);
    h.logout(true, None).await;
    assert!(
        !h.live(&first).await,
        "the sub logout reaches it once the registry is back"
    );
    assert!(!h.live(&second).await);
}

/// The line written when the registry could not end a displaced session
/// names it by the first eight characters of its key, never by the whole
/// key: the session is still live at that moment.
#[tokio::test]
async fn a_session_the_registry_could_not_end_is_logged_by_a_prefix_only() {
    let capture = axess_testing::mock_tracing::TracingCapture::install();
    let h = harness(8);
    let first = h.login(Some("sid-0")).await;
    h.invalidate_failing
        .store(true, std::sync::atomic::Ordering::SeqCst);
    h.login(Some("sid-0")).await;
    assert!(h.live(&first).await, "the registry refused to end it");

    let full = first.to_string();
    let prefix = first.prefix().to_string();
    assert_eq!(prefix, format!("{}...", &full[..8]));
    let events = capture.events();
    let logged: Vec<_> = events
        .iter()
        .filter(|event| {
            event
                .message
                .contains("could not end a displaced OAuth session")
        })
        .collect();
    assert_eq!(logged.len(), 1, "{events:?}");
    assert!(logged[0].message.contains(&prefix), "{}", logged[0]);
    assert!(
        events.iter().all(|event| !event.message.contains(&full)),
        "the whole session key is logged: {events:?}"
    );
}
