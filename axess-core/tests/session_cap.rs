#![cfg(all(feature = "testing", feature = "oauth"))]
//! The concurrent-session cap: a cap of one keeps exactly the new session,
//! and parallel logins that each saw room still end at the cap.

use axess_core::session::{SessionId, SessionKey};
use axess_core::testing::fixtures as common;

use axess_clock::{Clock, testing::MockClock};
use axess_core::authn::AuditContext;
use axess_core::authn::FederatedProvider;
use axess_core::authn::RequestAudit;
use axess_core::authn::event::{AuthEventStatus, AuthEventType};
use axess_core::authn::{
    factor::{FactorCredential, ZeroizedString},
    service::{AuthnService, FactorOutcome, RequestAuthnService},
};
use axess_core::session::extractor::AuthSession;
use axess_core::session::store::{MemorySessionRegistry, SessionRegistry};
use axess_core::testing::oauth_provider::{BegunFor, FinishedLogin, leave_finished_login};
use axess_core::testing::registry_double::{RegistryDouble, RegistryOp, Step};
use axess_core::testing::{
    MockRng,
    mock_authn::{MockFactorStore, MockIdentityStore, MockStoreError},
    test_session,
};
use axess_factors::oauth::OAuthClaims;
use common::{password_config, password_method, test_tenant, test_user, uid, user_scope};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

fn identity_and_factors(clock: &MockClock) -> (MockIdentityStore, MockFactorStore) {
    (
        MockIdentityStore::new()
            .with_clock(clock.clone())
            .with_tenant(test_tenant())
            .with_user(test_user("u1", "alice")),
        MockFactorStore::new()
            .with_factor(user_scope(), password_config("Sample2+"))
            .with_method(&uid("u1"), password_method()),
    )
}

async fn login<I, F>(svc: &RequestAuthnService<I, F>) -> SessionKey
where
    I: axess_core::authn::store::IdentityStore,
    F: axess_core::authn::store::FactorStore<Error = I::Error>,
{
    let session = test_session();
    svc.begin_login("alice", "default", &session).await.unwrap();
    let cred = FactorCredential::Password(ZeroizedString::new("Sample2+"));
    let outcome = svc.verify_factor(&cred, &session).await.unwrap();
    assert!(
        matches!(outcome, FactorOutcome::Authenticated),
        "{outcome:?}"
    );
    session.session_key().await
}

/// With a cap of one, a second login evicts the first: exactly the new
/// session remains.
#[tokio::test]
async fn a_cap_of_one_keeps_only_the_newest_session() {
    let clock = common::test_clock();
    let (identity, factors) = identity_and_factors(&clock);
    let registry = MemorySessionRegistry::new().with_clock(std::sync::Arc::new(clock.clone()));
    let svc = AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .with_registry(registry.clone())
        .with_max_sessions_per_user(NonZeroUsize::MIN)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    let first = login(&svc).await;
    let second = login(&svc).await;

    let active = registry.active_sessions(&uid("u1")).await.unwrap();
    assert_eq!(active, vec![second]);
    assert!(!active.contains(&first));
}

/// A registry that, on its first listing, lets another login register
/// between this login's count and its register: the interleaving of two
/// parallel logins.
fn interleaving_registry(inner: MemorySessionRegistry, intruder: SessionKey) -> RegistryDouble {
    let fired = Arc::new(AtomicBool::new(false));
    RegistryDouble::over(inner).after(move |call, inner| {
        let first = call.op() == RegistryOp::ActiveSessions && !fired.swap(true, Ordering::SeqCst);
        async move {
            if first {
                inner
                    .register(call.user(), &intruder, axess_core::Admission::immediate())
                    .await
                    .unwrap();
            }
        }
    })
}

/// Two parallel logins that each saw room both register: the user would end
/// above the cap. The login trims after it registers, so the set converges.
#[tokio::test]
async fn parallel_logins_that_each_saw_room_still_end_at_the_cap() {
    let clock = common::test_clock();
    let (identity, factors) = identity_and_factors(&clock);
    let inner = MemorySessionRegistry::new().with_clock(std::sync::Arc::new(clock.clone()));
    let rng = MockRng::new(7);
    let (old1, old2) = (
        SessionKey::of(&SessionId::new(&rng)),
        SessionKey::of(&SessionId::new(&rng)),
    );
    inner
        .register(&uid("u1"), &old1, axess_core::Admission::immediate())
        .await
        .unwrap();
    inner
        .register(&uid("u1"), &old2, axess_core::Admission::immediate())
        .await
        .unwrap();
    let registry = interleaving_registry(inner.clone(), SessionKey::of(&SessionId::new(&rng)));
    let svc = AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .with_registry(registry)
        .with_max_sessions_per_user(NonZeroUsize::new(2).unwrap())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    let mine = login(&svc).await;

    let active = inner.active_sessions(&uid("u1")).await.unwrap();
    assert_eq!(
        active.len(),
        2,
        "the cap holds after the interleaving: {active:?}"
    );
    assert!(active.contains(&mine), "a login never evicts itself");
}

/// A registry on which a rival login lands right after this one registers
/// (so both are in the list when each trims): the late half of the race.
fn late_rival_registry(inner: MemorySessionRegistry, rival: SessionKey) -> RegistryDouble {
    RegistryDouble::over(inner).after(move |call, inner| async move {
        if call.op() == RegistryOp::Register {
            // The rival registers after the login under test.
            inner
                .register(call.user(), &rival, axess_core::Admission::immediate())
                .await
                .unwrap();
        }
    })
}

/// At a cap of one, two logins that interleave must leave exactly one live
/// session, and only that login may report success. The login that finds a
/// newer registration behind it loses: it fails and the rival stays valid,
/// where evicting "everyone but me" revoked the rival and left both
/// reporting a session.
#[tokio::test]
async fn at_a_cap_of_one_the_login_that_loses_the_race_fails_and_the_rival_survives() {
    let clock = common::test_clock();
    let (identity, factors) = identity_and_factors(&clock);
    let inner = MemorySessionRegistry::new().with_clock(std::sync::Arc::new(clock.clone()));
    let rival = SessionKey::of(&SessionId::new(&MockRng::new(11)));
    let registry = late_rival_registry(inner.clone(), rival);
    let svc = AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .with_registry(registry)
        .with_max_sessions_per_user(NonZeroUsize::MIN)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    let session = test_session();
    svc.begin_login("alice", "default", &session).await.unwrap();
    let cred = FactorCredential::Password(ZeroizedString::new("Sample2+"));
    let outcome = svc.verify_factor(&cred, &session).await;
    assert!(outcome.is_err(), "the losing login must fail: {outcome:?}");
    assert!(!session.is_authenticated().await);

    let active = inner.active_sessions(&uid("u1")).await.unwrap();
    assert_eq!(active, vec![rival], "exactly the rival is live");
}

/// A registry whose listing fails while `down` is set.
fn listing_down_registry(inner: MemorySessionRegistry, down: Arc<AtomicBool>) -> RegistryDouble {
    RegistryDouble::over(inner).before(move |call, _| {
        let refused = call.op() == RegistryOp::ActiveSessions && down.load(Ordering::SeqCst);
        async move {
            if refused {
                Step::Fail("listing is down")
            } else {
                Step::Forward
            }
        }
    })
}

async fn login_attempt<I, F>(
    svc: &RequestAuthnService<I, F>,
) -> (
    Result<FactorOutcome, axess_core::authn::AuthnError<I::Error>>,
    bool,
)
where
    I: axess_core::authn::store::IdentityStore,
    F: axess_core::authn::store::FactorStore<Error = I::Error>,
{
    let session = test_session();
    svc.begin_login("alice", "default", &session).await.unwrap();
    let cred = FactorCredential::Password(ZeroizedString::new("Sample2+"));
    let outcome = svc.verify_factor(&cred, &session).await;
    (outcome, session.is_authenticated().await)
}

/// What a login under a cap of one came to.
struct CappedLogin {
    outcome: Result<FactorOutcome, axess_core::authn::AuthnError<MockStoreError>>,
    authenticated: bool,
    registry: RegistryDouble,
}

/// Logs in once under a cap of one, on a registry that fails the listing
/// numbered `down` (the login lists before it registers, again after, and as
/// it makes room) and answers every other call.
async fn capped_login_with_a_listing_down(clock: &MockClock, down: Option<usize>) -> CappedLogin {
    let (identity, factors) = identity_and_factors(clock);
    let inner = MemorySessionRegistry::new().with_clock(std::sync::Arc::new(clock.clone()));
    let listings = AtomicUsize::new(0);
    let registry = RegistryDouble::over(inner).before(move |call, _| {
        let refused = call.op() == RegistryOp::ActiveSessions
            && Some(listings.fetch_add(1, Ordering::SeqCst)) == down;
        async move {
            if refused {
                Step::Fail("listing is down")
            } else {
                Step::Forward
            }
        }
    });
    let svc = AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .with_registry(registry.clone())
        .with_max_sessions_per_user(NonZeroUsize::MIN)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let (outcome, authenticated) = login_attempt(&svc).await;
    CappedLogin {
        outcome,
        authenticated,
        registry,
    }
}

/// With a cap set, a registry that cannot list the user's sessions refuses
/// the login before it registers: counting nothing would let every login in
/// over the cap while the registry is down.
#[tokio::test]
async fn with_a_cap_a_login_is_refused_when_the_registry_cannot_list_sessions() {
    let clock = common::test_clock();
    let refused = capped_login_with_a_listing_down(&clock, Some(0)).await;
    assert!(
        matches!(refused.outcome, Err(axess_core::authn::AuthnError::NoFlow)),
        "{:?}",
        refused.outcome
    );
    assert!(!refused.authenticated);
    assert_eq!(refused.registry.count(RegistryOp::Register), 0);

    let admitted = capped_login_with_a_listing_down(&clock, None).await;
    assert!(
        matches!(admitted.outcome, Ok(FactorOutcome::Authenticated)),
        "{:?}",
        admitted.outcome
    );
    assert!(admitted.authenticated);
    assert_eq!(admitted.registry.count(RegistryOp::ActiveSessions), 3);
}

/// A registry that lists the sessions before the login registers and fails
/// after leaves the cap unchecked against parallel logins: the login is
/// refused and the session it registered is ended.
#[tokio::test]
async fn with_a_cap_a_login_is_refused_when_the_sessions_cannot_be_listed_after_it_registers() {
    let clock = common::test_clock();
    for down in [1, 2] {
        let refused = capped_login_with_a_listing_down(&clock, Some(down)).await;
        assert!(
            matches!(refused.outcome, Err(axess_core::authn::AuthnError::NoFlow)),
            "listing {down}: {:?}",
            refused.outcome
        );
        assert!(!refused.authenticated, "listing {down}");
        assert_eq!(refused.registry.count(RegistryOp::Register), 1);
        let live = refused.registry.inner().active_sessions(&uid("u1")).await;
        assert!(
            live.unwrap().is_empty(),
            "listing {down}: the registered session is ended"
        );
    }
}

/// The service's listing reports a registry that cannot answer instead of
/// returning no sessions.
#[tokio::test]
async fn active_sessions_reports_a_registry_that_cannot_list_sessions() {
    use axess_core::authn::service::ActiveSessionsError;
    let clock = common::test_clock();
    let (identity, factors) = identity_and_factors(&clock);
    let svc = AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .with_registry(listing_down_registry(
            MemorySessionRegistry::new().with_clock(std::sync::Arc::new(clock.clone())),
            Arc::new(AtomicBool::new(true)),
        ))
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let listed = svc.active_sessions(&uid("u1")).await;
    assert!(
        matches!(listed, Err(ActiveSessionsError::Registry(_))),
        "{listed:?}"
    );
}

/// Without a cap nothing needs the listing, so an outage does not lock users
/// out.
#[tokio::test]
async fn without_a_cap_a_login_goes_through_when_the_registry_cannot_list_sessions() {
    let clock = common::test_clock();
    let (identity, factors) = identity_and_factors(&clock);
    let svc = AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .with_registry(listing_down_registry(
            MemorySessionRegistry::new().with_clock(std::sync::Arc::new(clock.clone())),
            Arc::new(AtomicBool::new(true)),
        ))
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    let (outcome, authenticated) = login_attempt(&svc).await;
    assert!(
        matches!(outcome, Ok(FactorOutcome::Authenticated)),
        "{outcome:?}"
    );
    assert!(authenticated);
}

/// A limit is kept by the registry, so a service that is given one and no
/// registry is not built: every login would pass a limit nobody counts for.
#[tokio::test]
async fn a_session_limit_without_a_registry_is_refused_when_the_service_is_built() {
    let clock = common::test_clock();
    let limited = |registry: Option<MemorySessionRegistry>| {
        let (identity, factors) = identity_and_factors(&clock);
        let mut builder = AuthnService::builder(identity, factors)
            .with_clock(clock.clone())
            .with_max_sessions_per_user(NonZeroUsize::MIN);
        if let Some(registry) = registry {
            builder = builder.with_registry(registry);
        }
        builder.try_build().map(|_| ())
    };
    let refused = limited(None).expect_err("nothing keeps the limit");
    assert!(refused.to_string().contains("with_registry"), "{refused}");
    let registry = MemorySessionRegistry::new().with_clock(std::sync::Arc::new(clock.clone()));
    assert_eq!(limited(Some(registry)), Ok(()));
}

/// The registry lists a session unused for longer than its lifetime for an
/// eighth of it more. A login at the cap ends that one, and not an older
/// session its person still uses.
#[tokio::test]
async fn a_login_at_the_cap_ends_the_unused_session_before_one_in_use() {
    let clock = common::test_clock();
    let (identity, factors) = identity_and_factors(&clock);
    let registry = MemorySessionRegistry::new()
        .with_ttl(std::time::Duration::from_secs(800))
        .with_clock(Arc::new(clock.clone()));
    let svc = AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .with_registry(registry.clone())
        .with_max_sessions_per_user(NonZeroUsize::new(2).unwrap())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let in_use = login(&svc).await;
    let unused = login(&svc).await;
    clock.advance_secs(400);
    assert!(registry.is_valid(&uid("u1"), &in_use).await.unwrap());
    clock.advance_secs(400);

    let new = login(&svc).await;

    let active = registry.active_sessions(&uid("u1")).await.unwrap();
    assert_eq!(active, vec![in_use, new], "the unused one was {unused:?}");
}

/// A service under a limit of `max`, over `registry`, with alice (`u1`) and
/// bob (`u2`) in it, and its identity store.
fn capped_service(
    clock: &MockClock,
    registry: RegistryDouble,
    max: usize,
) -> (
    RequestAuthnService<MockIdentityStore, MockFactorStore>,
    MockIdentityStore,
) {
    let (identity, factors) = identity_and_factors(clock);
    let identity = identity.with_user(test_user("u2", "bob"));
    let svc = AuthnService::builder(identity.clone(), factors)
        .with_clock(clock.clone())
        .with_registry(registry)
        .with_max_sessions_per_user(NonZeroUsize::new(max).unwrap())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    (svc, identity)
}

/// What the provider vouches for alice with.
fn provider_claims() -> OAuthClaims {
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

/// Alice signs in through a provider on `session`; whether she did.
async fn provider_login(
    clock: &MockClock,
    svc: &RequestAuthnService<MockIdentityStore, MockFactorStore>,
    session: &AuthSession,
) -> bool {
    let claims = provider_claims();
    let login = FinishedLogin {
        claims: &claims,
        at: clock.now(),
        issuer: Some("https://idp.example.org"),
        kind: FederatedProvider::Custom("idp".to_owned()),
        begun_for: BegunFor::NoTenant,
    };
    leave_finished_login(session, login).await;
    let alice = test_user("u1", "alice");
    match svc.complete_oauth_login(&alice, &claims, session).await {
        Ok(()) => true,
        Err(axess_core::authn::AuthnError::NoFlow) => false,
        Err(e) => panic!("{e:?}"),
    }
}

/// A provider login with no layer behind its session is held to the limit at
/// once: the oldest session goes, and it is refused, with nothing left of it,
/// when the registry cannot list the sessions or a newer one fills the limit.
#[tokio::test]
async fn a_provider_login_is_held_to_the_limit() {
    let clock = common::test_clock();
    let inner = || MemorySessionRegistry::new().with_clock(Arc::new(clock.clone()));

    let registry = inner();
    let (svc, _) = capped_service(&clock, RegistryDouble::over(registry.clone()), 1);
    login(&svc).await;
    let session = test_session();
    assert!(provider_login(&clock, &svc, &session).await);
    let held = registry.active_sessions(&uid("u1")).await.unwrap();
    assert_eq!(held, vec![session.session_key().await]);

    let down = listing_down_registry(inner(), Arc::new(AtomicBool::new(true)));
    let (svc, _) = capped_service(&clock, down.clone(), 1);
    let session = test_session();
    assert!(!provider_login(&clock, &svc, &session).await);
    assert!(!session.is_authenticated().await);
    assert_eq!(down.count(RegistryOp::Register), 0);

    let (registry, rival) = (inner(), SessionKey::of(&SessionId::new(&MockRng::new(12))));
    let (svc, _) = capped_service(&clock, late_rival_registry(registry.clone(), rival), 1);
    let session = test_session();
    assert!(!provider_login(&clock, &svc, &session).await);
    assert!(!session.is_authenticated().await);
    let held = registry.active_sessions(&uid("u1")).await.unwrap();
    assert_eq!(held, vec![rival]);
}

/// A provider login again on the session its user is signed in on, with no
/// layer behind it: the session is held once, under its new key, and the other
/// device stays.
#[tokio::test]
async fn a_provider_login_again_on_the_same_session_counts_once() {
    let clock = common::test_clock();
    let registry = MemorySessionRegistry::new().with_clock(Arc::new(clock.clone()));
    let (svc, _) = capped_service(&clock, RegistryDouble::over(registry.clone()), 2);
    let session = test_session();
    assert!(provider_login(&clock, &svc, &session).await);
    let other = login(&svc).await;

    assert!(provider_login(&clock, &svc, &session).await);

    let held = registry.active_sessions(&uid("u1")).await.unwrap();
    assert_eq!(held, vec![other, session.session_key().await]);
}

/// A provider login refused after it registered, as the row of its success
/// could not be written, with no layer behind it: the session signed in before
/// stays under a limit of one, as the refused login never took its place.
#[tokio::test]
async fn a_provider_login_refused_later_ends_no_session_signed_in_before() {
    let clock = common::test_clock();
    let registry = MemorySessionRegistry::new().with_clock(Arc::new(clock.clone()));
    let (svc, identity) = capped_service(&clock, RegistryDouble::over(registry.clone()), 1);
    let before = login(&svc).await;

    let session = test_session();
    identity.arm_record_event_failure();
    let claims = provider_claims();
    let login = FinishedLogin {
        claims: &claims,
        at: clock.now(),
        issuer: Some("https://idp.example.org"),
        kind: FederatedProvider::Custom("idp".to_owned()),
        begun_for: BegunFor::NoTenant,
    };
    leave_finished_login(&session, login).await;
    let alice = test_user("u1", "alice");
    let refused = svc.complete_oauth_login(&alice, &claims, &session).await;
    assert!(refused.is_err(), "{refused:?}");
    identity.disarm_record_event_failure();

    assert!(!session.is_authenticated().await);
    let held = registry.active_sessions(&uid("u1")).await.unwrap();
    assert_eq!(held, vec![before]);
}

/// An impersonation whose administrator's sessions the registry cannot list is
/// refused before it begins: the administrator stays signed in, nothing is
/// registered, and the refusal has its row.
#[tokio::test]
async fn an_impersonation_is_refused_when_the_administrators_sessions_cannot_be_listed() {
    let clock = common::test_clock();
    let down = Arc::new(AtomicBool::new(false));
    let inner = MemorySessionRegistry::new().with_clock(Arc::new(clock.clone()));
    let registry = listing_down_registry(inner.clone(), down.clone());
    let (svc, identity) = capped_service(&clock, registry, 1);
    let session = test_session();
    assert!(provider_login(&clock, &svc, &session).await);
    let key = session.session_key().await;
    down.store(true, Ordering::SeqCst);

    let (admin, target) = (test_user("u1", "alice"), test_user("u2", "bob"));
    let begun = svc.begin_impersonation(&admin, &target, &session).await;

    assert!(
        matches!(begun, Err(axess_core::authn::AuthnError::NoFlow)),
        "{begun:?}"
    );
    assert_eq!(session.user_id().await, Some(uid("u1")));
    assert_eq!(inner.active_sessions(&uid("u1")).await.unwrap(), vec![key]);
    assert_eq!(inner.active_sessions(&uid("u2")).await.unwrap(), vec![]);
    let rows = identity.events();
    let last = rows.last().expect("a row");
    assert_eq!(last.event_type, AuthEventType::Impersonation);
    assert_eq!(last.event_status, AuthEventStatus::Failure);
    assert_eq!(
        (last.user_id, last.actor_id),
        (Some(uid("u2")), Some(uid("u1")))
    );
}
