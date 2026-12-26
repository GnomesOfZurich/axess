//! The limit of sessions per user with no session layer behind the session,
//! where the sign-in holds itself to it once its audit row is written: a
//! login refused at any step before that, the `sid` store's included, ends
//! nobody's session, and one that takes the `sid` of an older login counts
//! the session it displaces, not the other device.

#![cfg(all(feature = "oauth", feature = "testing", feature = "memory"))]

use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axess_clock::{Clock, Timestamp, testing::MockClock};
use axess_core::authn::factor::{FactorCredential, ZeroizedString};
use axess_core::authn::ids::{TenantId, UserId};
use axess_core::authn::service::{AuthnService, FactorOutcome, RequestAuthnService};
use axess_core::authn::{AuditContext, FederatedProvider, RequestAudit};
use axess_core::federation::sid_map::{
    DisplacedSid, RestoreOutcome, SidEntry, SidKey, SidLookup, SidMap, SubjectSession,
};
use axess_core::federation::sid_store::{SidFuture, SidStore, SidStoreError};
use axess_core::session::extractor::AuthSession;
use axess_core::session::id::SessionKey;
use axess_core::session::store::{MemorySessionRegistry, SessionRegistry};
use axess_core::testing::fixtures as common;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_core::testing::oauth_provider::{BegunFor, FinishedLogin, leave_finished_login};
use axess_core::testing::registry_double::{RegistryDouble, RegistryOp, Step};
use axess_core::testing::test_session;
use axess_factors::oauth::OAuthClaims;
use axess_testing::stall::{Gate, settle_spawned};
use common::{password_config, password_method, test_tenant, test_user, uid, user_scope};

/// A `sid` store that refuses the record of a login's subject while `down`.
struct SidStoreDown {
    inner: SidMap,
    down: AtomicBool,
}

impl SidStore for SidStoreDown {
    fn insert_displacing<'a>(
        &'a self,
        key: SidKey,
        subject: &'a str,
        tenant: Option<TenantId>,
        user: UserId,
        session: SessionKey,
        inserted_at: Timestamp,
    ) -> SidFuture<'a, Option<DisplacedSid>> {
        SidStore::insert_displacing(
            &self.inner,
            key,
            subject,
            tenant,
            user,
            session,
            inserted_at,
        )
    }

    fn restore_if_vacant(
        &self,
        key: SidKey,
        displaced: DisplacedSid,
    ) -> SidFuture<'_, RestoreOutcome> {
        SidStore::restore_if_vacant(&self.inner, key, displaced)
    }

    fn owed_ends_before(
        &self,
        cutoff: Timestamp,
        max: usize,
    ) -> SidFuture<'_, Vec<(String, UserId, SessionKey)>> {
        SidStore::owed_ends_before(&self.inner, cutoff, max)
    }

    fn settle_owed_end<'a>(&'a self, session: &'a SessionKey) -> SidFuture<'a, bool> {
        SidStore::settle_owed_end(&self.inner, session)
    }

    fn get<'a>(
        &'a self,
        key: &'a SidKey,
        scope: Option<&'a TenantId>,
    ) -> SidFuture<'a, Option<SidEntry>> {
        SidStore::get(&self.inner, key, scope)
    }

    fn look_up<'a>(
        &'a self,
        key: &'a SidKey,
        scope: Option<&'a TenantId>,
    ) -> SidFuture<'a, SidLookup> {
        SidStore::look_up(&self.inner, key, scope)
    }

    fn remove_if_session<'a>(
        &'a self,
        key: &'a SidKey,
        session: &'a SessionKey,
    ) -> SidFuture<'a, Option<SidEntry>> {
        SidStore::remove_if_session(&self.inner, key, session)
    }

    fn register_subject_session<'a>(
        &'a self,
        issuer: &'a str,
        subject: &'a str,
        sid: Option<&'a str>,
        tenant: Option<TenantId>,
        user: UserId,
        session: SessionKey,
    ) -> SidFuture<'a, ()> {
        if self.down.load(Ordering::SeqCst) {
            return Box::pin(async { Err(SidStoreError("the sid store is down".to_owned())) });
        }
        SidStore::register_subject_session(&self.inner, issuer, subject, sid, tenant, user, session)
    }

    fn forget_subject_session<'a>(
        &'a self,
        issuer: &'a str,
        user: &'a UserId,
        session: &'a SessionKey,
    ) -> SidFuture<'a, bool> {
        SidStore::forget_subject_session(&self.inner, issuer, user, session)
    }

    fn subject_sessions<'a>(
        &'a self,
        issuer: &'a str,
        subject: &'a str,
        scope: Option<&'a TenantId>,
    ) -> SidFuture<'a, Vec<SubjectSession>> {
        SidStore::subject_sessions(&self.inner, issuer, subject, scope)
    }

    fn sweep_subject_candidates(
        &self,
        max: usize,
    ) -> SidFuture<'_, Vec<(String, UserId, SessionKey)>> {
        SidStore::sweep_subject_candidates(&self.inner, max)
    }

    fn remove_session<'a>(&'a self, session: &'a SessionKey) -> SidFuture<'a, usize> {
        SidStore::remove_session(&self.inner, session)
    }

    fn mappings_before(
        &self,
        cutoff: Timestamp,
        max: usize,
    ) -> SidFuture<'_, Vec<(SidKey, SidEntry)>> {
        SidStore::mappings_before(&self.inner, cutoff, max)
    }

    fn renew_mapping<'a>(
        &'a self,
        key: &'a SidKey,
        session: &'a SessionKey,
        at: Timestamp,
    ) -> SidFuture<'a, bool> {
        SidStore::renew_mapping(&self.inner, key, session, at)
    }

    fn evict_oldest(&self, max: usize) -> SidFuture<'_, Vec<(SidKey, SidEntry)>> {
        SidStore::evict_oldest(&self.inner, max)
    }

    fn mapping_count(&self) -> SidFuture<'_, usize> {
        SidStore::mapping_count(&self.inner)
    }

    fn note_logout<'a>(
        &'a self,
        issuer: &'a str,
        sid: Option<&'a str>,
        subject: Option<&'a str>,
        scope: Option<&'a TenantId>,
        at: Timestamp,
    ) -> SidFuture<'a, ()> {
        SidStore::note_logout(&self.inner, issuer, sid, subject, scope, at)
    }

    fn logout_noted_after<'a>(
        &'a self,
        issuer: &'a str,
        sid: Option<&'a str>,
        subject: &'a str,
        tenant: Option<&'a TenantId>,
        after: Timestamp,
    ) -> SidFuture<'a, bool> {
        SidStore::logout_noted_after(&self.inner, issuer, sid, subject, tenant, after)
    }
}

type Service = RequestAuthnService<MockIdentityStore, MockFactorStore>;

/// Alice (`u1`), who may have `limit` sessions, signs in by her password or
/// through the provider `idp`, whose logins the `sid` store records.
struct World {
    clock: MockClock,
    registry: MemorySessionRegistry,
    sids: Arc<SidStoreDown>,
    people: MockIdentityStore,
    svc: Service,
}

impl World {
    fn new(limit: usize) -> Self {
        Self::over(limit, |double| double)
    }

    /// The same over the registry `double` makes of the one that holds the
    /// sessions.
    fn over(limit: usize, double: impl FnOnce(RegistryDouble) -> RegistryDouble) -> Self {
        let clock = common::test_clock();
        let registry = MemorySessionRegistry::new().with_clock(Arc::new(clock.clone()));
        let sids = Arc::new(SidStoreDown {
            inner: SidMap::new(),
            down: AtomicBool::new(false),
        });
        let people = MockIdentityStore::new()
            .with_clock(clock.clone())
            .with_tenant(test_tenant())
            .with_user(test_user("u1", "alice"));
        let factors = MockFactorStore::new()
            .with_factor(user_scope(), password_config("Sample2+"))
            .with_method(&uid("u1"), password_method());
        let svc = AuthnService::builder(people.clone(), factors)
            .with_clock(clock.clone())
            .with_registry(double(RegistryDouble::over(registry.clone())))
            .with_sid_store(sids.clone())
            .with_max_sessions_per_user(NonZeroUsize::new(limit).unwrap())
            .build()
            .with_audit_context(RequestAudit::for_test(AuditContext::default()));
        Self {
            clock,
            registry,
            sids,
            people,
            svc,
        }
    }

    /// A password login of alice on a session of its own, a second after the
    /// one before; whether it signed her in, and its key.
    async fn password_login(&self) -> (bool, SessionKey) {
        self.password_login_after(|| ()).await
    }

    /// The same, with `begun` called once the login has begun.
    async fn password_login_after(&self, begun: impl FnOnce()) -> (bool, SessionKey) {
        self.clock.advance_secs(1);
        let session = test_session();
        self.svc
            .begin_login("alice", "default", &session)
            .await
            .unwrap();
        begun();
        let cred = FactorCredential::Password(ZeroizedString::new("Sample2+"));
        let outcome = self.svc.verify_factor(&cred, &session).await;
        let signed_in = matches!(outcome, Ok(FactorOutcome::Authenticated));
        assert_eq!(signed_in, session.is_authenticated().await);
        (signed_in, session.session_key().await)
    }

    /// A login of alice through the provider on a session of its own, with
    /// the `sid` the provider gave it; whether it signed her in, and its key.
    async fn provider_login(&self, oidc_sid: &str) -> (bool, SessionKey) {
        self.provider_login_on(&test_session(), oidc_sid).await
    }

    /// [`provider_login`](Self::provider_login) on `session`.
    async fn provider_login_on(&self, session: &AuthSession, oidc_sid: &str) -> (bool, SessionKey) {
        self.clock.advance_secs(1);
        let claims = OAuthClaims {
            provider: Arc::from("idp"),
            subject: "idp-alice".to_owned(),
            email: None,
            email_verified: None,
            name: None,
            groups: vec![],
            roles: vec![],
            access_token: None,
            refresh_token: None,
            oidc_sid: Some(oidc_sid.to_owned()),
            id_token_hint: None,
            additional_claims: serde_json::Value::Null,
            nonce: None,
            dpop_key: None,
        };
        let login = FinishedLogin {
            claims: &claims,
            at: self.clock.now(),
            issuer: Some("https://idp.example.org"),
            kind: FederatedProvider::Custom("idp".to_owned()),
            begun_for: BegunFor::NoTenant,
        };
        leave_finished_login(session, login).await;
        let alice = test_user("u1", "alice");
        let done = self
            .svc
            .complete_oauth_login(&alice, &claims, session)
            .await;
        assert_eq!(done.is_ok(), session.is_authenticated().await, "{done:?}");
        (done.is_ok(), session.session_key().await)
    }

    async fn held(&self) -> Vec<SessionKey> {
        self.registry.active_sessions(&uid("u1")).await.unwrap()
    }
}

/// A provider login refused because the `sid` store did not record it, under
/// a limit of one: the session signed in before stays, as the refused login
/// never came to stand.
#[tokio::test]
async fn a_provider_login_the_sid_store_refuses_ends_no_session_signed_in_before() {
    let world = World::new(1);
    let (signed_in, before) = world.password_login().await;
    assert!(signed_in);

    world.sids.down.store(true, Ordering::SeqCst);
    let (signed_in, _) = world.provider_login("s1").await;
    assert!(!signed_in, "refused at the sid store");
    world.sids.down.store(false, Ordering::SeqCst);

    assert_eq!(world.held().await, vec![before]);
}

/// A password login refused because the row of its success could not be
/// written, under a limit of one: the session signed in before stays.
#[tokio::test]
async fn a_password_login_refused_later_ends_no_session_signed_in_before() {
    let world = World::new(1);
    let (signed_in, before) = world.password_login().await;
    assert!(signed_in);

    let outage = || world.people.arm_record_event_failure();
    let (signed_in, _) = world.password_login_after(outage).await;
    assert!(!signed_in, "refused at the audit row");
    world.people.disarm_record_event_failure();

    assert_eq!(world.held().await, vec![before]);
}

/// A login in a new session that brings the `sid` of an older login displaces
/// that login's session, and that is the one the limit counts it against: the
/// other device, signed in between the two, stays under a limit of two.
#[tokio::test]
async fn a_login_with_the_sid_of_an_older_login_leaves_the_other_device() {
    let world = World::new(2);
    let (signed_in, older) = world.provider_login("s1").await;
    assert!(signed_in);
    let (signed_in, other) = world.password_login().await;
    assert!(signed_in);

    let (signed_in, newest) = world.provider_login("s1").await;
    assert!(signed_in);

    let held = world.held().await;
    assert!(!held.contains(&older), "the displaced login is ended");
    assert_eq!(held, vec![other, newest]);
}

/// The same with the other device signed in first, so that it stands before
/// the displaced login in the registry's list: the login makes its room by the
/// session it displaces, and ends no older one beside it.
#[tokio::test]
async fn a_login_that_displaces_another_leaves_a_device_signed_in_before_both() {
    let world = World::new(2);
    let (_, other) = world.password_login().await;
    let (signed_in, _) = world.provider_login("s1").await;
    assert!(signed_in);

    let (signed_in, newest) = world.provider_login("s1").await;
    assert!(signed_in);

    assert_eq!(world.held().await, vec![other, newest]);
}

/// A provider login again on a session its user is signed in on, refused at a
/// later step: a guest is left, and no entry of either key, so that the next
/// login costs the other device nothing.
#[tokio::test]
async fn a_login_again_that_is_refused_leaves_a_guest_and_no_entry() {
    for at_the_sid_store in [true, false] {
        let world = World::new(2);
        let (_, other) = world.password_login().await;
        let session = test_session();
        let (signed_in, _) = world.provider_login_on(&session, "s1").await;
        assert!(signed_in);

        if at_the_sid_store {
            world.sids.down.store(true, Ordering::SeqCst);
        } else {
            world.people.arm_record_event_failure();
        }
        let (signed_in, _) = world.provider_login_on(&session, "s2").await;
        assert!(!signed_in, "at the sid store: {at_the_sid_store}");
        world.sids.down.store(false, Ordering::SeqCst);
        world.people.disarm_record_event_failure();
        assert_eq!(world.held().await, vec![other], "{at_the_sid_store}");

        let (signed_in, next) = world.provider_login_on(&session, "s3").await;
        assert!(signed_in);
        assert_eq!(world.held().await, vec![other, next], "{at_the_sid_store}");
    }
}

/// A login again refused before it registers, as the registry cannot list the
/// user's sessions: the guest it leaves has no entry either.
#[tokio::test]
async fn a_login_again_that_never_registers_leaves_no_entry_of_the_session() {
    let down = Arc::new(AtomicBool::new(false));
    let unlisted = down.clone();
    let world = World::over(2, |double| {
        double.before(move |call, _| {
            let fails = call.op() == RegistryOp::ActiveSessions && unlisted.load(Ordering::SeqCst);
            async move {
                if fails {
                    Step::Fail("cannot list")
                } else {
                    Step::Forward
                }
            }
        })
    });
    let (_, other) = world.password_login().await;
    let session = test_session();
    let (signed_in, _) = world.provider_login_on(&session, "s1").await;
    assert!(signed_in);

    down.store(true, Ordering::SeqCst);
    let (signed_in, _) = world.provider_login_on(&session, "s1").await;
    assert!(!signed_in);
    down.store(false, Ordering::SeqCst);

    assert_eq!(world.held().await, vec![other]);
}

/// The caller goes away once the login is registered and before it stands: its
/// entry ends, and the other device stays.
#[tokio::test]
async fn a_login_whose_caller_goes_away_leaves_no_entry() {
    for provider in [false, true] {
        let gate = Gate::new();
        let (armed, registered) = (Arc::new(AtomicBool::new(false)), AtomicBool::new(false));
        let (held_back, on) = (gate.clone(), armed.clone());
        let world = World::over(1, |double| {
            double.before(move |call, _| {
                let on = on.load(Ordering::SeqCst);
                let after = on && registered.load(Ordering::SeqCst);
                if on && call.op() == RegistryOp::Register {
                    registered.store(true, Ordering::SeqCst);
                }
                let ending = call.op() == RegistryOp::InvalidateSession;
                let gate = held_back.clone();
                async move {
                    if after && !ending {
                        gate.wait().await;
                    }
                    Step::Forward
                }
            })
        });
        let (signed_in, other) = world.password_login().await;
        assert!(signed_in);
        armed.store(true, Ordering::SeqCst);
        let login = async {
            if provider {
                world.provider_login("s1").await
            } else {
                world.password_login().await
            }
        };
        tokio::select! {
            done = login => panic!("the registry was held: {done:?}"),
            () = gate.until_entered() => {}
        }
        settle_spawned().await;
        let held = world.registry.active_sessions(&uid("u1")).await.unwrap();
        assert_eq!(held, [other], "provider: {provider}");
    }
}

/// Once a login stands, a caller that goes away while the sessions over the
/// limit end takes nothing back: they end, and the login's entry stays.
#[tokio::test(start_paused = true)]
async fn a_login_that_stands_outlives_its_caller() {
    for provider in [false, true] {
        let gate = Gate::new();
        let held_back = gate.clone();
        let world = World::over(1, |double| {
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
        let (signed_in, other) = world.password_login().await;
        assert!(signed_in);
        let login = async {
            if provider {
                world.provider_login("s1").await
            } else {
                world.password_login().await
            }
        };
        tokio::select! {
            done = login => panic!("the registry was held: {done:?}"),
            () = gate.until_entered() => {}
        }
        gate.open();
        settle_spawned().await;
        let held = world.registry.active_sessions(&uid("u1")).await.unwrap();
        assert_eq!(held.len(), 1, "provider: {provider}");
        assert_ne!(held, [other], "provider: {provider}");
    }
}
