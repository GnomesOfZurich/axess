//! A logout of the provider that runs while a login of the same `sid` is being
//! refused: the login had taken the `sid` over from an earlier session and
//! hands it back, and that session is one the provider logged out.

#![cfg(all(feature = "oauth", feature = "testing", feature = "memory"))]

use std::sync::{Arc, Mutex};

use axess_clock::testing::MockClock;
use axess_core::authn::error::AuthnError;
use axess_core::authn::ids::{TenantId, UserId};
use axess_core::authn::service::{AuthnService, OAuthCallbackRoute, RequestAuthnService};
use axess_core::authn::{AuditContext, RequestAudit};
use axess_core::federation::backchannel_logout::{BackChannelLogoutHandler, LogoutParams};
use axess_core::federation::sid_map::{
    DisplacedSid, RestoreOutcome, SidEntry, SidKey, SidLookup, SidMap, SubjectSession,
};
use axess_core::federation::sid_store::{SidFuture, SidStore};
use axess_core::session::extractor::AuthSession;
use axess_core::session::id::SessionKey;
use axess_core::session::store::{
    MemorySessionRegistry, SessionRegistryAdapter, SessionRegistryHandle,
};
use axess_core::testing::fixtures as common;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_core::testing::test_session;
use axess_factors::oauth::{MockOAuthProvider, OAuthLoginOptions, OAuthProvider, types::keys};
use axum::extract::{Form, State};
use axum::response::IntoResponse;

async fn post(handler: &BackChannelLogoutHandler, logout_token: String) -> u16 {
    BackChannelLogoutHandler::handle_backchannel_logout(
        State(handler.clone()),
        Form(LogoutParams { logout_token }),
    )
    .await
    .into_response()
    .status()
    .as_u16()
}

/// Where the logout token arrives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Arrives {
    /// As soon as the login has asked whether one was noted.
    AfterTheCheck,
    /// When the refused login puts the mapping back.
    BeforeTheRestore,
}

/// A logout token on its way: when it arrives, and to whom.
struct Coming {
    when: Arrives,
    handler: BackChannelLogoutHandler,
    token: String,
}

/// A sid map that lets a logout token in at a step of the login.
struct LogoutMeanwhile {
    inner: SidMap,
    coming: Mutex<Option<Coming>>,
}

impl LogoutMeanwhile {
    async fn reach(&self, step: Arrives) {
        let coming = self.coming.lock().unwrap().take_if(|c| c.when == step);
        if let Some(Coming { handler, token, .. }) = coming {
            assert_eq!(post(&handler, token).await, 200, "the logout is done");
        }
    }
}

impl SidStore for LogoutMeanwhile {
    fn insert_displacing<'a>(
        &'a self,
        key: SidKey,
        subject: &'a str,
        tenant: Option<TenantId>,
        user: UserId,
        session: SessionKey,
        inserted_at: axess_clock::Timestamp,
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
        Box::pin(async move {
            self.reach(Arrives::BeforeTheRestore).await;
            SidStore::restore_if_vacant(&self.inner, key, displaced).await
        })
    }

    fn owed_ends_before(
        &self,
        cutoff: axess_clock::Timestamp,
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
        cutoff: axess_clock::Timestamp,
        max: usize,
    ) -> SidFuture<'_, Vec<(SidKey, SidEntry)>> {
        SidStore::mappings_before(&self.inner, cutoff, max)
    }

    fn renew_mapping<'a>(
        &'a self,
        key: &'a SidKey,
        session: &'a SessionKey,
        at: axess_clock::Timestamp,
    ) -> SidFuture<'a, bool> {
        SidStore::renew_mapping(&self.inner, key, session, at)
    }

    fn evict_oldest(&self, max: usize) -> SidFuture<'_, Vec<(SidKey, SidEntry)>> {
        SidStore::evict_oldest(&self.inner, max)
    }

    fn mapping_count(&self) -> SidFuture<'_, usize> {
        SidStore::mapping_count(&self.inner)
    }

    fn look_up<'a>(
        &'a self,
        key: &'a SidKey,
        scope: Option<&'a TenantId>,
    ) -> SidFuture<'a, SidLookup> {
        SidStore::look_up(&self.inner, key, scope)
    }

    fn note_logout<'a>(
        &'a self,
        issuer: &'a str,
        sid: Option<&'a str>,
        subject: Option<&'a str>,
        scope: Option<&'a TenantId>,
        at: axess_clock::Timestamp,
    ) -> SidFuture<'a, ()> {
        SidStore::note_logout(&self.inner, issuer, sid, subject, scope, at)
    }

    fn logout_noted_after<'a>(
        &'a self,
        issuer: &'a str,
        sid: Option<&'a str>,
        subject: &'a str,
        tenant: Option<&'a TenantId>,
        after: axess_clock::Timestamp,
    ) -> SidFuture<'a, bool> {
        Box::pin(async move {
            let noted =
                SidStore::logout_noted_after(&self.inner, issuer, sid, subject, tenant, after)
                    .await?;
            self.reach(Arrives::AfterTheCheck).await;
            Ok(noted)
        })
    }
}

type Authn = RequestAuthnService<MockIdentityStore, MockFactorStore>;

async fn finish(
    authn: &Authn,
    clock: &MockClock,
    session: &AuthSession,
    audit_down: Option<&MockIdentityStore>,
) -> Result<(), &'static str> {
    authn
        .begin_oauth_login("idp", &OAuthLoginOptions::default(), session)
        .await
        .expect("begin");
    let state = session.get_custom(keys::CSRF_STATE).await.expect("state");
    let route = OAuthCallbackRoute::global("idp");
    let mut claims = authn
        .finish_oauth_login(route, "code", state.as_str().unwrap(), None, session)
        .await
        .expect("finish");
    claims.oidc_sid = Some("s1".into());
    clock.advance_secs(1);
    if let Some(identity) = audit_down {
        identity.arm_record_event_failure();
    }
    let user = common::test_user("u1", "alice");
    match authn.complete_oauth_login(&user, &claims, session).await {
        Ok(()) => Ok(()),
        Err(AuthnError::NoFlow) => Err("no flow"),
        Err(_) => Err("audit"),
    }
}

/// The sessions left when the provider logs out `s1` while a second login of it
/// is past its check for a logout. The token ends the second login's session,
/// which `s1` maps to. Its audit row then fails, the login is refused, and the
/// first login's mapping goes back: its session, another one of `s1`, has to
/// end too.
async fn sessions_left(when: Arrives, sub: Option<&str>) -> usize {
    let clock = common::test_clock();
    let provider = || {
        MockOAuthProvider::new("idp")
            .with_clock(Arc::new(clock.clone()))
            .with_user("idp-alice", "alice@example.org", vec![], vec![])
    };
    let sids = SidMap::new();
    let store = Arc::new(LogoutMeanwhile {
        inner: sids.clone(),
        coming: Mutex::new(None),
    });
    let registry = MemorySessionRegistry::new().with_clock(Arc::new(clock.clone()));
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(common::test_tenant())
        .with_user(common::test_user("u1", "alice"));
    let authn = AuthnService::builder(identity.clone(), MockFactorStore::new())
        .with_clock(clock.clone())
        .with_registry(registry.clone())
        .with_oauth_provider(provider())
        .with_sid_store(store.clone())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let handle: Arc<dyn SessionRegistryHandle> = Arc::new(SessionRegistryAdapter(registry));
    let shared = Arc::new(provider());
    let providers: Vec<Arc<dyn OAuthProvider>> = vec![shared.clone()];
    let handler =
        BackChannelLogoutHandler::new(&providers, handle.clone(), sids, Arc::new(clock.clone()))
            .expect("handler");

    let first = test_session();
    assert_eq!(finish(&authn, &clock, &first, None).await, Ok(()));

    let second = test_session();
    let token = shared.mock_logout_token(sub, Some("s1"));
    *store.coming.lock().unwrap() = Some(Coming {
        when,
        handler,
        token,
    });
    assert_eq!(
        finish(&authn, &clock, &second, Some(&identity)).await,
        Err("audit")
    );
    let user = common::uid("u1");
    handle.held_sessions(&user).await.unwrap().len()
}

#[tokio::test]
async fn a_logout_beside_a_refused_login_ends_the_session_it_displaced() {
    for when in [Arrives::AfterTheCheck, Arrives::BeforeTheRestore] {
        for sub in [Some("idp-alice"), None] {
            assert_eq!(sessions_left(when, sub).await, 0, "{when:?}, sub {sub:?}");
        }
    }
}
