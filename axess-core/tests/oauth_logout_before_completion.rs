//! A back-channel logout that arrives after `finish_oauth_login` and before
//! `complete_oauth_login`, while the application resolves the user or shows
//! a sign-up page: the identity provider has ended the session the claims
//! vouch for, so the login is refused, as it would have been ended a moment
//! later.

#![cfg(all(feature = "oauth", feature = "testing", feature = "memory"))]

use std::sync::Arc;

use axess_clock::Clock as _;
use axess_clock::testing::MockClock;
use axess_core::authn::error::AuthnError;
use axess_core::authn::factor::FederatedProvider;
use axess_core::authn::service::{AuthnService, OAuthCallbackRoute, RequestAuthnService};
use axess_core::authn::{AuditContext, RequestAudit};
use axess_core::federation::backchannel_logout::{BackChannelLogoutHandler, LogoutParams};
use axess_core::federation::sid_map::SidMap;
use axess_core::federation::sid_store::SidStore;
use axess_core::session::extractor::AuthSession;
use axess_core::session::store::{
    MemorySessionRegistry, SessionRegistryAdapter, SessionRegistryHandle,
};
use axess_core::testing::fixtures as common;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_core::testing::test_session;
use axess_factors::oauth::{
    MockOAuthProvider, OAuthClaims, OAuthLoginOptions, OAuthProvider, types::keys,
};
use axum::extract::{Form, State};
use axum::response::IntoResponse;

const SUBJECT: &str = "idp-alice";

struct World {
    clock: MockClock,
    authn: RequestAuthnService<MockIdentityStore, MockFactorStore>,
    registry: Arc<dyn SessionRegistryHandle>,
    provider: Arc<MockOAuthProvider>,
    logout: BackChannelLogoutHandler,
    sids: SidMap,
}

fn world() -> World {
    let clock = common::test_clock();
    let provider = || {
        MockOAuthProvider::new("idp")
            .with_clock(Arc::new(clock.clone()))
            .with_user(SUBJECT, "alice@example.org", vec![], vec![])
    };
    let registry = MemorySessionRegistry::new().with_clock(Arc::new(clock.clone()));
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(common::test_tenant())
        .with_user(common::test_user("u1", "alice"));
    let service = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .with_registry(registry.clone())
        .with_oauth_provider(provider())
        .build();
    let handle: Arc<dyn SessionRegistryHandle> = Arc::new(SessionRegistryAdapter(registry));
    let shared = Arc::new(provider());
    let providers: Vec<Arc<dyn OAuthProvider>> = vec![shared.clone()];
    let logout = BackChannelLogoutHandler::new(
        &providers,
        handle.clone(),
        service.sid_map(),
        Arc::new(clock.clone()),
    )
    .expect("a provider with an issuer and a client id");
    World {
        sids: service.sid_map(),
        authn: service.with_audit_context(RequestAudit::for_test(AuditContext::default())),
        clock,
        registry: handle,
        provider: shared,
        logout,
    }
}

impl World {
    /// The callback of a login the provider names `sid`; the claims it
    /// vouched for.
    async fn finish(&self, session: &AuthSession, sid: Option<&str>) -> OAuthClaims {
        self.authn
            .begin_oauth_login("idp", &OAuthLoginOptions::default(), session)
            .await
            .expect("begin");
        let state = session.get_custom(keys::CSRF_STATE).await.expect("state");
        let route = OAuthCallbackRoute::global("idp");
        let mut claims = self
            .authn
            .finish_oauth_login(route, "code", state.as_str().unwrap(), None, session)
            .await
            .expect("finish");
        claims.oidc_sid = sid.map(str::to_owned);
        self.clock.advance_secs(1);
        claims
    }

    async fn complete(
        &self,
        session: &AuthSession,
        claims: &OAuthClaims,
    ) -> Result<(), &'static str> {
        let user = common::test_user("u1", "alice");
        match self
            .authn
            .complete_oauth_login(&user, claims, session)
            .await
        {
            Ok(()) => Ok(()),
            Err(AuthnError::NoFlow) => Err("no flow"),
            Err(other) => panic!("{other:?}"),
        }
    }

    /// The provider's logout token naming `sub`, `sid` or both.
    async fn logout(&self, sub: Option<&str>, sid: Option<&str>) {
        let logout_token = self.provider.mock_logout_token(sub, sid);
        let answer = BackChannelLogoutHandler::handle_backchannel_logout(
            State(self.logout.clone()),
            Form(LogoutParams { logout_token }),
        )
        .await
        .into_response();
        assert_eq!(answer.status(), 200);
        self.clock.advance_secs(1);
    }

    async fn sessions(&self) -> usize {
        let user = common::uid("u1");
        self.registry.held_sessions(&user).await.unwrap().len()
    }
}

/// Every way a logout token can name the login: by its `sid`, by the subject
/// alone, and by both where the login's ID token carried no `sid`.
#[tokio::test]
async fn a_logout_between_finish_and_complete_refuses_the_login() {
    for (login, sub, sid) in [
        (Some("s1"), None, Some("s1")),
        (Some("s1"), Some(SUBJECT), Some("s1")),
        (Some("s1"), Some(SUBJECT), None),
        (None, Some(SUBJECT), None),
        (None, Some(SUBJECT), Some("s1")),
    ] {
        let w = world();
        let session = test_session();
        let claims = w.finish(&session, login).await;
        w.logout(sub, sid).await;
        let what = format!("login {login:?}, logout sub {sub:?} sid {sid:?}");
        assert_eq!(
            w.complete(&session, &claims).await,
            Err("no flow"),
            "{what}: the session the claims vouch for has ended"
        );
        assert!(!session.is_authenticated().await, "{what}");
        assert_eq!(w.sessions().await, 0, "{what}: nothing is registered");
    }
}

/// A logout of another subject, or of another session of the same one, does
/// not touch the login.
#[tokio::test]
async fn a_logout_of_something_else_leaves_the_login() {
    for (login, sub, sid) in [
        (Some("s1"), None, Some("s2")),
        (Some("s1"), Some(SUBJECT), Some("s2")),
        (Some("s1"), Some("idp-bob"), None),
        (None, Some("idp-bob"), Some("s1")),
    ] {
        let w = world();
        let session = test_session();
        let claims = w.finish(&session, login).await;
        w.logout(sub, sid).await;
        assert_eq!(
            w.complete(&session, &claims).await,
            Ok(()),
            "login {login:?}, logout sub {sub:?} sid {sid:?}"
        );
        assert_eq!(w.sessions().await, 1);
    }
}

/// A logout refuses only the logins it interrupted: the user signs in again
/// afterwards, under the same `sid` where the provider keeps it.
#[tokio::test]
async fn a_login_begun_after_the_logout_completes() {
    let w = world();
    let first = test_session();
    let claims = w.finish(&first, Some("s1")).await;
    w.logout(Some(SUBJECT), Some("s1")).await;
    w.logout(Some(SUBJECT), None).await;
    assert_eq!(w.complete(&first, &claims).await, Err("no flow"));

    let second = test_session();
    let claims = w.finish(&second, Some("s1")).await;
    assert_eq!(w.complete(&second, &claims).await, Ok(()));
    assert_eq!(w.sessions().await, 1);
}

/// The logout is noted while a second login under the same `sid` completes,
/// and looks for its session once that login has taken the `sid` over from
/// the first. Both are logins of the session the provider ended: the second
/// is refused, and the first is not put back into service.
#[tokio::test]
async fn a_login_refused_for_a_logout_does_not_restore_the_one_it_displaced() {
    let w = world();
    let first = test_session();
    let claims = w.finish(&first, Some("s1")).await;
    assert_eq!(w.complete(&first, &claims).await, Ok(()));
    assert_eq!(w.sessions().await, 1);

    let second = test_session();
    let claims = w.finish(&second, Some("s1")).await;
    let issuer = w.provider.issuer().expect("an issuer").to_string();
    w.sids
        .note_logout(&issuer, Some("s1"), Some(SUBJECT), None, w.clock.now())
        .await
        .expect("noted");
    assert_eq!(w.complete(&second, &claims).await, Err("no flow"));
    assert_eq!(w.sessions().await, 0, "the provider ended both");
}

/// The provider of a name is replaced by one of another issuer between the
/// callback and the completion. The login is on record under the issuer that
/// vouched for it, so that issuer's logout ends it, and one of the new
/// issuer for a subject or a `sid` of the same spelling does not.
#[tokio::test]
async fn a_login_whose_provider_was_replaced_is_kept_under_the_issuer_that_vouched_for_it() {
    let w = world();
    let session = test_session();
    let mut claims = w.finish(&session, Some("s1")).await;
    let issuer = w.provider.issuer().expect("an issuer").to_string();
    // The provider's ID token names it, which the verifier has checked.
    claims.additional_claims["iss"] = issuer.clone().into();
    let replacement = MockOAuthProvider::new("idp")
        .with_issuer("https://other.example.org")
        .with_clock(Arc::new(w.clock.clone()));
    w.authn
        .reload_oauth_provider_as(
            &common::provider_admin(),
            "idp",
            FederatedProvider::Custom("idp".into()),
            async { Ok::<_, std::convert::Infallible>(replacement) },
        )
        .await
        .expect("reloaded");
    assert_eq!(w.complete(&session, &claims).await, Ok(()));

    let under = |issuer: &str| w.sids.get(&(issuer.to_owned(), "s1".to_owned())).is_some();
    assert!(
        !under("https://other.example.org"),
        "the new issuer vouched for nobody"
    );
    assert!(under(&issuer), "the issuer of the claims can end the login");
    w.logout(Some(SUBJECT), Some("s1")).await;
    assert_eq!(w.sessions().await, 0, "its logout ends the session");
}

/// A provider of the application's own may spell the `iss` of its claims
/// otherwise than its issuer. A logout token is matched to the provider by
/// its issuer, so that is what the login is on record under.
#[tokio::test]
async fn a_login_is_kept_under_the_issuer_of_the_provider_that_brought_it() {
    let w = world();
    let session = test_session();
    let mut claims = w.finish(&session, Some("s1")).await;
    let issuer = w.provider.issuer().expect("an issuer").to_string();
    claims.additional_claims["iss"] = format!("{issuer}/").into();
    assert_eq!(w.complete(&session, &claims).await, Ok(()));

    w.logout(None, Some("s1")).await;
    assert_eq!(w.sessions().await, 0, "its logout ends the session");
}

/// The provider ends one session of a person who has another, and the login
/// under way in it is refused. The token sent again, or for another client,
/// still names that one session: the other stays.
#[tokio::test]
async fn a_token_repeated_after_a_refused_login_leaves_the_persons_other_session() {
    for displaces in [false, true] {
        let w = world();
        let other = test_session();
        let claims = w.finish(&other, Some("s2")).await;
        assert_eq!(w.complete(&other, &claims).await, Ok(()));
        if displaces {
            let first = test_session();
            let claims = w.finish(&first, Some("s1")).await;
            assert_eq!(w.complete(&first, &claims).await, Ok(()));
        }

        let second = test_session();
        let claims = w.finish(&second, Some("s1")).await;
        w.logout(displaces.then_some(SUBJECT), Some("s1")).await;
        assert_eq!(w.complete(&second, &claims).await, Err("no flow"));

        w.logout(Some(SUBJECT), Some("s1")).await;
        assert_eq!(
            w.sessions().await,
            1,
            "the session under s2 was not logged out (displaces: {displaces})"
        );
    }
}
