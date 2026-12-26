//! A callback is one login from the request to its record: the provider that
//! verified the answer exchanges the code, and what the identity provider
//! does while the code is exchanged is about this login.

#![cfg(all(feature = "oauth", feature = "testing", feature = "memory"))]

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axess_clock::Clock as _;
use axess_clock::testing::MockClock;
use axess_core::authn::error::AuthnError;
use axess_core::authn::event::AuthFailureReason;
use axess_core::authn::factor::FederatedProvider;
use axess_core::authn::ids::TenantId;
use axess_core::authn::service::{AuthnService, OAuthCallbackRoute, RequestAuthnService};
use axess_core::authn::{AuditContext, RequestAudit};
use axess_core::federation::oauth_tenant::{
    IssuerFuture, IssuerProviders, ProviderWithKindFuture, TenantOAuthProviders,
};
use axess_core::federation::sid_store::SidStore;
use axess_core::session::extractor::AuthSession;
use axess_core::session::store::MemorySessionRegistry;
use axess_core::testing::fixtures as common;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_core::testing::test_session;
use axess_factors::oauth::{
    AuthUrlResult, DpopSigner, JarmResponse, MockOAuthProvider, OAuthClaims, OAuthError,
    OAuthLoginOptions, OAuthProvider, RefreshOutcome, UserInfoClaims, keys,
};

const ISSUER: &str = "https://idp.example";

type Answer<'a, T> = Pin<Box<dyn Future<Output = Result<T, OAuthError>> + Send + 'a>>;
type Interruption = Pin<Box<dyn Future<Output = ()> + Send>>;

/// The mock provider, which also reads an authorization response JWT and lets
/// something happen while it exchanges a code.
#[derive(Clone)]
struct Idp {
    inner: Arc<MockOAuthProvider>,
    during: Arc<Mutex<Option<Interruption>>>,
}

impl Idp {
    fn new(clock: &MockClock) -> Self {
        let inner = MockOAuthProvider::new("idp")
            .with_clock(Arc::new(clock.clone()))
            .with_issuer(ISSUER)
            .with_user("idp-alice", "alice@example.org", vec![], vec![]);
        Self {
            inner: Arc::new(inner),
            during: Arc::default(),
        }
    }
}

impl OAuthProvider for Idp {
    fn name(&self) -> &Arc<str> {
        self.inner.name()
    }
    fn issuer(&self) -> Option<&str> {
        self.inner.issuer()
    }
    fn client_id(&self) -> Option<&str> {
        self.inner.client_id()
    }
    fn scopes(&self) -> &[String] {
        self.inner.scopes()
    }
    fn ceremony_timeout(&self) -> Duration {
        self.inner.ceremony_timeout()
    }
    fn binds_to_dpop(&self) -> bool {
        false
    }
    fn build_auth_url(
        &self,
        options: &OAuthLoginOptions,
        rng: &dyn axess_rng::SecureRng,
    ) -> Result<AuthUrlResult, OAuthError> {
        self.inner.build_auth_url(options, rng)
    }
    /// The answer of the identity provider for the `state` that is given.
    fn verify_authorization_response_jwt(&self, state: &str) -> Result<JarmResponse, OAuthError> {
        Ok(JarmResponse {
            iss: ISSUER.into(),
            code: Some("code".into()),
            state: Some(state.into()),
            error: None,
        })
    }
    fn refresh_token_unchecked<'a>(
        &'a self,
        token: &'a str,
        nonce: Option<&'a str>,
        dpop: Option<DpopSigner<'a>>,
    ) -> Answer<'a, RefreshOutcome> {
        self.inner.refresh_token_unchecked(token, nonce, dpop)
    }
    fn fetch_userinfo_unchecked<'a>(
        &'a self,
        token: &'a str,
        dpop: Option<DpopSigner<'a>>,
    ) -> Answer<'a, UserInfoClaims> {
        self.inner.fetch_userinfo_unchecked(token, dpop)
    }
    fn exchange_code<'a>(
        &'a self,
        code: &'a str,
        verifier: String,
        nonce: String,
        dpop: Option<DpopSigner<'a>>,
    ) -> Answer<'a, OAuthClaims> {
        let during = self.during.lock().unwrap().take();
        Box::pin(async move {
            if let Some(during) = during {
                during.await;
            }
            self.inner.exchange_code(code, verifier, nonce, dpop).await
        })
    }
}

/// The provider `idp` of every tenant while it is there, and how often it was
/// asked for.
struct Tenants(Idp, Arc<AtomicUsize>, Arc<AtomicBool>);

impl TenantOAuthProviders for Tenants {
    fn built_providers(&self) -> Vec<Arc<dyn OAuthProvider>> {
        vec![Arc::new(self.0.clone())]
    }
    fn provider_with_kind<'a>(
        &'a self,
        _: &'a TenantId,
        name: &'a str,
    ) -> ProviderWithKindFuture<'a> {
        self.1.fetch_add(1, Ordering::SeqCst);
        if !self.2.load(Ordering::SeqCst) {
            return Box::pin(async { Ok(None) });
        }
        let provider: Arc<dyn OAuthProvider> = Arc::new(self.0.clone());
        let kind = FederatedProvider::Custom(name.into());
        Box::pin(async move { Ok(Some((provider, kind))) })
    }
    fn providers_for_issuer<'a>(&'a self, _: &'a str) -> IssuerFuture<'a> {
        Box::pin(async { Ok(IssuerProviders::default()) })
    }
}

type Service = AuthnService<MockIdentityStore, MockFactorStore>;

fn for_request(service: Service) -> RequestAuthnService<MockIdentityStore, MockFactorStore> {
    service.with_audit_context(RequestAudit::for_test(AuditContext::default()))
}

/// A login of a tenant's provider, begun on a session, whose provider is
/// there for as long as `there` says.
async fn begun(asked: &Arc<AtomicUsize>, there: &Arc<AtomicBool>) -> Begun {
    let clock = common::test_clock();
    let tenant = common::test_tenant().id;
    let identity = MockIdentityStore::new().with_clock(clock.clone());
    let idp = Idp::new(&clock);
    let tenants = Tenants(idp, asked.clone(), there.clone());
    let service = AuthnService::builder(identity.clone(), MockFactorStore::new())
        .with_clock(clock)
        .with_tenant_oauth_providers(Arc::new(tenants))
        .build();
    let (service, session) = (for_request(service), test_session());
    service
        .begin_oauth_login_with_tenant_provider(
            "idp",
            &OAuthLoginOptions::default(),
            &tenant,
            &session,
        )
        .await
        .expect("begins");
    let state = session.get_custom(keys::CSRF_STATE).await.expect("state");
    Begun {
        service,
        identity,
        session,
        tenant,
        state: state.as_str().expect("text").to_owned(),
    }
}

struct Begun {
    service: RequestAuthnService<MockIdentityStore, MockFactorStore>,
    identity: MockIdentityStore,
    session: AuthSession,
    tenant: TenantId,
    state: String,
}

impl Begun {
    async fn answered(&self, response: &str) -> Result<OAuthClaims, OAuthError> {
        let route = OAuthCallbackRoute::of_tenant(&self.tenant, "idp");
        self.service
            .finish_oauth_login_jarm(route, response, &self.session)
            .await
    }
}

/// A tenant's provider that answers by JARM is the tenant's to verify and to
/// exchange with, and both are one provider: it is resolved once, so a change
/// of the configuration does not come between the answer and the exchange.
#[tokio::test]
async fn the_tenants_provider_that_verified_a_jarm_answer_exchanges_its_code() {
    let (asked, there) = (Arc::default(), Arc::new(AtomicBool::new(true)));
    let login = begun(&asked, &there).await;
    let before = asked.load(Ordering::SeqCst);

    let claims = login
        .answered(&login.state)
        .await
        .expect("the tenant's provider answers");

    assert_eq!(claims.subject, "idp-alice");
    assert_eq!(asked.load(Ordering::SeqCst) - before, 1, "resolved once");
}

/// Until its signature is verified, a signed answer is a request anyone can
/// have the browser send. One that arrives while the provider cannot be
/// reached is refused and recorded, and the login goes on: the provider's own
/// answer finishes it once the provider is back.
#[tokio::test]
async fn an_answer_met_without_its_provider_does_not_end_the_login() {
    let (asked, there) = (Arc::default(), Arc::new(AtomicBool::new(true)));
    let login = begun(&asked, &there).await;

    there.store(false, Ordering::SeqCst);
    login
        .answered("anything")
        .await
        .expect_err("nothing verifies it");
    let rows = login.identity.events();
    let unavailable = Some(AuthFailureReason::ProviderUnavailable);
    let refused = rows.iter().filter(|row| row.error == unavailable).count();
    assert_eq!(refused, 1, "{rows:?}");

    there.store(true, Ordering::SeqCst);
    let claims = login.answered(&login.state).await.expect("the login's own");
    assert_eq!(claims.subject, "idp-alice");
}

/// The login is as old as its callback, not as the answer to its exchange: a
/// logout the identity provider sends while the code is exchanged ends it.
#[tokio::test]
async fn a_logout_during_the_exchange_refuses_the_login() {
    let clock = common::test_clock();
    let user = common::test_user("u1", "alice");
    let idp = Idp::new(&clock);
    let registry = MemorySessionRegistry::new().with_clock(Arc::new(clock.clone()));
    let service = AuthnService::builder(
        MockIdentityStore::new()
            .with_clock(clock.clone())
            .with_tenant(common::test_tenant())
            .with_user(user.clone()),
        MockFactorStore::new(),
    )
    .with_clock(clock.clone())
    .with_registry(registry)
    .with_oauth_provider(idp.clone())
    .build();
    let (sids, slow) = (service.sid_map(), clock.clone());
    *idp.during.lock().unwrap() = Some(Box::pin(async move {
        slow.advance_secs(1);
        SidStore::note_logout(&sids, ISSUER, None, Some("idp-alice"), None, slow.now())
            .await
            .expect("noted");
        slow.advance_secs(1);
    }));
    let (service, session) = (for_request(service), test_session());
    service
        .begin_oauth_login("idp", &OAuthLoginOptions::default(), &session)
        .await
        .expect("begins");
    let state = session.get_custom(keys::CSRF_STATE).await.expect("state");
    let route = OAuthCallbackRoute::global("idp");
    let claims = service
        .finish_oauth_login(route, "code", state.as_str().unwrap(), None, &session)
        .await
        .expect("the code is exchanged");

    let completed = service.complete_oauth_login(&user, &claims, &session).await;

    assert!(
        matches!(completed, Err(AuthnError::NoFlow)),
        "{completed:?}"
    );
    assert!(!session.is_authenticated().await);
}
