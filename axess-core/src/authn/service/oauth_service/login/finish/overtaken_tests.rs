//! A callback whose session begins another login while the code is exchanged:
//! what the callback goes by is the login its `state` matched, to the end.

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::super::route::OAuthCallbackRoute;
use super::super::state::{CeremonyTenant, begun_for};
use crate::authn::error::AuthnError;
use crate::authn::event::AuditContext;
use crate::authn::service::AuthnService;
use crate::authn::{FederatedProvider, RequestAudit};
use crate::session::extractor::AuthSession;
use crate::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use crate::testing::{tenant_record_at, test_session, user_record_at};
use axess_clock::testing::MockClock;
use axess_factors::oauth::{
    DpopSigner, MockOAuthProvider, OAuthClaims, OAuthError, OAuthProvider, RefreshOutcome,
    UserInfoClaims, keys,
};

type Pending<'a, T> = Pin<Box<dyn Future<Output = Result<T, OAuthError>> + Send + 'a>>;

/// Write the ceremony of a login of `idp` begun for `tenant`, as a begin does.
async fn begin(session: &AuthSession, state: &str, tenant: Option<CeremonyTenant>) {
    let started = MockClock::reference_time().to_rfc3339_numeric_offset();
    let ceremony = [
        (keys::CSRF_STATE, state.into()),
        (keys::NONCE, "nonce".into()),
        (keys::PKCE_VERIFIER, "v".repeat(43).into()),
        (keys::PROVIDER, "idp".into()),
        (keys::PROVIDER_ISSUER, "https://idp.example".into()),
        (keys::STARTED, started.into()),
        (keys::CEREMONY_TENANT, begun_for(tenant, state)),
    ];
    for (key, value) in ceremony {
        assert!(session.set_custom(key, value).await);
    }
}

/// A provider during whose code exchange the session it holds begins another
/// login, for no tenant.
struct Overtaken {
    inner: MockOAuthProvider,
    session: Arc<Mutex<Option<AuthSession>>>,
}

impl OAuthProvider for Overtaken {
    fn name(&self) -> &Arc<str> {
        self.inner.name()
    }
    fn issuer(&self) -> Option<&str> {
        self.inner.issuer()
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
    fn refresh_token_unchecked<'a>(
        &'a self,
        token: &'a str,
        nonce: Option<&'a str>,
        dpop: Option<DpopSigner<'a>>,
    ) -> Pending<'a, RefreshOutcome> {
        self.inner.refresh_token_unchecked(token, nonce, dpop)
    }
    fn fetch_userinfo_unchecked<'a>(
        &'a self,
        token: &'a str,
        dpop: Option<DpopSigner<'a>>,
    ) -> Pending<'a, UserInfoClaims> {
        self.inner.fetch_userinfo_unchecked(token, dpop)
    }
    fn exchange_code<'a>(
        &'a self,
        code: &'a str,
        verifier: String,
        nonce: String,
        dpop: Option<DpopSigner<'a>>,
    ) -> Pending<'a, OAuthClaims> {
        let session = self.session.lock().unwrap().take();
        Box::pin(async move {
            if let Some(session) = session {
                begin(&session, "another-state", None).await;
            }
            self.inner.exchange_code(code, verifier, nonce, dpop).await
        })
    }
}

/// The login was begun for one tenant; a user of another stays out, also when
/// a login begun for no tenant took the ceremony's place meanwhile.
#[tokio::test]
async fn a_callback_keeps_the_tenant_its_login_was_begun_for() {
    let at = MockClock::reference_time();
    for overtaken in [false, true] {
        let session = test_session();
        let provider = Overtaken {
            inner: MockOAuthProvider::new("idp")
                .with_issuer("https://idp.example")
                .with_user("external-sub", "u@example.com", vec![], vec![]),
            session: Arc::new(Mutex::new(overtaken.then(|| session.clone()))),
        };
        let user = user_record_at("u2", "t2", at);
        let svc = AuthnService::builder(
            MockIdentityStore::new()
                .with_tenant(tenant_record_at("t2", at))
                .with_user(user.clone()),
            MockFactorStore::new(),
        )
        .with_clock(MockClock::at_reference())
        .with_oauth_provider_of_kind(provider, FederatedProvider::Custom("idp".into()))
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
        let bound = CeremonyTenant {
            tenant: crate::authn::ids::testing::tenant("t1"),
            provider_from_tenant: false,
        };
        begin(&session, "the-state", Some(bound)).await;

        let route = OAuthCallbackRoute::global("idp");
        let claims = svc
            .finish_oauth_login(route, "code", "the-state", None, &session)
            .await
            .expect("the callback is the login's");
        let completed = svc.complete_oauth_login(&user, &claims, &session).await;

        assert!(
            matches!(completed, Err(AuthnError::CrossTenant)),
            "overtaken {overtaken}: {completed:?}"
        );
        assert!(!session.is_authenticated().await, "overtaken {overtaken}");
    }
}
