//! The DPoP key a login makes, and the one a caller asks the service for, is
//! on the curve of the algorithm the provider signs its proofs with.
//!
//! Run with: `cargo test -p axess-core --features testing,oauth,jwt-aws-lc --test oauth_dpop_key_curve`

#![cfg(all(feature = "testing", feature = "oauth"))]

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use axess_clock::testing::MockClock;
use axess_core::authn::service::AuthnService;
use axess_core::authn::{AuditContext, RequestAudit};
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_core::testing::test_session;
use axess_factors::oauth::{
    AuthUrlResult, DpopAlgorithm, DpopKey, DpopSigner, OAuthClaims, OAuthError, OAuthLoginOptions,
    OAuthProvider, RefreshOutcome, UserInfoClaims,
};
use base64::Engine as _;

type Pending<'a, T> = Pin<Box<dyn Future<Output = Result<T, OAuthError>> + Send + 'a>>;

/// A provider that binds its tokens to a DPoP key signing with `algorithm`,
/// and does nothing past the authorization URL.
struct Binding {
    name: Arc<str>,
    algorithm: DpopAlgorithm,
}

impl OAuthProvider for Binding {
    fn name(&self) -> &Arc<str> {
        &self.name
    }
    fn issuer(&self) -> Option<&str> {
        Some("https://idp.example.org")
    }
    fn scopes(&self) -> &[String] {
        &[]
    }
    fn ceremony_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(600)
    }
    fn binds_to_dpop(&self) -> bool {
        true
    }
    fn dpop_algorithm(&self) -> DpopAlgorithm {
        self.algorithm
    }
    fn build_auth_url(
        &self,
        _: &OAuthLoginOptions,
        _: &dyn axess_rng::SecureRng,
    ) -> Result<AuthUrlResult, OAuthError> {
        Ok(AuthUrlResult {
            url: url::Url::parse("https://idp.example.org/authorize").expect("a URL"),
            csrf_state: "state".to_string(),
            nonce: "nonce".to_string(),
            pkce_verifier: "v".repeat(43),
        })
    }
    fn refresh_token_unchecked<'a>(
        &'a self,
        _: &'a str,
        _: Option<&'a str>,
        _: Option<DpopSigner<'a>>,
    ) -> Pending<'a, RefreshOutcome> {
        Box::pin(async { Err(OAuthError::Config("begins logins only".into())) })
    }
    fn exchange_code<'a>(
        &'a self,
        _: &'a str,
        _: String,
        _: String,
        _: Option<DpopSigner<'a>>,
    ) -> Pending<'a, OAuthClaims> {
        Box::pin(async { Err(OAuthError::Config("begins logins only".into())) })
    }
    fn fetch_userinfo_unchecked<'a>(
        &'a self,
        _: &'a str,
        _: Option<DpopSigner<'a>>,
    ) -> Pending<'a, UserInfoClaims> {
        Box::pin(async { Err(OAuthError::Config("begins logins only".into())) })
    }
}

type Svc = axess_core::authn::service::RequestAuthnService<MockIdentityStore, MockFactorStore>;

fn service(algorithm: DpopAlgorithm, clock: &MockClock) -> Svc {
    AuthnService::builder(
        MockIdentityStore::new().with_clock(clock.clone()),
        MockFactorStore::new(),
    )
    .with_clock(clock.clone())
    .with_oauth_provider(Binding {
        name: Arc::from("idp"),
        algorithm,
    })
    .build()
    .with_audit_context(RequestAudit::for_test(AuditContext::default()))
}

#[tokio::test]
async fn a_login_makes_its_dpop_key_on_the_curve_its_provider_signs_with() {
    let clock = MockClock::at_reference();
    for algorithm in [DpopAlgorithm::Es384, DpopAlgorithm::Es256] {
        let svc = service(algorithm, &clock);
        let session = test_session();
        svc.begin_oauth_login("idp", &OAuthLoginOptions::default(), &session)
            .await
            .expect("begins");
        let stashed = session
            .get_custom("axess.oauth.dpop_key")
            .await
            .and_then(|v| v.as_str().map(str::to_owned))
            .expect("the ceremony holds a key");
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(stashed)
            .expect("base64url");
        let key = DpopKey::from_bytes(&bytes).expect("a tagged key");
        assert_eq!(key.algorithm(), algorithm);
    }
}

#[tokio::test]
async fn a_key_asked_for_is_on_the_curve_its_provider_signs_with() {
    let clock = MockClock::at_reference();
    for algorithm in [DpopAlgorithm::Es384, DpopAlgorithm::Es256] {
        let svc = service(algorithm, &clock);
        let key = svc
            .oauth_global()
            .new_dpop_key("idp")
            .await
            .expect("a key for a registered provider");
        assert_eq!(key.algorithm(), algorithm);
    }
    let err = service(DpopAlgorithm::Es384, &clock)
        .oauth_global()
        .new_dpop_key("unknown")
        .await
        .expect_err("no provider of the name");
    assert!(matches!(err, OAuthError::UnknownProvider(_)), "{err:?}");
}
