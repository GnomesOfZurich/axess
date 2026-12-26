#![cfg(all(feature = "testing", feature = "oauth"))]
//! A provider without an issuer could begin a login and never finish one, so
//! the builder refuses it and names it.

use std::sync::Arc;

use axess_clock::testing::MockClock;
use axess_core::authn::service::{AuthnService, AuthnServiceBuilder};
use axess_core::testing::fixtures as common;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_factors::oauth::{
    DpopSigner, MockOAuthProvider, OAuthClaims, OAuthError, OAuthProvider, RefreshOutcome,
    UserInfoClaims,
};

type Pending<'a, T> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<T, OAuthError>> + Send + 'a>>;

/// A provider that leaves `issuer` at the trait's default.
struct Unnamed(Arc<str>);

impl OAuthProvider for Unnamed {
    fn name(&self) -> &Arc<str> {
        &self.0
    }
    fn scopes(&self) -> &[String] {
        &[]
    }
    fn ceremony_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(600)
    }
    fn binds_to_dpop(&self) -> bool {
        false
    }
    fn refresh_token_unchecked<'a>(
        &'a self,
        _: &'a str,
        _: Option<&'a str>,
        _: Option<DpopSigner<'a>>,
    ) -> Pending<'a, RefreshOutcome> {
        Box::pin(async { Err(OAuthError::Config("not asked".into())) })
    }
    fn exchange_code<'a>(
        &'a self,
        _: &'a str,
        _: String,
        _: String,
        _: Option<DpopSigner<'a>>,
    ) -> Pending<'a, OAuthClaims> {
        Box::pin(async { Err(OAuthError::Config("not asked".into())) })
    }
    fn fetch_userinfo_unchecked<'a>(
        &'a self,
        _: &'a str,
        _: Option<DpopSigner<'a>>,
    ) -> Pending<'a, UserInfoClaims> {
        Box::pin(async { Err(OAuthError::Config("not asked".into())) })
    }
}

fn builder(clock: &MockClock) -> AuthnServiceBuilder<MockIdentityStore, MockFactorStore> {
    AuthnService::builder(
        MockIdentityStore::new().with_clock(clock.clone()),
        MockFactorStore::new(),
    )
    .with_clock(clock.clone())
}

fn named(clock: &MockClock) -> MockOAuthProvider {
    MockOAuthProvider::new("named").with_clock(Arc::new(clock.clone()))
}

fn unnamed(name: &str) -> Unnamed {
    Unnamed(Arc::from(name))
}

#[test]
fn a_provider_without_an_issuer_is_refused_by_name() {
    let clock = common::test_clock();
    let refused = builder(&clock)
        .with_oauth_provider(named(&clock))
        .with_oauth_provider(unnamed("social"))
        .try_build()
        .err()
        .expect("a login through this provider could never finish")
        .to_string();
    assert!(refused.contains("\"social\""), "{refused}");
    assert!(refused.contains("OAuthProvider::issuer"), "{refused}");
}

/// The registry keeps no order, so the refusal picks by name: a start-up
/// that fails twice says the same thing twice.
#[test]
fn of_several_the_first_by_name_is_refused_and_validate_agrees() {
    let clock = common::test_clock();
    let builder = ["zeta", "alpha", "mid"]
        .into_iter()
        .fold(builder(&clock), |b, name| {
            b.with_oauth_provider(unnamed(name))
        });
    let asked = builder.validate().err().map(|e| e.to_string());
    assert!(
        asked.as_ref().is_some_and(|e| e.contains("\"alpha\"")),
        "{asked:?}"
    );
    assert_eq!(builder.try_build().err().map(|e| e.to_string()), asked);
}

#[test]
fn a_provider_with_an_issuer_is_built() {
    let clock = common::test_clock();
    let built = builder(&clock)
        .with_oauth_provider(named(&clock))
        .try_build();
    assert!(built.is_ok());
}
