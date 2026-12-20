//! A JWKS refresh pass, the body of every tick of the background loop, reads
//! the live provider registry: after a reload a pass fetches the new key set
//! URL and not the old one, and a provider removed before a pass is not
//! polled. The loop asks for the registry's providers anew at every pass
//! (its unit tests show that under paused time); its interval has a floor of
//! a minute, so these tests run the pass itself, `refresh_all_jwks`.
//!
//! Every IdP is a wiremock server on localhost.
//!
//! Run with: `cargo test -p axess-core --features testing,oauth,jwt-aws-lc --test jwks_refresh_live`

#![cfg(all(feature = "testing", feature = "oauth"))]

use axess_core::testing::fixtures as common;

use axess_clock::testing::MockClock;
use axess_core::authn::AuditContext;
use axess_core::authn::RequestAudit;
use axess_core::authn::factor::FederatedProvider;
use axess_core::authn::service::AuthnService;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_factors::oauth::{OAuthError, OAuthProviderBuilder, OAuthProviderConfig};
use axess_testing::oauth_wiremock::{oauth_generate_rsa_keypair, oauth_mount_oidc_endpoints};
use common::{provider_admin, test_tenant, test_user};
use wiremock::MockServer;

const REDIRECT: &str = "http://localhost:3000/callback";

async fn idp(keys: &serde_json::Value) -> MockServer {
    let server = MockServer::start().await;
    oauth_mount_oidc_endpoints(&server, keys).await;
    server
}

async fn candidate(
    clock: &MockClock,
    name: &str,
    uri: &str,
) -> Result<OAuthProviderConfig, OAuthError> {
    axess_core::tls::install_default_provider().expect("the default provider is in force");
    OAuthProviderConfig::discover_screened(
        name,
        uri,
        "client",
        "secret",
        REDIRECT,
        axess_factors::egress::EgressPolicy::screened_allowing_loopback_http(),
    )
    .await
    .map(|b| b.with_clock(std::sync::Arc::new(clock.clone())))
    .and_then(OAuthProviderBuilder::build)
}

async fn key_set_fetches(server: &MockServer) -> usize {
    server
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .filter(|r| r.url.path() == "/jwks")
        .count()
}

fn service(
    clock: &MockClock,
    providers: Vec<OAuthProviderConfig>,
) -> AuthnService<MockIdentityStore, MockFactorStore> {
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "alice"));
    let mut builder =
        AuthnService::builder(identity, MockFactorStore::new()).with_clock(clock.clone());
    for provider in providers {
        builder = builder.with_oauth_provider(provider);
    }
    builder.build()
}

#[tokio::test]
async fn after_a_reload_a_pass_fetches_the_new_key_set_and_not_the_old_one() {
    let clock = common::test_clock();
    let (_, jwks, _) = oauth_generate_rsa_keypair();
    let old = idp(&jwks).await;
    let new = idp(&jwks).await;
    let service = service(
        &clock,
        vec![candidate(&clock, "sso", &old.uri()).await.unwrap()],
    );

    service
        .with_audit_context(RequestAudit::for_test(AuditContext::default()))
        .reload_oauth_provider_as(
            &provider_admin(),
            "sso",
            FederatedProvider::Custom("sso".into()),
            candidate(&clock, "sso", &new.uri()),
        )
        .await
        .expect("a reachable provider is accepted");
    let old_before = key_set_fetches(&old).await;

    assert!(service.refresh_all_jwks().await.is_empty());
    assert!(
        key_set_fetches(&new).await > 0,
        "the pass fetches the reloaded provider's key set"
    );
    // Further passes keep going to the new URL only.
    assert!(service.refresh_all_jwks().await.is_empty());
    assert!(service.refresh_all_jwks().await.is_empty());
    assert_eq!(
        key_set_fetches(&old).await,
        old_before,
        "the replaced provider's key set is no longer polled"
    );
}

/// A key set fetch is debounced for 60 s after the last one, so a provider a
/// pass already polled is not fetched again within a test's window whether or
/// not the registry still holds it. The removal is therefore made before the
/// first pass: a pass over a snapshot taken at build would fetch it (nothing
/// has fetched it yet), a pass over the live registry does not.
#[tokio::test]
async fn a_provider_removed_before_a_pass_is_not_polled_by_it() {
    let clock = common::test_clock();
    let (_, jwks, _) = oauth_generate_rsa_keypair();
    let kept = idp(&jwks).await;
    let gone = idp(&jwks).await;
    let kept_config = candidate(&clock, "kept", &kept.uri()).await.unwrap();
    let gone_config = candidate(&clock, "gone", &gone.uri()).await.unwrap();
    let service = service(&clock, vec![kept_config, gone_config]);

    service
        .with_audit_context(RequestAudit::for_test(AuditContext::default()))
        .remove_oauth_provider_as(&provider_admin(), "gone")
        .await
        .unwrap();
    let gone_baseline = key_set_fetches(&gone).await;
    let kept_baseline = key_set_fetches(&kept).await;

    assert!(service.refresh_all_jwks().await.is_empty());
    assert!(
        key_set_fetches(&kept).await > kept_baseline,
        "the pass polls the provider that stayed"
    );
    assert_eq!(
        key_set_fetches(&gone).await,
        gone_baseline,
        "a removed provider is not polled by the pass"
    );
}
