//! OAuth begin/finish ceremony: CSRF guard, expiry cap, MockOAuthProvider surface.

#![cfg(all(feature = "testing", feature = "oauth"))]

use axess_clock::testing::Shift;
use axess_core::testing::fixtures as common;

use axess_core::authn::AuditContext;
use axess_core::authn::RequestAudit;
use axess_core::authn::service::OAuthCallbackRoute;
use axess_core::testing::oauth_provider::{oauth_discover_provider, oauth_setup_provider_on};
use axess_core::{
    Clock,
    authn::service::AuthnService,
    testing::{
        mock_authn::{MockFactorStore, MockIdentityStore},
        test_session,
    },
};
use axess_factors::oauth::{OAuthLoginOptions, OAuthProviderConfig};
use axess_testing::oauth_wiremock::{oauth_generate_rsa_keypair, oauth_mount_oidc_endpoints};
use common::test_tenant;
use wiremock::MockServer;

// ── CSRF / expiry tests (need real HTTP for discovery) ─────────────────────

/// OAuth flow with CSRF mismatch should fail.
#[tokio::test]
async fn oauth_csrf_mismatch_rejected() {
    axess_core::tls::install_default_provider().expect("the default provider is in force");
    let clock = common::test_clock();
    let server = MockServer::start().await;
    let (_, jwk, _) = oauth_generate_rsa_keypair();
    oauth_mount_oidc_endpoints(&server, &jwk).await;
    let provider: OAuthProviderConfig =
        oauth_setup_provider_on(&server.uri(), std::sync::Arc::new(clock.clone())).await;

    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    let authn = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .with_oauth_provider(provider)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    let session = test_session();
    authn
        .begin_oauth_login("test", &OAuthLoginOptions::default(), &session)
        .await
        .unwrap();

    let result = authn
        .finish_oauth_login(
            OAuthCallbackRoute::global("test"),
            "fake-code",
            "wrong-state",
            None,
            &session,
        )
        .await;
    assert!(matches!(
        result.unwrap_err(),
        axess_factors::oauth::OAuthError::CsrfMismatch
    ));
}

/// OAuth flow with expired ceremony should fail.
#[tokio::test]
async fn oauth_expired_ceremony_rejected() {
    axess_core::tls::install_default_provider().expect("the default provider is in force");
    let clock = common::test_clock();
    let server = MockServer::start().await;
    let (_, jwk, _) = oauth_generate_rsa_keypair();
    oauth_mount_oidc_endpoints(&server, &jwk).await;
    let provider = oauth_setup_provider_on(&server.uri(), std::sync::Arc::new(clock.clone())).await;

    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    let authn = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .with_oauth_provider(provider)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    let session = test_session();
    authn
        .begin_oauth_login("test", &OAuthLoginOptions::default(), &session)
        .await
        .unwrap();

    let stored_state = session
        .get_custom("axess.oauth.csrf_state")
        .await
        .and_then(|v| v.as_str().map(|s| s.to_string()))
        .unwrap();

    // Advance past 10-minute timeout.
    clock.advance_secs(601);

    let result = authn
        .finish_oauth_login(
            OAuthCallbackRoute::global("test"),
            "fake-code",
            &stored_state,
            None,
            &session,
        )
        .await;
    assert!(matches!(
        result.unwrap_err(),
        axess_factors::oauth::OAuthError::Expired
    ));
}

/// A ceremony whose recorded start lies in the future cannot be told from
/// one that never started: it is expired, not live for as long as the
/// clock needs to catch up.
#[tokio::test]
async fn oauth_ceremony_started_in_the_future_is_expired() {
    axess_core::tls::install_default_provider().expect("the default provider is in force");
    let clock = common::test_clock();
    let server = MockServer::start().await;
    let (_, jwk, _) = oauth_generate_rsa_keypair();
    oauth_mount_oidc_endpoints(&server, &jwk).await;
    let provider = oauth_setup_provider_on(&server.uri(), std::sync::Arc::new(clock.clone())).await;

    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    let authn = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .with_oauth_provider(provider)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    let session = test_session();
    authn
        .begin_oauth_login("test", &OAuthLoginOptions::default(), &session)
        .await
        .unwrap();
    let stored_state = session
        .get_custom("axess.oauth.csrf_state")
        .await
        .and_then(|v| v.as_str().map(|s| s.to_string()))
        .unwrap();
    let later = clock.now().plus(axess_clock::SignedDuration::hours(1));
    assert!(
        session
            .set_custom(
                "axess.oauth.started",
                serde_json::Value::String(later.to_rfc3339_numeric_offset()),
            )
            .await
    );

    let result = authn
        .finish_oauth_login(
            OAuthCallbackRoute::global("test"),
            "fake-code",
            &stored_state,
            None,
            &session,
        )
        .await;
    assert!(
        matches!(result, Err(axess_factors::oauth::OAuthError::Expired)),
        "{result:?}"
    );
}

/// When an operator configures `ceremony_timeout` higher than
/// the RFC 6749 §4.1.2 RECOMMENDED 600 s authorisation-code lifetime,
/// the effective expiry MUST still be capped at 600 s. Without this
/// cap the auth-code lifetime inherits the operator's wider window:
/// the exact thing the spec is trying to prevent.
#[tokio::test]
async fn oauth_ceremony_capped_at_rfc_600s_even_when_provider_overrides() {
    axess_core::tls::install_default_provider().expect("the default provider is in force");
    let clock = common::test_clock();
    let server = MockServer::start().await;
    let (_, jwk, _) = oauth_generate_rsa_keypair();
    oauth_mount_oidc_endpoints(&server, &jwk).await;
    // Provider advertises a 30-min ceremony_timeout. The AS would happily
    // honour it; the axess-side cap clamps the *axess* expiry check at 600 s.
    let provider = oauth_discover_provider(&server.uri())
        .await
        .with_clock(std::sync::Arc::new(clock.clone()))
        .with_ceremony_timeout(std::time::Duration::from_secs(1800))
        .build()
        .expect("build");

    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    let authn = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .with_oauth_provider(provider)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    let session = test_session();
    authn
        .begin_oauth_login("test", &OAuthLoginOptions::default(), &session)
        .await
        .unwrap();

    let stored_state = session
        .get_custom("axess.oauth.csrf_state")
        .await
        .and_then(|v| v.as_str().map(|s| s.to_string()))
        .unwrap();

    // 10 minutes + 1 s. The provider's advertised ceremony_timeout is
    // 30 min, so without the cap the ceremony would still be live.
    clock.advance_secs(601);

    let result = authn
        .finish_oauth_login(
            OAuthCallbackRoute::global("test"),
            "fake-code",
            &stored_state,
            None,
            &session,
        )
        .await;
    match result {
        Err(axess_factors::oauth::OAuthError::Expired) => {}
        other => panic!(
            "ceremony with 30-min provider override should still expire at 600 s, got {other:?}"
        ),
    }
}

/// Unknown provider should fail.
#[tokio::test]
async fn oauth_unknown_provider_rejected() {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    let authn = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    let session = test_session();
    let result = authn
        .begin_oauth_login("nonexistent", &OAuthLoginOptions::default(), &session)
        .await;
    assert!(matches!(
        result.unwrap_err(),
        axess_factors::oauth::OAuthError::UnknownProvider(_)
    ));
}

// ── MockOAuthProvider tests ──────────────────────────────────────────────────

/// MockOAuthProvider returns configured user claims via exchange_code.
#[tokio::test]
async fn mock_oauth_provider_returns_configured_user() {
    use axess_factors::oauth::MockOAuthProvider;
    let clock = common::test_clock();

    let mock = MockOAuthProvider::new("mock-idp")
        .with_clock(std::sync::Arc::new(clock.clone()))
        .with_user(
            "user-42",
            "bob@example.com",
            vec!["engineers", "admins"],
            vec!["viewer"],
        );

    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    let authn = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .with_oauth_provider(mock)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    let claims = authn
        .oauth_global()
        .refresh_oauth_token("mock-idp", "any-refresh-token", "user-42", None, None)
        .await
        .expect("mock refresh should succeed")
        .id_token_claims
        .expect("the mock sends an ID token");

    assert_eq!(claims.subject, "user-42");
    assert_eq!(claims.email.as_deref(), Some("bob@example.com"));
    assert_eq!(claims.groups, vec!["engineers", "admins"]);
    assert_eq!(claims.roles, vec!["viewer"]);
    assert_eq!(claims.provider.as_ref(), "mock-idp");
    assert!(
        claims.refresh_token.is_some(),
        "mock should return a refresh token"
    );
}

/// MockOAuthProvider simulates a provider failure.
#[tokio::test]
async fn mock_oauth_provider_simulates_failure() {
    use axess_factors::oauth::MockOAuthProvider;
    let clock = common::test_clock();

    let mock = MockOAuthProvider::new("failing-idp")
        .with_clock(std::sync::Arc::new(clock.clone()))
        .with_failure("IdP is down for maintenance");

    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    let authn = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .with_oauth_provider(mock)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    let result = authn
        .oauth_global()
        .refresh_oauth_token("failing-idp", "some-token", "user-1", None, None)
        .await;
    assert!(result.is_err());

    let err = result.unwrap_err();
    match err {
        axess_factors::oauth::OAuthError::TokenExchange(msg) => {
            assert!(
                msg.contains("IdP is down for maintenance"),
                "expected maintenance message, got: {msg}"
            );
        }
        other => panic!("expected TokenExchange, got: {other:?}"),
    }
}
