//! OAuth refresh_token + userinfo surface, including audit-event tagging.

#![cfg(all(feature = "oauth", feature = "testing"))]

use axess_core::testing::fixtures as common;

use axess_core::authn::AuditContext;
use axess_core::authn::RequestAudit;
use axess_core::authn::event::AuthFailureReason;
use axess_core::{
    authn::service::AuthnService,
    testing::mock_authn::{MockFactorStore, MockIdentityStore},
};
use common::test_tenant;

/// OAuth refresh roundtrip: refresh_oauth_token returns updated claims.
#[tokio::test]
async fn oauth_refresh_roundtrip() {
    let clock = common::test_clock();
    use axess_factors::oauth::MockOAuthProvider;

    let mock = MockOAuthProvider::new("refresh-idp")
        .with_clock(std::sync::Arc::new(clock.clone()))
        .with_user(
            "user-99",
            "carol@example.com",
            vec!["team-a"],
            vec!["editor"],
        );

    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    let authn = AuthnService::builder(identity.clone(), MockFactorStore::new())
        .with_clock(clock.clone())
        .with_oauth_provider(mock)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    let claims = authn
        .oauth_global()
        .refresh_oauth_token("refresh-idp", "stored-refresh-token", "user-99", None, None)
        .await
        .expect("refresh should succeed");
    let claims = claims.id_token_claims.expect("the mock sends an ID token");

    assert_eq!(claims.subject, "user-99");
    assert_eq!(claims.email.as_deref(), Some("carol@example.com"));
    assert_eq!(claims.groups, vec!["team-a"]);
    assert_eq!(claims.roles, vec!["editor"]);
    assert_eq!(claims.provider.as_ref(), "refresh-idp");

    let events = identity.events();
    assert!(!events.is_empty(), "expected at least one audit event");
}

/// Refresh with empty token returns NoRefreshToken error and records a
/// `token_refresh_no_token` Failure audit event.
#[tokio::test]
async fn oauth_refresh_empty_token_rejected() {
    let clock = common::test_clock();
    use axess_core::authn::event::AuthEventStatus;
    use axess_factors::oauth::MockOAuthProvider;

    let mock = MockOAuthProvider::new("test-idp2")
        .with_clock(std::sync::Arc::new(clock.clone()))
        .with_user("user-1", "a@b.com", vec![], vec![]);

    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    let authn = AuthnService::builder(identity.clone(), MockFactorStore::new())
        .with_clock(clock.clone())
        .with_oauth_provider(mock)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    let result = authn
        .oauth_global()
        .refresh_oauth_token("test-idp2", "", "user-1", None, None)
        .await;
    assert!(matches!(
        result.unwrap_err(),
        axess_factors::oauth::OAuthError::NoRefreshToken
    ));

    let events = identity.events();
    assert!(
        events
            .iter()
            .any(|e| matches!(e.event_status, AuthEventStatus::Failure)
                && e.error == Some(AuthFailureReason::TokenRefreshNoToken)),
        "expected a Failure event tagged token_refresh_no_token, got {events:?}"
    );
}

/// Refresh against unknown provider returns UnknownProvider error and
/// records a `token_refresh_unknown_provider` Failure audit event.
#[tokio::test]
async fn oauth_refresh_unknown_provider_rejected() {
    let clock = common::test_clock();
    use axess_core::authn::event::AuthEventStatus;

    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    let authn = AuthnService::builder(identity.clone(), MockFactorStore::new())
        .with_clock(clock.clone())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    let result = authn
        .oauth_global()
        .refresh_oauth_token("nonexistent", "some-token", "user-1", None, None)
        .await;
    assert!(matches!(
        result.unwrap_err(),
        axess_factors::oauth::OAuthError::UnknownProvider(_)
    ));

    let events = identity.events();
    assert!(
        events
            .iter()
            .any(|e| matches!(e.event_status, AuthEventStatus::Failure)
                && e.error == Some(AuthFailureReason::TokenRefreshUnknownProvider)),
        "expected a Failure event tagged token_refresh_unknown_provider, got {events:?}"
    );
}

/// fetch_userinfo with empty access token returns NoAccessToken error.
#[tokio::test]
async fn oauth_userinfo_empty_token_rejected() {
    let clock = common::test_clock();
    use axess_factors::oauth::MockOAuthProvider;

    let mock = MockOAuthProvider::new("ui-idp")
        .with_clock(std::sync::Arc::new(clock.clone()))
        .with_user("u1", "x@y.com", vec![], vec![]);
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
        .fetch_userinfo("ui-idp", "", "u1", None)
        .await;
    assert!(matches!(
        result.unwrap_err(),
        axess_factors::oauth::OAuthError::NoAccessToken
    ));
}

/// fetch_userinfo with unknown provider returns UnknownProvider error.
#[tokio::test]
async fn oauth_userinfo_unknown_provider_rejected() {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    let authn = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    let result = authn
        .oauth_global()
        .fetch_userinfo("nope", "some-token", "u1", None)
        .await;
    assert!(matches!(
        result.unwrap_err(),
        axess_factors::oauth::OAuthError::UnknownProvider(_)
    ));
}

/// A refresh response for another subject is refused (OIDC Core 12.2) and
/// audited as a provider rejection; the same response for the recorded
/// subject is accepted.
#[tokio::test]
async fn oauth_refresh_refuses_a_response_for_another_subject() {
    let clock = common::test_clock();
    use axess_core::authn::event::AuthEventStatus;
    use axess_factors::oauth::{MockOAuthProvider, OAuthError};

    let mock = MockOAuthProvider::new("sub-idp")
        .with_clock(std::sync::Arc::new(clock.clone()))
        .with_user("user-99", "c@example.com", vec![], vec![]);
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    let authn = AuthnService::builder(identity.clone(), MockFactorStore::new())
        .with_clock(clock.clone())
        .with_oauth_provider(mock)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    let err = authn
        .oauth_global()
        .refresh_oauth_token(
            "sub-idp",
            "stored-refresh-token",
            "someone-else",
            None,
            None,
        )
        .await
        .expect_err("a different subject must be refused");
    assert!(
        matches!(err, OAuthError::IdTokenValidation(_)),
        "got {err:?}"
    );
    assert!(
        identity
            .events()
            .iter()
            .any(|e| matches!(e.event_status, AuthEventStatus::Failure)
                && e.error == Some(AuthFailureReason::TokenRefreshProviderRejected)),
        "the mismatch is audited as a provider rejection"
    );

    authn
        .oauth_global()
        .refresh_oauth_token("sub-idp", "stored-refresh-token", "user-99", None, None)
        .await
        .expect("the recorded subject is accepted");
}
