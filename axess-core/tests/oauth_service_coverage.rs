//! Boundaries of `oauth_service`: size guards, the expiry boundary,
//! revoke, and the JWKS single-flight + min-interval debounce.

#![cfg(all(feature = "testing", feature = "oauth"))]

use axess_core::testing::fixtures as common;

use axess_core::authn::AuditContext;
use axess_core::authn::RequestAudit;
use axess_core::authn::service::OAuthCallbackRoute;
use axess_core::testing::oauth_provider::oauth_setup_provider_on;
use axess_core::{
    authn::service::AuthnService,
    testing::{
        mock_authn::{MockFactorStore, MockIdentityStore},
        test_session,
    },
};
use axess_factors::oauth::OAuthLoginOptions;
use axess_testing::oauth_wiremock::{
    oauth_discovery_document, oauth_generate_rsa_keypair, oauth_mount_oidc_endpoints,
};
use common::test_tenant;
use serde_json::json;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

/// the `MAX_OAUTH_PARAM_BYTES` guard on `finish_oauth_login`
/// must reject a `code` that is exactly **one byte over** the cap with
/// `OAuthError::InvalidParameter`. This pins both the `>` operator
/// (mutating to `==`/`>=` would rephrase the boundary) and the `||`
/// short-circuit (mutating to `&&` would let an oversized `code`
/// through when `state` is small).
#[tokio::test]
async fn finish_oauth_login_rejects_oversized_code() {
    use axess_core::validation::MAX_OAUTH_PARAM_BYTES;
    use axess_factors::oauth::MockOAuthProvider;
    let clock = common::test_clock();

    let mock = MockOAuthProvider::new("size-idp")
        .with_clock(std::sync::Arc::new(clock.clone()))
        .with_user("u", "u@e.com", vec![], vec![]);
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    let authn = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .with_oauth_provider(mock)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();

    let oversized_code = "a".repeat(MAX_OAUTH_PARAM_BYTES + 1);
    let result = authn
        .finish_oauth_login(
            OAuthCallbackRoute::global("size-idp"),
            &oversized_code,
            "any-state",
            None,
            &session,
        )
        .await;
    assert!(matches!(
        result.unwrap_err(),
        axess_factors::oauth::OAuthError::InvalidParameter
    ));
}

/// at the exact `MAX_OAUTH_PARAM_BYTES` byte length, the
/// guard MUST NOT trip; we still expect the request to fail later
/// in the function, but with `NoFlow` (no ceremony in progress)
/// rather than `InvalidParameter`. This boundary differentiates the
/// `>` operator from `>=` and `==`.
#[tokio::test]
async fn finish_oauth_login_accepts_at_boundary() {
    use axess_core::validation::MAX_OAUTH_PARAM_BYTES;
    use axess_factors::oauth::MockOAuthProvider;
    let clock = common::test_clock();

    let mock = MockOAuthProvider::new("size-idp2")
        .with_clock(std::sync::Arc::new(clock.clone()))
        .with_user("u", "u@e.com", vec![], vec![]);
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    let authn = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .with_oauth_provider(mock)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();

    let exactly_max = "a".repeat(MAX_OAUTH_PARAM_BYTES);
    let result = authn
        .finish_oauth_login(
            OAuthCallbackRoute::global("size-idp2"),
            &exactly_max,
            &exactly_max,
            None,
            &session,
        )
        .await;
    match result {
        Err(axess_factors::oauth::OAuthError::NoFlow) => {}
        Err(axess_factors::oauth::OAuthError::InvalidParameter) => panic!(
            "code/state of exactly {MAX_OAUTH_PARAM_BYTES} bytes must NOT trip the size guard"
        ),
        other => panic!("expected NoFlow at boundary, got {other:?}"),
    }
}

/// also pin the `state` side of the `||` (mutating it to
/// `&&` would let an oversized `state` through when `code` is small).
#[tokio::test]
async fn finish_oauth_login_rejects_oversized_state() {
    use axess_core::validation::MAX_OAUTH_PARAM_BYTES;
    use axess_factors::oauth::MockOAuthProvider;
    let clock = common::test_clock();

    let mock = MockOAuthProvider::new("size-idp3")
        .with_clock(std::sync::Arc::new(clock.clone()))
        .with_user("u", "u@e.com", vec![], vec![]);
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    let authn = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .with_oauth_provider(mock)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();

    let oversized_state = "s".repeat(MAX_OAUTH_PARAM_BYTES + 1);
    let result = authn
        .finish_oauth_login(
            OAuthCallbackRoute::global("size-idp3"),
            "short-code",
            &oversized_state,
            None,
            &session,
        )
        .await;
    assert!(matches!(
        result.unwrap_err(),
        axess_factors::oauth::OAuthError::InvalidParameter
    ));
}

/// The callback's provider name is held to the same cap as `code` and
/// `state`: one byte over is refused as an invalid parameter even when the
/// other parameters are small, and a name of exactly the cap passes the
/// guard and fails later, with no ceremony in progress.
#[tokio::test]
async fn finish_oauth_login_caps_the_callback_provider_name() {
    use axess_core::validation::MAX_OAUTH_PARAM_BYTES;
    use axess_factors::oauth::{MockOAuthProvider, OAuthError};
    let clock = common::test_clock();

    let mock = MockOAuthProvider::new("size-idp4")
        .with_clock(std::sync::Arc::new(clock.clone()))
        .with_user("u", "u@e.com", vec![], vec![]);
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    let authn = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .with_oauth_provider(mock)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();

    let oversized = "p".repeat(MAX_OAUTH_PARAM_BYTES + 1);
    let result = authn
        .finish_oauth_login(
            OAuthCallbackRoute::global(&oversized),
            "short-code",
            "short-state",
            None,
            &session,
        )
        .await;
    assert!(
        matches!(result, Err(OAuthError::InvalidParameter)),
        "an oversized callback provider name: {result:?}"
    );

    let exactly_max = "p".repeat(MAX_OAUTH_PARAM_BYTES);
    let result = authn
        .finish_oauth_login(
            OAuthCallbackRoute::global(&exactly_max),
            "short-code",
            "short-state",
            None,
            &session,
        )
        .await;
    assert!(
        matches!(result, Err(OAuthError::NoFlow)),
        "a callback provider name of exactly the cap passes the guard: {result:?}"
    );
}

/// The callback's `iss` is held to the same cap: one byte over is refused as
/// an invalid parameter, exactly the cap passes and fails later.
#[tokio::test]
async fn finish_oauth_login_caps_the_callback_issuer() {
    use axess_core::validation::MAX_OAUTH_PARAM_BYTES;
    use axess_factors::oauth::OAuthError;
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    let authn = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();
    let finish = async |len: usize| {
        let iss = "i".repeat(len);
        let route = OAuthCallbackRoute::global("size-idp5");
        authn
            .finish_oauth_login(route, "short-code", "short-state", Some(&iss), &session)
            .await
    };

    let over = finish(MAX_OAUTH_PARAM_BYTES + 1).await;
    assert!(
        matches!(over, Err(OAuthError::InvalidParameter)),
        "{over:?}"
    );
    let at_cap = finish(MAX_OAUTH_PARAM_BYTES).await;
    assert!(matches!(at_cap, Err(OAuthError::NoFlow)), "{at_cap:?}");
}

/// A signed response is taken up to 16 KiB and the callback's provider name up
/// to the cap of the other parameters; a byte more of either is refused as an
/// invalid parameter. What is within both fails later, with no login begun.
#[tokio::test]
async fn finish_oauth_login_jarm_caps_the_response_and_the_provider_name() {
    use axess_core::validation::MAX_OAUTH_PARAM_BYTES;
    use axess_factors::oauth::OAuthError;
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    let authn = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();
    for (response, name, refused) in [
        (16 * 1024, MAX_OAUTH_PARAM_BYTES, false),
        (16 * 1024 + 1, 1, true),
        (1, MAX_OAUTH_PARAM_BYTES + 1, true),
    ] {
        let (response, name) = ("r".repeat(response), "p".repeat(name));
        let route = OAuthCallbackRoute::global(&name);
        let res = authn
            .finish_oauth_login_jarm(route, &response, &session)
            .await;
        let case = format!("response of {}, name of {}", response.len(), name.len());
        match res {
            Err(OAuthError::InvalidParameter) => assert!(refused, "{case}"),
            Err(OAuthError::NoFlow) => assert!(!refused, "{case}"),
            other => panic!("{case}: {other:?}"),
        }
    }
}

/// `is_oauth_expired` boundary: at exactly the configured
/// `ceremony_timeout`, the ceremony is NOT yet expired. Pins the
/// `>` comparison: `>=`/`==`/`<` would all flip the verdict at the
/// boundary.
#[tokio::test]
async fn oauth_ceremony_not_expired_at_exact_boundary() {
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

    // Exactly the 10-minute RFC 6749 cap. `>` says NOT expired; `>=`/`==`
    // would say expired.
    clock.advance_secs(600);

    let result = authn
        .finish_oauth_login(
            OAuthCallbackRoute::global("test"),
            "any-code",
            &stored_state,
            None,
            &session,
        )
        .await;
    // Any non-Expired outcome (CSRF mismatch, token exchange failure, ...)
    // is acceptable; we only care that it didn't trip the expiry guard.
    if let Err(axess_factors::oauth::OAuthError::Expired) = result {
        panic!("ceremony at exactly 600s must NOT be expired (boundary check)");
    }
}

/// `revoke_oauth_token` against an unknown provider must
/// return `OAuthError::UnknownProvider`, not the trait-default
/// `Ok(())` that a `replace -> Ok(())` mutation would silently
/// install. Without this, a token revocation request to a typo'd
/// provider name silently succeeds: the operator's audit trail
/// records "revoked" for tokens still live at the IdP.
#[tokio::test]
async fn revoke_oauth_token_unknown_provider_errors() {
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
        .revoke_oauth_token("nonexistent", "some-token", Some("access_token"), None)
        .await;
    assert!(matches!(
        result.unwrap_err(),
        axess_factors::oauth::OAuthError::UnknownProvider(_)
    ));
}

/// N concurrent `refresh_jwks` calls collapse into a single outbound HTTPS
/// GET. Without the single-flight + min-interval debounce, an IdP key
/// rotation that surfaces as N simultaneous unknown-`kid` token validations
/// would fan out to N parallel JWKS fetches and trip the IdP rate-limiter.
#[tokio::test]
async fn jwks_concurrent_refreshes_coalesce_to_single_fetch() {
    axess_core::tls::install_default_provider().expect("the default provider is in force");
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let clock = common::test_clock();
    let server = MockServer::start().await;
    let issuer = server.uri();

    // Discovery is mounted normally; only fired once during setup.
    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(oauth_discovery_document(&issuer)))
        .mount(&server)
        .await;

    // JWKS endpoint counts every hit. Setup itself fires one fetch via
    // `discover()`; we measure refresh fan-out as `count_after - 1`.
    let jwks_hits = Arc::new(AtomicUsize::new(0));
    let jwks_hits_handler = Arc::clone(&jwks_hits);
    let (_, jwk, _) = oauth_generate_rsa_keypair();
    let body = json!({ "keys": [jwk] });
    Mock::given(method("GET"))
        .and(path("/jwks"))
        .respond_with(move |_: &wiremock::Request| {
            jwks_hits_handler.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(200).set_body_json(body.clone())
        })
        .mount(&server)
        .await;

    let provider = Arc::new(oauth_setup_provider_on(&server.uri(), Arc::new(clock.clone())).await);

    // Setup may fetch JWKS once or twice (OIDC discovery prefetch + the
    // explicit cache prime). Snapshot whatever it landed on as our
    // baseline; the assertion below measures the *delta* from the
    // concurrent refresh fan-out.
    let baseline = jwks_hits.load(Ordering::SeqCst);
    assert!(
        baseline >= 1,
        "setup_provider must fetch JWKS at least once (got {baseline})"
    );

    // Fan out 32 concurrent refresh calls. With coalescing, the first one
    // wins the lock, fetches once, and subsequent waiters short-circuit on
    // the freshly recorded timestamp.
    let mut joins = Vec::new();
    for _ in 0..32 {
        let p = Arc::clone(&provider);
        joins.push(tokio::spawn(async move { p.refresh_jwks().await }));
    }
    for j in joins {
        j.await.expect("task panic").expect("refresh_jwks Ok");
    }

    let after = jwks_hits.load(Ordering::SeqCst);
    let extra_fetches = after - baseline;
    assert_eq!(
        extra_fetches, 1,
        "32 concurrent refresh_jwks must coalesce into 1 outbound fetch (got {extra_fetches})"
    );
}

/// A zero refresh interval must not panic the background task (tokio's
/// `interval` rejects a zero period, which would end the loop silently).
#[tokio::test]
async fn spawn_jwks_refresh_survives_a_zero_interval() {
    use axess_factors::oauth::MockOAuthProvider;
    let clock = common::test_clock();

    let mock = || {
        MockOAuthProvider::new("zero-idp")
            .with_clock(std::sync::Arc::new(clock.clone()))
            .with_user("u", "u@e.com", vec![], vec![])
    };
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    let authn = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .with_oauth_provider(mock())
        .build();
    let service_task = authn.spawn_jwks_refresh(std::time::Duration::ZERO);
    let free_task =
        axess_core::spawn_jwks_refresh(std::sync::Arc::new(mock()), std::time::Duration::ZERO);

    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(!service_task.is_finished(), "service refresh loop died");
    assert!(!free_task.is_finished(), "free refresh loop died");
    service_task.abort();
    free_task.abort();
}
