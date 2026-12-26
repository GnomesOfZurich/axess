//! Full-flow OAuth/OIDC integration test using wiremock.
//!
//! Exercises the real HTTP code path: OIDC discovery → JWKS fetch →
//! begin_oauth_login → finish_oauth_login (token exchange + ID token
//! verification). No external services needed; wiremock serves all endpoints.
//!
//! Run with: `cargo test -p axess-core --features testing,oauth,jwt-aws-lc --test oauth_wiremock`

#![cfg(all(feature = "oauth", feature = "testing"))]

use axess_core::testing::fixtures as common;

use axess_core::authn::AuditContext;
use axess_core::authn::RequestAudit;
use axess_core::authn::service::OAuthCallbackRoute;
use axess_core::{
    authn::service::AuthnService,
    testing::{
        mock_authn::{MockFactorStore, MockIdentityStore},
        test_session,
    },
};
use axess_factors::oauth::{OAuthLoginOptions, OAuthProviderBuilder, OAuthProviderConfig};
use axess_testing::mock_tracing::TracingCapture;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use common::{test_tenant, test_user};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use rsa::pkcs1::EncodeRsaPrivateKey;
use serde_json::json;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

/// Generate an RSA-2048 key pair and return (private DER, JWK public key JSON, kid).
fn generate_rsa_keypair() -> (Vec<u8>, serde_json::Value, String) {
    use rsa::PrivateKey as RsaPrivateKey;

    let mut rng = getrandom::SysRng;
    let private_key = RsaPrivateKey::new(&mut rng, 2048).expect("key generation");
    let public_key = private_key.to_public_key();

    let kid = "test-key-1".to_string();

    // Private key in PKCS#1 DER for jsonwebtoken.
    let private_der = private_key
        .to_pkcs1_der()
        .expect("PKCS1 DER encode")
        .as_bytes()
        .to_vec();

    // Build JWK from the public key components.
    let n_bytes = {
        use rsa::traits::PublicKeyParts;
        public_key.n_bytes()
    };
    let e_bytes = {
        use rsa::traits::PublicKeyParts;
        public_key.e_bytes()
    };

    let jwk = json!({
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": kid,
        "n": URL_SAFE_NO_PAD.encode(&n_bytes),
        "e": URL_SAFE_NO_PAD.encode(&e_bytes),
    });

    (private_der, jwk, kid)
}

/// Build an OIDC discovery document pointing to wiremock endpoints.
fn discovery_document(issuer: &str) -> serde_json::Value {
    json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "jwks_uri": format!("{issuer}/jwks"),
        "userinfo_endpoint": format!("{issuer}/userinfo"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "scopes_supported": ["openid", "email", "profile"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
        "claims_supported": ["sub", "email", "name", "iss", "aud", "exp", "iat", "nonce"],
    })
}

/// Build a signed ID token JWT.
fn build_id_token(
    issuer: &str,
    client_id: &str,
    subject: &str,
    nonce: &str,
    kid: &str,
    private_der: &[u8],
) -> String {
    build_id_token_with(
        issuer,
        client_id,
        subject,
        nonce,
        kid,
        private_der,
        json!({}),
    )
}

/// As [`build_id_token`], with `extra` claims merged over the defaults.
fn build_id_token_with(
    issuer: &str,
    client_id: &str,
    subject: &str,
    nonce: &str,
    kid: &str,
    private_der: &[u8],
    extra: serde_json::Value,
) -> String {
    let now = common::start().unix_seconds();
    let mut claims = json!({
        "iss": issuer,
        "sub": subject,
        "aud": client_id,
        "exp": now + 3600,
        "iat": now,
        "nonce": nonce,
        "email": "alice@example.com",
        "email_verified": true,
        "name": "Alice Test",
    });
    claims
        .as_object_mut()
        .expect("object")
        .extend(extra.as_object().expect("extra object").clone());

    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(kid.to_string());

    let key = EncodingKey::from_rsa_der(private_der);
    axess_factors::jwt::encode(&header, &claims, &key).expect("JWT encode")
}

/// Full OIDC discovery → provider setup succeeds against wiremock.
#[tokio::test]
async fn oidc_discovery_succeeds() {
    axess_core::tls::install_default_provider().expect("the default provider is in force");
    let server = MockServer::start().await;
    let issuer = server.uri();
    let (_, jwk, _) = generate_rsa_keypair();

    // Mount discovery endpoint.
    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(discovery_document(&issuer)))
        .mount(&server)
        .await;

    // Mount JWKS endpoint.
    Mock::given(method("GET"))
        .and(path("/jwks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "keys": [jwk] })))
        .mount(&server)
        .await;

    let provider = OAuthProviderConfig::discover_screened(
        "test",
        &issuer,
        "test-client-id",
        "test-client-secret",
        "http://localhost:3000/callback",
        axess_factors::egress::EgressPolicy::screened_allowing_loopback_http(),
    )
    .await
    .map(|b| b.with_clock(std::sync::Arc::new(common::test_clock())))
    .and_then(OAuthProviderBuilder::build);

    assert!(provider.is_ok(), "discovery failed: {:?}", provider.err());
}

/// Full flow: discover → begin_oauth_login → finish_oauth_login with signed JWT.
#[tokio::test]
async fn full_oauth_flow_with_signed_id_token() {
    axess_core::tls::install_default_provider().expect("the default provider is in force");
    let clock = common::test_clock();
    let server = MockServer::start().await;
    let issuer = server.uri();
    let client_id = "test-client-id";
    let (private_der, jwk, kid) = generate_rsa_keypair();

    // Mount discovery.
    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(discovery_document(&issuer)))
        .mount(&server)
        .await;

    // Mount JWKS.
    Mock::given(method("GET"))
        .and(path("/jwks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "keys": [jwk] })))
        .mount(&server)
        .await;

    // Discover the provider.
    let provider = OAuthProviderConfig::discover_screened(
        "test",
        &issuer,
        client_id,
        "test-secret",
        "http://localhost:3000/callback",
        axess_factors::egress::EgressPolicy::screened_allowing_loopback_http(),
    )
    .await
    .expect("discovery should succeed")
    .with_clock(std::sync::Arc::new(clock.clone()))
    .build()
    .expect("build");

    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "alice"));
    let authn = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .with_oauth_provider(provider)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    let session = test_session();

    // 1. Begin OAuth login; get the authorization URL.
    let (auth_url, _) = authn
        .begin_oauth_login("test", &OAuthLoginOptions::default(), &session)
        .await
        .expect("begin_oauth_login should succeed");

    // Verify the auth URL points to our mock server.
    assert!(
        auth_url
            .as_str()
            .starts_with(&format!("{issuer}/authorize")),
        "auth URL should point to mock: {auth_url}"
    );

    // 2. Extract the nonce from the session (we need it to build a valid ID token).
    let nonce = session
        .get_custom("axess.oauth.nonce")
        .await
        .and_then(|v| v.as_str().map(|s| s.to_string()))
        .expect("nonce should be in session");

    let csrf_state = session
        .get_custom("axess.oauth.csrf_state")
        .await
        .and_then(|v| v.as_str().map(|s| s.to_string()))
        .expect("CSRF state should be in session");

    // 3. Build a signed ID token.
    let id_token = build_id_token(
        &issuer,
        client_id,
        "alice-subject",
        &nonce,
        &kid,
        &private_der,
    );

    // 4. Mount the token endpoint; returns the signed ID token.
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "mock-access-token",
            "token_type": "Bearer",
            "expires_in": 3600,
            "id_token": id_token,
        })))
        .mount(&server)
        .await;

    // 5. Finish the OAuth login with the correct CSRF state and a dummy code.
    let result = authn
        .finish_oauth_login(
            OAuthCallbackRoute::global("test"),
            "authorization-code-from-idp",
            &csrf_state,
            None,
            &session,
        )
        .await;

    match result {
        Ok(claims) => {
            assert_eq!(claims.subject.as_str(), "alice-subject");
            assert_eq!(claims.email.as_deref(), Some("alice@example.com"));
        }
        Err(e) => {
            panic!("finish_oauth_login failed: {e:?}");
        }
    }
}

/// The tenant declared at begin must still be on the session when
/// `complete_oauth_login` runs after a real `finish_oauth_login`, so a
/// resolver that returns a user from another tenant is refused.
#[tokio::test]
async fn cross_tenant_user_refused_after_real_finish() {
    axess_core::tls::install_default_provider().expect("the default provider is in force");
    let clock = common::test_clock();
    let server = MockServer::start().await;
    let issuer = server.uri();
    let client_id = "test-client-id";
    let (private_der, jwk, kid) = generate_rsa_keypair();

    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(discovery_document(&issuer)))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/jwks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "keys": [jwk] })))
        .mount(&server)
        .await;
    let provider = OAuthProviderConfig::discover_screened(
        "test",
        &issuer,
        client_id,
        "test-secret",
        "http://localhost:3000/callback",
        axess_factors::egress::EgressPolicy::screened_allowing_loopback_http(),
    )
    .await
    .expect("discovery should succeed")
    .with_clock(std::sync::Arc::new(clock.clone()))
    .build()
    .expect("build");

    let other_tenant_user = common::test_user_in_tenant("u1", "alice", "t2");
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        // The user's own tenant exists and is active: only the binding of
        // the ceremony refuses them.
        .with_tenant(axess_core::authn::types::Tenant {
            id: common::tid("t2"),
            identifier: "other".into(),
            ..test_tenant()
        })
        .with_user(other_tenant_user.clone());
    let authn = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .with_oauth_provider(provider)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();

    authn
        .begin_oauth_login_in_tenant(
            "test",
            &OAuthLoginOptions::default(),
            &common::tid("t1"),
            &session,
        )
        .await
        .expect("begin should succeed");
    let nonce = session
        .get_custom("axess.oauth.nonce")
        .await
        .and_then(|v| v.as_str().map(str::to_owned))
        .expect("nonce");
    let csrf = session
        .get_custom("axess.oauth.csrf_state")
        .await
        .and_then(|v| v.as_str().map(str::to_owned))
        .expect("csrf");
    let id_token = build_id_token(
        &issuer,
        client_id,
        "alice-subject",
        &nonce,
        &kid,
        &private_der,
    );
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "mock-access-token",
            "token_type": "Bearer",
            "expires_in": 3600,
            "id_token": id_token,
        })))
        .mount(&server)
        .await;

    let claims = authn
        .finish_oauth_login(
            OAuthCallbackRoute::global("test"),
            "code",
            &csrf,
            None,
            &session,
        )
        .await
        .expect("finish should succeed");
    let res = authn
        .complete_oauth_login(&other_tenant_user, &claims, &session)
        .await;
    assert!(
        matches!(res, Err(axess_core::authn::error::AuthnError::CrossTenant)),
        "expected CrossTenant, got {res:?}"
    );
    assert!(!session.is_authenticated().await);
}

/// Log in through a discovered provider, with `extra` claims in the ID
/// token, and return the claims `finish_oauth_login` produced.
async fn login_with_extra_claims(
    extra: serde_json::Value,
) -> Result<axess_factors::oauth::OAuthClaims, axess_factors::oauth::OAuthError> {
    axess_core::tls::install_default_provider().expect("the default provider is in force");
    let clock = common::test_clock();
    let server = MockServer::start().await;
    let issuer = server.uri();
    let client_id = "test-client-id";
    let (private_der, jwk, kid) = generate_rsa_keypair();
    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(discovery_document(&issuer)))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/jwks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "keys": [jwk] })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/par"))
        .respond_with(
            ResponseTemplate::new(201)
                .set_body_json(json!({ "request_uri": "urn:par:1", "expires_in": 60 })),
        )
        .mount(&server)
        .await;
    let provider = OAuthProviderConfig::discover_screened(
        "test",
        &issuer,
        client_id,
        "test-secret",
        "http://localhost:3000/callback",
        axess_factors::egress::EgressPolicy::screened_allowing_loopback_http(),
    )
    .await
    .expect("discovery should succeed")
    .with_clock(std::sync::Arc::new(clock.clone()))
    .build()
    .expect("build");
    let authn = AuthnService::builder(
        MockIdentityStore::new().with_clock(clock.clone()),
        MockFactorStore::new(),
    )
    .with_clock(clock.clone())
    .with_oauth_provider(provider)
    .build()
    .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();
    authn
        .begin_oauth_login("test", &OAuthLoginOptions::default(), &session)
        .await
        .expect("begin");
    let nonce = session
        .get_custom("axess.oauth.nonce")
        .await
        .and_then(|v| v.as_str().map(str::to_owned))
        .expect("nonce");
    let csrf = session
        .get_custom("axess.oauth.csrf_state")
        .await
        .and_then(|v| v.as_str().map(str::to_owned))
        .expect("csrf");
    let id_token = build_id_token_with(
        &issuer,
        client_id,
        "alice-subject",
        &nonce,
        &kid,
        &private_der,
        extra,
    );
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "mock-access-token",
            "token_type": "Bearer",
            "expires_in": 3600,
            "id_token": id_token,
        })))
        .mount(&server)
        .await;
    authn
        .finish_oauth_login(
            OAuthCallbackRoute::global("test"),
            "code",
            &csrf,
            None,
            &session,
        )
        .await
}

/// `groups`, `roles` and `sid` in the ID token reach `OAuthClaims`, so
/// back-channel logout by `sid` has a session to match.
#[tokio::test]
async fn id_token_groups_roles_and_sid_reach_oauth_claims() {
    let claims = login_with_extra_claims(
        json!({ "groups": ["g1", "g2"], "roles": ["admin"], "sid": "idp-session-9" }),
    )
    .await
    .expect("login");
    assert_eq!(claims.groups, vec!["g1", "g2"]);
    assert_eq!(claims.roles, vec!["admin"]);
    assert_eq!(claims.oidc_sid.as_deref(), Some("idp-session-9"));
}

/// Token endpoint returning error should propagate as TokenExchange error.
#[tokio::test]
async fn oauth_token_endpoint_error_propagates() {
    axess_core::tls::install_default_provider().expect("the default provider is in force");
    let clock = common::test_clock();
    let server = MockServer::start().await;
    let issuer = server.uri();
    let (_, jwk, _) = generate_rsa_keypair();

    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(discovery_document(&issuer)))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/jwks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "keys": [jwk] })))
        .mount(&server)
        .await;

    // Token endpoint returns an error.
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": "invalid_grant",
            "error_description": "authorization code expired"
        })))
        .mount(&server)
        .await;

    let provider = OAuthProviderConfig::discover_screened(
        "test",
        &issuer,
        "client-id",
        "secret",
        "http://localhost:3000/callback",
        axess_factors::egress::EgressPolicy::screened_allowing_loopback_http(),
    )
    .await
    .unwrap()
    .with_clock(std::sync::Arc::new(clock.clone()))
    .build()
    .unwrap();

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

    let csrf = session
        .get_custom("axess.oauth.csrf_state")
        .await
        .and_then(|v| v.as_str().map(|s| s.to_string()))
        .unwrap();

    let result = authn
        .finish_oauth_login(
            OAuthCallbackRoute::global("test"),
            "expired-code",
            &csrf,
            None,
            &session,
        )
        .await;
    assert!(result.is_err(), "should fail on token exchange error");
}

/// A 400 response carrying `error: "unsupported_token_type"`
/// (RFC 7009 §2.2.1) maps to the typed `UnsupportedTokenType` variant
/// rather than the catch-all `TokenExchange`.
#[tokio::test]
async fn revoke_unsupported_token_type_maps_to_typed_variant() {
    axess_core::tls::install_default_provider().expect("the default provider is in force");
    let clock = common::test_clock();
    use axess_factors::oauth::{OAuthError, OAuthProvider};

    let server = MockServer::start().await;
    let issuer = server.uri();
    let (_, jwk, _) = generate_rsa_keypair();

    let mut discovery = discovery_document(&issuer);
    discovery["revocation_endpoint"] = json!(format!("{issuer}/revoke"));

    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(discovery))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/jwks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "keys": [jwk] })))
        .mount(&server)
        .await;

    // RFC 7009: AS rejects with 400 + unsupported_token_type.
    Mock::given(method("POST"))
        .and(path("/revoke"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": "unsupported_token_type",
        })))
        .mount(&server)
        .await;

    let provider = OAuthProviderConfig::discover_screened(
        "test",
        &issuer,
        "client-id",
        "secret",
        "http://localhost:3000/callback",
        axess_factors::egress::EgressPolicy::screened_allowing_loopback_http(),
    )
    .await
    .unwrap()
    .with_clock(std::sync::Arc::new(clock.clone()))
    .with_revocation_endpoint(format!("{issuer}/revoke"))
    .build()
    .unwrap();

    let err = provider
        .revoke_token("dummy-token", Some("access_token"), None)
        .await
        .expect_err("revoke must fail on unsupported_token_type");
    assert!(
        matches!(err, OAuthError::UnsupportedTokenType),
        "expected OAuthError::UnsupportedTokenType, got {err:?}"
    );
}

/// A logout JWT signed by a key whose `kid` is not in the
/// cached JWKS produces the typed `OAuthError::UnknownKid(kid)`,
/// not a `Config(...)` string error. The back-channel logout handler
/// pattern-matches on this variant to drive the JWKS-refresh + retry.
#[tokio::test]
async fn unknown_kid_yields_typed_variant() {
    axess_core::tls::install_default_provider().expect("the default provider is in force");
    use axess_factors::oauth::{OAuthError, OAuthProvider};

    let server = MockServer::start().await;
    let issuer = server.uri();
    // JWKS publishes "key-1" only.
    let (_, jwk_published, _) = generate_rsa_keypair();
    // We sign with a different key + a kid the JWKS does NOT carry.
    let (private_unknown, _, _) = generate_rsa_keypair();
    let kid_unknown = "rotated-but-not-yet-published".to_string();

    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(discovery_document(&issuer)))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/jwks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "keys": [jwk_published] })))
        .mount(&server)
        .await;

    let provider = OAuthProviderConfig::discover_screened(
        "test",
        &issuer,
        "client-id",
        "secret",
        "http://localhost:3000/callback",
        axess_factors::egress::EgressPolicy::screened_allowing_loopback_http(),
    )
    .await
    .unwrap()
    .with_clock(std::sync::Arc::new(common::test_clock()))
    .build()
    .unwrap();

    let now = common::start().unix_seconds();
    let claims = json!({
        "iss": issuer,
        "aud": "client-id",
        "iat": now,
        "jti": "logout-1",
        "events": { "http://schemas.openid.net/event/backchannel-logout": {} },
        "sub": "user-123",
    });
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(kid_unknown.clone());
    let key = EncodingKey::from_rsa_der(&private_unknown);
    let token = axess_factors::jwt::encode(&header, &claims, &key).expect("JWT encode");

    let err = provider
        .verify_logout_jwt(&token)
        .expect_err("verify must fail on unknown kid");
    match err {
        OAuthError::UnknownKid(kid) => {
            assert_eq!(kid, kid_unknown);
        }
        other => panic!("expected OAuthError::UnknownKid, got {other:?}"),
    }
}

/// With the explicit-type switch on, a logout token whose `typ` is the plain
/// `JWT` jsonwebtoken writes by default is refused before its key is looked up;
/// with the switch off the same token gets as far as the key lookup.
#[tokio::test]
async fn a_required_logout_typ_refuses_a_generic_jwt_header() {
    axess_core::tls::install_default_provider().expect("the default provider is in force");
    let clock = common::test_clock();
    use axess_factors::oauth::{OAuthError, OAuthProvider};

    let server = MockServer::start().await;
    let issuer = server.uri();
    let (_, jwk_published, _) = generate_rsa_keypair();
    let (private_unknown, _, _) = generate_rsa_keypair();

    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(discovery_document(&issuer)))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/jwks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "keys": [jwk_published] })))
        .mount(&server)
        .await;

    let discover = || async {
        OAuthProviderConfig::discover_screened(
            "test",
            &issuer,
            "client-id",
            "secret",
            "http://localhost:3000/callback",
            axess_factors::egress::EgressPolicy::screened_allowing_loopback_http(),
        )
        .await
        .map(|b| b.with_clock(std::sync::Arc::new(clock.clone())))
    };
    let lenient = discover().await.unwrap().build().unwrap();
    let strict = discover()
        .await
        .unwrap()
        .with_required_logout_typ()
        .build()
        .unwrap();

    let claims = json!({
        "iss": issuer,
        "aud": "client-id",
        "iat": common::start().unix_seconds(),
        "jti": "logout-1",
        "events": { "http://schemas.openid.net/event/backchannel-logout": {} },
        "sub": "user-123",
    });
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("not-published".to_string());
    let key = EncodingKey::from_rsa_der(&private_unknown);
    let token = axess_factors::jwt::encode(&header, &claims, &key).expect("JWT encode");

    match strict.verify_logout_jwt(&token) {
        Err(OAuthError::IdTokenValidation(reason)) => {
            assert!(reason.contains("logout+jwt"), "{reason}");
        }
        other => panic!("expected a refused typ, got {other:?}"),
    }
    assert!(
        matches!(
            lenient.verify_logout_jwt(&token),
            Err(OAuthError::UnknownKid(_))
        ),
        "the lenient provider reaches the key lookup"
    );

    header.typ = Some("logout+jwt".to_string());
    let explicit = axess_factors::jwt::encode(&header, &claims, &key).expect("JWT encode");
    assert!(
        matches!(
            strict.verify_logout_jwt(&explicit),
            Err(OAuthError::UnknownKid(_))
        ),
        "the explicit type passes the check and reaches the key lookup"
    );
}

/// A provider pinned to `RS256` (the default `id_token_signed_response_alg`)
/// refuses a logout token signed with another algorithm, even one the IdP's
/// key set could verify; the same token passes an unpinned provider. The
/// token is signed with a published RS256 key here, so the pin is what
/// decides: a provider pinned to `ES256` refuses it and one pinned to
/// `RS256` takes it. The IdP advertises both algorithms, so each pin shares
/// one with it.
#[tokio::test]
async fn a_pinned_id_token_policy_decides_which_logout_tokens_verify() {
    axess_core::tls::install_default_provider().expect("the default provider is in force");
    let clock = common::test_clock();
    use axess_factors::jwt::policy::JwsPolicy;
    use axess_factors::oauth::{OAuthError, OAuthProvider};

    let server = MockServer::start().await;
    let issuer = server.uri();
    let (private, jwk_published, kid) = generate_rsa_keypair();
    let mut document = discovery_document(&issuer);
    document["id_token_signing_alg_values_supported"] = json!(["RS256", "ES256"]);

    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(document))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/jwks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "keys": [jwk_published] })))
        .mount(&server)
        .await;

    let discover = || async {
        OAuthProviderConfig::discover_screened(
            "test",
            &issuer,
            "client-id",
            "secret",
            "http://localhost:3000/callback",
            axess_factors::egress::EgressPolicy::screened_allowing_loopback_http(),
        )
        .await
        .map(|b| b.with_clock(std::sync::Arc::new(clock.clone())))
    };
    let unpinned = discover().await.unwrap().build().unwrap();
    let rs256 = discover()
        .await
        .unwrap()
        .with_id_token_policy(JwsPolicy::new([Algorithm::RS256]).expect("asymmetric"))
        .build()
        .unwrap();
    let es256 = discover()
        .await
        .unwrap()
        .with_id_token_policy(JwsPolicy::new([Algorithm::ES256]).expect("asymmetric"))
        .build()
        .unwrap();

    let claims = json!({
        "iss": issuer,
        "aud": "client-id",
        "iat": common::start().unix_seconds(),
        "exp": common::start().unix_seconds() + 120,
        "jti": "logout-1",
        "events": { "http://schemas.openid.net/event/backchannel-logout": {} },
        "sub": "user-123",
    });
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(kid);
    let token = axess_factors::jwt::encode(&header, &claims, &EncodingKey::from_rsa_der(&private))
        .expect("JWT encode");

    unpinned.verify_logout_jwt(&token).expect("unpinned");
    rs256.verify_logout_jwt(&token).expect("pinned to RS256");
    match es256.verify_logout_jwt(&token) {
        Err(OAuthError::IdTokenValidation(reason)) => {
            assert!(reason.contains("disallowed JWT algorithm"), "{reason}");
        }
        other => panic!("expected the algorithm to be refused, got {other:?}"),
    }
}

/// A 503 response from the revocation endpoint maps to the
/// typed `TokenEndpointTransient` variant so callers can decide to
/// retry instead of treating it the same as a permanent rejection.
#[tokio::test]
async fn revoke_5xx_maps_to_transient_variant() {
    axess_core::tls::install_default_provider().expect("the default provider is in force");
    let clock = common::test_clock();
    use axess_factors::oauth::{OAuthError, OAuthProvider};

    let server = MockServer::start().await;
    let issuer = server.uri();
    let (_, jwk, _) = generate_rsa_keypair();

    let mut discovery = discovery_document(&issuer);
    discovery["revocation_endpoint"] = json!(format!("{issuer}/revoke"));

    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(discovery))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/jwks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "keys": [jwk] })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/revoke"))
        .respond_with(
            ResponseTemplate::new(503).set_body_string("upstream temporarily unavailable"),
        )
        .mount(&server)
        .await;

    let provider = OAuthProviderConfig::discover_screened(
        "test",
        &issuer,
        "client-id",
        "secret",
        "http://localhost:3000/callback",
        axess_factors::egress::EgressPolicy::screened_allowing_loopback_http(),
    )
    .await
    .unwrap()
    .with_clock(std::sync::Arc::new(clock.clone()))
    .with_revocation_endpoint(format!("{issuer}/revoke"))
    .build()
    .unwrap();

    let err = provider
        .revoke_token("dummy-token", None, None)
        .await
        .expect_err("revoke must fail on 5xx");
    match err {
        OAuthError::TokenEndpointTransient { status } => {
            assert_eq!(status, Some(503));
        }
        other => panic!("expected TokenEndpointTransient, got {other:?}"),
    }
}

/// Answers 200 (or the given body) only to a request that carries its client
/// secret in a `client_secret_basic` header and not in the form, as an
/// authorization server that accepts nothing else does; any other request
/// is `invalid_client`.
struct BasicOnly(ResponseTemplate);

impl wiremock::Respond for BasicOnly {
    fn respond(&self, request: &wiremock::Request) -> ResponseTemplate {
        let basic = request
            .headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("Basic "));
        let in_form = String::from_utf8_lossy(&request.body).contains("client_secret");
        if basic && !in_form {
            self.0.clone()
        } else {
            ResponseTemplate::new(401).set_body_json(json!({"error": "invalid_client"}))
        }
    }
}

/// A provider with a client secret, whose token, revocation and device
/// endpoints refuse a secret sent in the form.
async fn basic_only_provider(
    server: &MockServer,
    token_answer: ResponseTemplate,
) -> OAuthProviderBuilder {
    axess_core::tls::install_default_provider().expect("the default provider is in force");
    let clock = common::test_clock();
    let issuer = server.uri();
    let (_, jwk, _) = generate_rsa_keypair();
    let mut discovery = discovery_document(&issuer);
    discovery["revocation_endpoint"] = json!(format!("{issuer}/revoke"));
    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(discovery))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/jwks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "keys": [jwk] })))
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(BasicOnly(token_answer))
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/revoke"))
        .respond_with(BasicOnly(ResponseTemplate::new(200)))
        .mount(server)
        .await;
    OAuthProviderConfig::discover_screened(
        "test",
        &issuer,
        "client-id",
        "secret",
        "http://localhost:3000/callback",
        axess_factors::egress::EgressPolicy::screened_allowing_loopback_http(),
    )
    .await
    .unwrap()
    .with_clock(std::sync::Arc::new(clock.clone()))
    .with_revocation_endpoint(format!("{issuer}/revoke"))
}

#[tokio::test]
async fn revocation_authenticates_with_basic_when_the_client_holds_a_secret() {
    use axess_factors::oauth::OAuthProvider;
    let server = MockServer::start().await;
    let provider = basic_only_provider(&server, ResponseTemplate::new(200))
        .await
        .build()
        .unwrap();
    provider
        .revoke_token("dummy-token", None, None)
        .await
        .expect("an IdP that accepts only Basic revokes the token");
}

#[tokio::test]
async fn client_credentials_authenticates_with_basic_when_the_client_holds_a_secret() {
    use axess_factors::oauth::OAuthProvider;
    let server = MockServer::start().await;
    let answer = ResponseTemplate::new(200).set_body_json(json!({
        "access_token": "at", "token_type": "Bearer", "expires_in": 60
    }));
    let provider = basic_only_provider(&server, answer).await.build().unwrap();
    provider
        .client_credentials(&["scope-a"], None)
        .await
        .expect("an IdP that accepts only Basic grants the token");
}

#[tokio::test]
async fn the_device_poll_authenticates_with_basic_when_the_client_holds_a_secret() {
    use axess_factors::oauth::{DeviceTokenOutcome, OAuthProvider};
    let server = MockServer::start().await;
    let answer = ResponseTemplate::new(200);
    let provider = basic_only_provider(&server, answer).await.build().unwrap();
    // A pending answer is reachable only when the client authenticated.
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(BasicOnly(
            ResponseTemplate::new(400).set_body_json(json!({"error": "authorization_pending"})),
        ))
        .with_priority(1)
        .mount(&server)
        .await;
    let outcome = provider
        .poll_device_token("device-code", 5, None, None)
        .await
        .expect("a poll an IdP that accepts only Basic understands");
    assert!(matches!(outcome, DeviceTokenOutcome::Pending));
}

/// The IdP's refusal text reaches the caller with control characters and the
/// Unicode line separators escaped and its length capped, so an IdP (or a
/// party between) cannot forge a log line through a device-flow denial.
#[tokio::test]
async fn the_device_poll_denial_text_is_log_safe() {
    use axess_factors::oauth::{DeviceTokenOutcome, OAuthProvider};
    let server = MockServer::start().await;
    let provider = basic_only_provider(&server, ResponseTemplate::new(200))
        .await
        .build()
        .unwrap();
    // Long enough to cross the 512-byte cap, short enough for the whole
    // error body to stay under the 1 KiB the error reader keeps.
    let mut description = "declined\r\nINFO forged line\x1b[2J\u{2028}".to_string();
    description.push_str(&"A".repeat(600));
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(BasicOnly(ResponseTemplate::new(400).set_body_json(
            json!({"error": "access_denied", "error_description": description}),
        )))
        .with_priority(1)
        .mount(&server)
        .await;

    let outcome = provider
        .poll_device_token("device-code", 5, None, None)
        .await
        .expect("a refusal is an outcome, not an error");
    let DeviceTokenOutcome::Denied(text) = outcome else {
        panic!("expected Denied, got {outcome:?}");
    };
    assert!(!text.chars().any(char::is_control), "{text:?}");
    assert!(!text.contains('\u{2028}'), "{text:?}");
    assert!(
        text.contains("declined") && text.contains("forged line"),
        "{text}"
    );
    assert!(text.len() <= 512, "{} bytes", text.len());
}

/// An upstream `error` code that carries a line break, a terminal escape
/// and a Unicode line separator: what a forged log line is made of.
const FORGED_ERROR_CODE: &str = "invalid_scope\r\nINFO forged line\x1b[2J\u{2028}";

/// `text` kept the words of the forged code and none of its control
/// characters or line separators.
fn assert_log_safe(text: &str) {
    assert!(!text.chars().any(char::is_control), "{text:?}");
    assert!(!text.contains('\u{2028}'), "{text:?}");
    assert!(
        text.contains("invalid_scope") && text.contains("forged line"),
        "{text}"
    );
}

/// The captured log line whose message holds `message` carries the code
/// escaped, not raw.
fn assert_log_line_is_safe(capture: &TracingCapture, message: &str) {
    let events = capture.events();
    let line = events
        .iter()
        .find(|e| e.message.contains(message))
        .unwrap_or_else(|| panic!("no log line {message:?} among {events:?}"));
    assert_log_safe(&line.message);
}

/// The `error` code of a refused device authorization request is the
/// identity provider's text as much as a description is: it comes out with
/// control characters and the line separators escaped, in the error the
/// caller gets and in the log line.
#[tokio::test]
async fn the_device_authorization_refusal_code_is_log_safe() {
    use axess_factors::oauth::{OAuthError, OAuthProvider};
    let capture = TracingCapture::install();
    let server = MockServer::start().await;
    let issuer = server.uri();
    Mock::given(method("POST"))
        .and(path("/device"))
        .respond_with(BasicOnly(
            ResponseTemplate::new(400).set_body_json(json!({"error": FORGED_ERROR_CODE})),
        ))
        .mount(&server)
        .await;
    let provider = basic_only_provider(&server, ResponseTemplate::new(200))
        .await
        .with_device_authorization_endpoint(format!("{issuer}/device"))
        .build()
        .unwrap();

    let err = provider
        .request_device_code(&["openid"])
        .await
        .expect_err("a refused request is an error");
    let OAuthError::DeviceAuthorization(code) = &err else {
        panic!("expected DeviceAuthorization, got {err:?}");
    };
    assert_log_safe(code);
    assert_log_line_is_safe(&capture, "device authorization endpoint error");
}

/// The `error` code of a refused `client_credentials` grant comes out
/// escaped, in the error and in the log line.
#[tokio::test]
async fn the_client_credentials_refusal_code_is_log_safe() {
    use axess_factors::oauth::{OAuthError, OAuthProvider};
    let capture = TracingCapture::install();
    let server = MockServer::start().await;
    let answer = ResponseTemplate::new(400).set_body_json(json!({"error": FORGED_ERROR_CODE}));
    let provider = basic_only_provider(&server, answer).await.build().unwrap();

    let err = provider
        .client_credentials(&["scope-a"], None)
        .await
        .expect_err("a refused grant is an error");
    let OAuthError::TokenExchange(code) = &err else {
        panic!("expected TokenExchange, got {err:?}");
    };
    assert_log_safe(code);
    assert_log_line_is_safe(&capture, "client_credentials token endpoint error");
}

/// A refused revocation names the server's `error` code in its log line
/// only (the error keeps the status): the code comes out escaped there.
#[tokio::test]
async fn the_revocation_refusal_code_is_log_safe() {
    use axess_factors::oauth::OAuthProvider;
    let capture = TracingCapture::install();
    let server = MockServer::start().await;
    let provider = basic_only_provider(&server, ResponseTemplate::new(200))
        .await
        .build()
        .unwrap();
    Mock::given(method("POST"))
        .and(path("/revoke"))
        .respond_with(BasicOnly(
            ResponseTemplate::new(400).set_body_json(json!({"error": FORGED_ERROR_CODE})),
        ))
        .with_priority(1)
        .mount(&server)
        .await;

    provider
        .revoke_token("dummy-token", None, None)
        .await
        .expect_err("a refused revocation is an error");
    assert_log_line_is_safe(&capture, "token revocation failed");
}

/// A refused authorization-code or refresh grant keeps the token endpoint's
/// `error` and `error_description` in its message, which the login logs:
/// both are the identity provider's text and come out with control
/// characters and the line separators escaped.
#[tokio::test]
async fn the_code_and_refresh_grant_refusal_text_is_log_safe() {
    use axess_factors::oauth::{OAuthError, OAuthProvider};
    let server = MockServer::start().await;
    let answer = ResponseTemplate::new(400).set_body_json(json!({
        "error": FORGED_ERROR_CODE,
        "error_description": "code expired\nERROR forged description\x1b[2J\u{2029}",
    }));
    let provider = basic_only_provider(&server, answer).await.build().unwrap();

    let code = provider
        .exchange_code("code", "verifier".to_string(), "nonce".to_string(), None)
        .await
        .expect_err("a refused code grant is an error");
    let refresh = provider
        .refresh_token("refresh-token", "subject", None, None)
        .await
        .expect_err("a refused refresh grant is an error");
    for err in [code, refresh] {
        let OAuthError::TokenExchange(text) = &err else {
            panic!("expected TokenExchange, got {err:?}");
        };
        assert_log_safe(text);
        assert!(!text.contains('\u{2029}'), "{text:?}");
        assert!(
            text.contains("invalid_scope\\r\\nINFO forged line\\u{1b}[2J\\u{2028}"),
            "the code is kept, escaped: {text}"
        );
        assert!(
            text.contains("code expired\\nERROR forged description\\u{1b}[2J\\u{2029}"),
            "the description is kept, escaped: {text}"
        );
        // The message is what a log line carries.
        assert!(!err.to_string().chars().any(char::is_control), "{err:?}");
    }
}

/// A token endpoint that answers 200 and then drops the connection before
/// the body is complete. Returns the endpoint's address.
async fn token_endpoint_that_cuts_off_its_body() -> std::net::SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut request = [0u8; 4096];
                let _ = socket.read(&mut request).await;
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                          content-length: 500\r\n\r\n{\"access_token\":\"at",
                    )
                    .await;
                let _ = socket.shutdown().await;
            });
        }
    });
    addr
}

/// The connection broke while the answer was being read: the IdP may answer
/// whole next time, so the failure is one a retry can cure.
#[tokio::test]
async fn a_token_answer_cut_off_after_a_200_is_transient() {
    axess_core::tls::install_default_provider().expect("the default provider is in force");
    use axess_factors::oauth::OAuthProvider;
    let server = MockServer::start().await;
    let issuer = server.uri();
    let (_, jwk, _) = generate_rsa_keypair();
    let cut = token_endpoint_that_cuts_off_its_body().await;
    let mut discovery = discovery_document(&issuer);
    discovery["token_endpoint"] = json!(format!("http://{cut}/token"));
    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(discovery))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/jwks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "keys": [jwk] })))
        .mount(&server)
        .await;
    let provider = OAuthProviderConfig::discover_screened(
        "test",
        &issuer,
        "client-id",
        "secret",
        "http://localhost:3000/callback",
        axess_factors::egress::EgressPolicy::screened_allowing_loopback_http(),
    )
    .await
    .unwrap()
    .with_clock(std::sync::Arc::new(common::test_clock()))
    .build()
    .unwrap();

    let err = provider
        .client_credentials(&["scope-a"], None)
        .await
        .expect_err("the answer was cut off");

    assert!(
        err.is_transient(),
        "a cut-off body is not permanent: {err:?}"
    );
}

// ── The JWS policy on the issuer's tokens ────────────────────────────

/// An RSA key of `bits` published under `kid` for `alg`, as an IdP's key set
/// carries it, and the key itself.
fn rsa_jwk(bits: usize, alg: &str, kid: &str) -> (rsa::PrivateKey, serde_json::Value) {
    use rsa::traits::PublicKeyParts;
    let key = rsa::PrivateKey::new(&mut getrandom::SysRng, bits).expect("key generation");
    let public = key.to_public_key();
    let jwk = json!({
        "kty": "RSA",
        "use": "sig",
        "alg": alg,
        "kid": kid,
        "n": URL_SAFE_NO_PAD.encode(public.n_bytes()),
        "e": URL_SAFE_NO_PAD.encode(public.e_bytes()),
    });
    (key, jwk)
}

/// A `PS256` JWT over `claims` signed by `key` with the `rsa` crate itself,
/// so a key the aws-lc backend will not sign with (under 2048 bits) still
/// makes a token whose signature holds.
fn ps256_jwt(key: &rsa::PrivateKey, kid: &str, claims: &serde_json::Value) -> String {
    let header = json!({ "alg": "PS256", "kid": kid, "typ": "JWT" });
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let signature = key
        .pss_sign::<rsa::sha2::Sha256>(input.as_bytes())
        .expect("PSS signature");
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
}

/// A wiremock IdP advertising `algs` for ID tokens and publishing `jwk`, and
/// an unpinned provider discovered from it.
async fn idp_publishing(
    server: &MockServer,
    algs: &[&str],
    jwk: serde_json::Value,
) -> OAuthProviderConfig {
    idp_builder(server, algs, jwk).await.build().expect("build")
}

/// A wiremock IdP advertising `algs` for ID tokens and publishing `jwk`, and
/// the builder of a provider discovered from it.
async fn idp_builder(
    server: &MockServer,
    algs: &[&str],
    jwk: serde_json::Value,
) -> OAuthProviderBuilder {
    idp_builder_with_secret(server, algs, jwk, CLIENT_SECRET).await
}

/// The client secret the providers of [`idp_builder`] are discovered with.
const CLIENT_SECRET: &str = "secret";

/// [`idp_builder`] for a client that holds `client_secret`.
async fn idp_builder_with_secret(
    server: &MockServer,
    algs: &[&str],
    jwk: serde_json::Value,
    client_secret: &str,
) -> OAuthProviderBuilder {
    axess_core::tls::install_default_provider().expect("the default provider is in force");
    let issuer = server.uri();
    let mut document = discovery_document(&issuer);
    document["id_token_signing_alg_values_supported"] = json!(algs);
    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(document))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/jwks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "keys": [jwk] })))
        .mount(server)
        .await;
    OAuthProviderConfig::discover_screened(
        "test",
        &issuer,
        "client-id",
        client_secret,
        "http://localhost:3000/callback",
        axess_factors::egress::EgressPolicy::screened_allowing_loopback_http(),
    )
    .await
    .expect("discovery")
    .with_clock(std::sync::Arc::new(common::test_clock()))
}

/// With no pin, a back-channel logout token signed `PS256` verifies: the
/// provider's default policy holds RSA-PSS beside `RS*` and `ES*`.
#[tokio::test]
async fn an_unpinned_provider_verifies_a_ps256_logout_token() {
    use axess_factors::oauth::OAuthProvider;
    let server = MockServer::start().await;
    let (key, jwk) = rsa_jwk(2048, "PS256", "pss-key");
    let provider = idp_publishing(&server, &["RS256", "PS256"], jwk).await;
    let now = common::start().unix_seconds();
    let claims = json!({
        "iss": server.uri(),
        "aud": "client-id",
        "iat": now,
        "exp": now + 120,
        "jti": "logout-1",
        "events": { "http://schemas.openid.net/event/backchannel-logout": {} },
        "sub": "user-123",
    });
    provider
        .verify_logout_jwt(&ps256_jwt(&key, "pss-key", &claims))
        .expect("PS256 is in the default policy");
}

/// An ID token signed by a 1024-bit RSA key the IdP publishes is refused:
/// the key is dropped from the set before the ID-token verifier sees it, so
/// the token's key is not in the set, also after the one refresh.
#[tokio::test]
async fn an_id_token_signed_by_a_1024_bit_rsa_key_is_refused() {
    use axess_factors::oauth::{OAuthError, OAuthProvider};
    let server = MockServer::start().await;
    let (key, jwk) = rsa_jwk(1024, "PS256", "weak-key");
    let provider = idp_publishing(&server, &["RS256", "PS256"], jwk).await;
    let now = common::start().unix_seconds();
    let id_token = ps256_jwt(
        &key,
        "weak-key",
        &json!({
            "iss": server.uri(),
            "sub": "alice-subject",
            "aud": "client-id",
            "exp": now + 3600,
            "iat": now,
            "nonce": "nonce",
        }),
    );
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "mock-access-token",
            "token_type": "Bearer",
            "expires_in": 3600,
            "id_token": id_token,
        })))
        .mount(&server)
        .await;

    let result = provider
        .exchange_code("code", "verifier".to_string(), "nonce".to_string(), None)
        .await;
    match result {
        Err(OAuthError::IdTokenValidation(reason)) => {
            assert!(reason.contains("no key"), "{reason}");
        }
        other => panic!("expected the ID token to be refused, got {other:?}"),
    }
}

/// The claims of an ID token `issuer` signs for the test client, with the
/// nonce `nonce`.
fn id_token_claims(issuer: &str) -> serde_json::Value {
    let now = common::start().unix_seconds();
    json!({
        "iss": issuer,
        "sub": "alice-subject",
        "aud": "client-id",
        "exp": now + 3600,
        "iat": now,
        "nonce": "nonce",
    })
}

/// Answer every token request at `server` with an access token and
/// `id_token`.
async fn answer_token_requests_with(server: &MockServer, id_token: String) {
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "mock-access-token",
            "token_type": "Bearer",
            "expires_in": 3600,
            "id_token": id_token,
        })))
        .mount(server)
        .await;
}

/// An Ed25519 key made of a fixed seed, as PKCS#8, and its public key as a
/// JWK under `kid`. Not a secret: the seed is written here.
fn ed25519_jwk(kid: &str) -> (Vec<u8>, serde_json::Value) {
    let mut pkcs8 = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    pkcs8.extend_from_slice(&[0x2a; 32]);
    let jwk = json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "use": "sig",
        "alg": "EdDSA",
        "kid": kid,
        "x": "GX9rI-FshTLGq8g4-s1ep4m-DHaykgM0A5v6iz02jWE",
    });
    (pkcs8, jwk)
}

/// An `EdDSA` JWT over `claims` signed by the Ed25519 key `pkcs8`.
fn eddsa_jwt(pkcs8: &[u8], kid: &str, claims: &serde_json::Value) -> String {
    let mut header = Header::new(Algorithm::EdDSA);
    header.kid = Some(kid.to_string());
    axess_factors::jwt::encode(&header, claims, &EncodingKey::from_ed_der(pkcs8))
        .expect("JWT encode")
}

/// An IdP that advertises `EdDSA` beside `RS256` does not get an `EdDSA` ID
/// token accepted by a provider whose policy does not name it: the default
/// policy holds no `EdDSA`, and an ID token verifies under the policy's
/// algorithms that the IdP advertises, not under the advertised list alone.
#[tokio::test]
async fn an_id_token_signed_eddsa_is_refused_when_no_policy_names_it() {
    use axess_factors::oauth::{OAuthError, OAuthProvider};
    let server = MockServer::start().await;
    let (pkcs8, jwk) = ed25519_jwk("ed-key");
    let provider = idp_publishing(&server, &["RS256", "EdDSA"], jwk).await;
    let id_token = eddsa_jwt(&pkcs8, "ed-key", &id_token_claims(&server.uri()));
    answer_token_requests_with(&server, id_token).await;

    let result = provider
        .exchange_code("code", "verifier".to_string(), "nonce".to_string(), None)
        .await;
    match result {
        Err(OAuthError::IdTokenValidation(reason)) => {
            assert!(reason.contains("EdDSA"), "{reason}");
        }
        other => panic!("expected the EdDSA ID token to be refused, got {other:?}"),
    }
}

/// An ID-token policy that shares no algorithm with the ones the IdP
/// advertises for ID tokens fails the build, naming both, rather than
/// refusing every ID token at the first login.
#[tokio::test]
async fn an_id_token_policy_disjoint_from_the_advertised_list_fails_the_build() {
    use axess_factors::jwt::policy::JwsPolicy;
    use axess_factors::oauth::OAuthError;
    let server = MockServer::start().await;
    let (_, jwk) = rsa_jwk(2048, "RS256", "rsa-key");
    let result = idp_builder(&server, &["RS256"], jwk)
        .await
        .with_id_token_policy(JwsPolicy::new([Algorithm::ES256]).expect("asymmetric"))
        .build();
    match result {
        Err(OAuthError::Config(message)) => {
            assert!(
                message.contains("RS256") && message.contains("ES256"),
                "{message}"
            );
        }
        other => panic!(
            "expected the build to be refused, got {:?}",
            other.map(|_| ())
        ),
    }
}

/// A provider whose policy names `EdDSA` takes the `EdDSA` ID token of an
/// IdP that advertises it.
#[tokio::test]
async fn an_id_token_signed_eddsa_verifies_when_the_policy_names_it() {
    use axess_factors::jwt::policy::JwsPolicy;
    use axess_factors::oauth::OAuthProvider;
    let server = MockServer::start().await;
    let (pkcs8, jwk) = ed25519_jwk("ed-key");
    let policy = JwsPolicy::new([Algorithm::RS256, Algorithm::EdDSA]).expect("asymmetric");
    let provider = idp_builder(&server, &["RS256", "EdDSA"], jwk)
        .await
        .with_id_token_policy(policy)
        .build()
        .expect("build");
    let id_token = eddsa_jwt(&pkcs8, "ed-key", &id_token_claims(&server.uri()));
    answer_token_requests_with(&server, id_token).await;

    provider
        .exchange_code("code", "verifier".to_string(), "nonce".to_string(), None)
        .await
        .expect("EdDSA is in the provider's policy");
}

/// A policy set by type is held to the advertised list as a list of names
/// is: one that shares no algorithm with it fails the build, naming both.
#[tokio::test]
async fn an_id_token_policy_set_by_type_is_held_to_the_advertised_list() {
    use axess_factors::jwt::policy::JwsPolicy;
    use axess_factors::oauth::OAuthError;
    let server = MockServer::start().await;
    let (_, jwk) = rsa_jwk(2048, "RS256", "rsa-key");
    let policy = JwsPolicy::new([Algorithm::ES256]).expect("asymmetric");
    match idp_builder(&server, &["RS256"], jwk)
        .await
        .with_id_token_policy(policy)
        .build()
    {
        Err(OAuthError::Config(message)) => {
            assert!(
                message.contains("RS256") && message.contains("ES256"),
                "{message}"
            );
        }
        other => panic!(
            "expected the build to be refused, got {:?}",
            other.map(|_| ())
        ),
    }
}

/// A JWT whose header names `alg` and `kid`, over `claims`, with a
/// signature of zeros: what a policy refuses by its algorithm before any key
/// is looked at.
fn unsigned_jwt(alg: &str, kid: &str, claims: &serde_json::Value) -> String {
    format!(
        "{}.{}.{}",
        URL_SAFE_NO_PAD.encode(json!({ "alg": alg, "kid": kid }).to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string()),
        URL_SAFE_NO_PAD.encode([0u8; 64])
    )
}

/// Under the CNSA transition policy an ID token, a logout token and a JARM
/// response signed `RS384` by a 2048-bit key are refused by the key, and an
/// `ES256` one by its algorithm, though the IdP advertises both.
#[tokio::test]
async fn cnsa_transition_refuses_es256_and_a_2048_bit_rs384_key() {
    use axess_factors::jwt::policy::JwsPolicy;
    use axess_factors::oauth::{OAuthError, OAuthProvider};
    let server = MockServer::start().await;
    let issuer = server.uri();
    let (key, jwk) = rsa_jwk(2048, "RS384", "rsa-key");
    let provider = idp_builder(&server, &["RS384", "ES256", "ES384"], jwk)
        .await
        .with_id_token_policy(JwsPolicy::cnsa_transition())
        .build()
        .expect("build");
    let der = key.to_pkcs1_der().expect("PKCS1 DER encode");
    let rs384 = |claims: &serde_json::Value| {
        let mut header = Header::new(Algorithm::RS384);
        header.kid = Some("rsa-key".to_string());
        axess_factors::jwt::encode(&header, claims, &EncodingKey::from_rsa_der(der.as_bytes()))
            .expect("JWT encode")
    };
    let now = common::start().unix_seconds();
    let logout = json!({
        "iss": issuer,
        "aud": "client-id",
        "iat": now,
        "exp": now + 120,
        "jti": "logout-1",
        "events": { "http://schemas.openid.net/event/backchannel-logout": {} },
        "sub": "user-123",
    });
    let jarm = json!({
        "iss": issuer,
        "aud": "client-id",
        "exp": now + 120,
        "code": "code-1",
        "state": "state-1",
    });
    let refused = |result: Result<(), OAuthError>, what: &str| match result {
        Err(OAuthError::IdTokenValidation(reason)) => reason,
        other => panic!("expected {what} to be refused, got {other:?}"),
    };

    let reason = refused(
        provider.verify_logout_jwt(&rs384(&logout)).map(|_| ()),
        "the RS384 logout token",
    );
    assert!(reason.contains("2048 bits"), "{reason}");
    let reason = refused(
        provider
            .verify_logout_jwt(&unsigned_jwt("ES256", "rsa-key", &logout))
            .map(|_| ()),
        "the ES256 logout token",
    );
    assert!(reason.contains("ES256"), "{reason}");
    let reason = refused(
        provider
            .verify_authorization_response_jwt(&rs384(&jarm))
            .map(|_| ()),
        "the RS384 JARM response",
    );
    assert!(reason.contains("2048 bits"), "{reason}");
    let reason = refused(
        provider
            .verify_authorization_response_jwt(&unsigned_jwt("ES256", "rsa-key", &jarm))
            .map(|_| ()),
        "the ES256 JARM response",
    );
    assert!(reason.contains("ES256"), "{reason}");

    let claims = id_token_claims(&issuer);
    for id_token in [rs384(&claims), unsigned_jwt("ES256", "rsa-key", &claims)] {
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "access_token": "mock-access-token",
                "token_type": "Bearer",
                "expires_in": 3600,
                "id_token": id_token,
            })))
            .up_to_n_times(1)
            .mount(&server)
            .await;
    }
    for (what, want) in [
        ("the RS384 ID token", "no key"),
        ("the ES256 ID token", "ES256"),
    ] {
        let reason = refused(
            provider
                .exchange_code("code", "verifier".to_string(), "nonce".to_string(), None)
                .await
                .map(|_| ()),
            what,
        );
        assert!(reason.contains(want), "{what}: {reason}");
    }
}

// ── ID tokens keyed by the client secret ─────────────────────────────

/// An `HS256` JWT over `claims`, keyed by `secret`: an ID token an IdP signs
/// with the client secret (OpenID Connect Core 1.0 section 10.1).
fn hs256_jwt(secret: &str, claims: &serde_json::Value) -> String {
    axess_factors::jwt::encode(
        &Header::new(Algorithm::HS256),
        claims,
        &EncodingKey::from_secret(secret.as_bytes()).expect("an HMAC key"),
    )
    .expect("JWT encode")
}

/// An ID token the IdP signs `HS256` with the client secret is refused by a
/// provider that does not allow it, though the IdP advertises `HS256`: no
/// JWS policy holds a symmetric algorithm.
#[tokio::test]
async fn an_id_token_keyed_by_the_client_secret_is_refused_by_default() {
    use axess_factors::oauth::{OAuthError, OAuthProvider};
    let server = MockServer::start().await;
    let (_, jwk) = ed25519_jwk("ed-key");
    let provider = idp_publishing(&server, &["RS256", "HS256"], jwk).await;
    let id_token = hs256_jwt(CLIENT_SECRET, &id_token_claims(&server.uri()));
    answer_token_requests_with(&server, id_token).await;

    let result = provider
        .exchange_code("code", "verifier".to_string(), "nonce".to_string(), None)
        .await;
    assert!(
        matches!(result, Err(OAuthError::IdTokenValidation(_))),
        "expected the HS256 ID token to be refused, got {result:?}"
    );
}

/// A provider that allows ID tokens keyed by its client secret takes the
/// `HS256` ID token of an IdP that advertises `HS256`, and refuses one keyed
/// by another secret.
#[tokio::test]
async fn an_id_token_keyed_by_the_client_secret_verifies_when_the_provider_allows_it() {
    use axess_factors::oauth::{OAuthError, OAuthProvider};
    let server = MockServer::start().await;
    let (_, jwk) = ed25519_jwk("ed-key");
    let provider = idp_builder(&server, &["RS256", "HS256"], jwk)
        .await
        .with_client_secret_id_tokens()
        .build()
        .expect("build");
    let claims = id_token_claims(&server.uri());
    for (secret, accepted) in [(CLIENT_SECRET, true), ("another-secret", false)] {
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "access_token": "mock-access-token",
                "token_type": "Bearer",
                "expires_in": 3600,
                "id_token": hs256_jwt(secret, &claims),
            })))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        let result = provider
            .exchange_code("code", "verifier".to_string(), "nonce".to_string(), None)
            .await;
        if accepted {
            result.expect("HS256 keyed by the client secret is allowed");
        } else {
            assert!(
                matches!(result, Err(OAuthError::IdTokenValidation(_))),
                "expected the ID token keyed by another secret to be refused, got {result:?}"
            );
        }
    }
}

/// The OIDC `at_hash` of `access_token` under `alg`: the left half of its
/// digest under the algorithm's hash, base64url without padding.
fn at_hash_under(alg: Algorithm, access_token: &str) -> String {
    use sha2::Digest as _;
    let digest = match alg {
        Algorithm::HS256 => sha2::Sha256::digest(access_token.as_bytes()).to_vec(),
        Algorithm::HS384 => sha2::Sha384::digest(access_token.as_bytes()).to_vec(),
        Algorithm::HS512 => sha2::Sha512::digest(access_token.as_bytes()).to_vec(),
        other => panic!("no HMAC algorithm: {other:?}"),
    };
    URL_SAFE_NO_PAD.encode(&digest[..digest.len() / 2])
}

/// An ID token keyed by the client secret that carries `at_hash` is held to
/// it, as an ID token signed with a published key is: the hash of the
/// response's access token is accepted under `HS256`, `HS384` and `HS512`,
/// and the hash of another access token is refused.
#[tokio::test]
async fn an_id_token_keyed_by_the_client_secret_is_held_to_its_at_hash() {
    use axess_factors::oauth::{OAuthError, OAuthProvider};
    let server = MockServer::start().await;
    let (_, jwk) = ed25519_jwk("ed-key");
    let provider = idp_builder(&server, &["RS256", "HS256", "HS384", "HS512"], jwk)
        .await
        .with_client_secret_id_tokens()
        .build()
        .expect("build");
    for alg in [Algorithm::HS256, Algorithm::HS384, Algorithm::HS512] {
        for (hashed, accepted) in [("mock-access-token", true), ("another-access-token", false)] {
            let mut claims = id_token_claims(&server.uri());
            claims["at_hash"] = json!(at_hash_under(alg, hashed));
            let id_token = axess_factors::jwt::encode(
                &Header::new(alg),
                &claims,
                &EncodingKey::from_secret(CLIENT_SECRET.as_bytes()).expect("an HMAC key"),
            )
            .expect("JWT encode");
            Mock::given(method("POST"))
                .and(path("/token"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "access_token": "mock-access-token",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "id_token": id_token,
                })))
                .up_to_n_times(1)
                .mount(&server)
                .await;
            let result = provider
                .exchange_code("code", "verifier".to_string(), "nonce".to_string(), None)
                .await;
            if accepted {
                if let Err(e) = result {
                    panic!("{alg:?} with the access token's at_hash: {e:?}");
                }
            } else {
                assert!(
                    matches!(&result, Err(OAuthError::IdTokenValidation(m)) if m.contains("at_hash claim does not match")),
                    "{alg:?} with another token's at_hash: {result:?}"
                );
            }
        }
    }
}

/// An IdP that advertises only `HS256` for ID tokens shares no algorithm
/// with any JWS policy: the build is refused, naming it.
#[tokio::test]
async fn an_idp_advertising_only_hs256_fails_the_build() {
    use axess_factors::oauth::OAuthError;
    let server = MockServer::start().await;
    let (_, jwk) = ed25519_jwk("ed-key");
    let builder = idp_builder(&server, &["HS256"], jwk).await;
    match builder.build() {
        Err(OAuthError::Config(message)) => assert!(message.contains("HS256"), "{message}"),
        other => panic!(
            "expected the build to be refused, got {:?}",
            other.map(|_| ())
        ),
    }
}

/// The same IdP builds when the provider allows ID tokens keyed by its
/// client secret.
#[tokio::test]
async fn an_idp_advertising_only_hs256_builds_when_the_provider_allows_it() {
    let server = MockServer::start().await;
    let (_, jwk) = ed25519_jwk("ed-key");
    idp_builder(&server, &["HS256"], jwk)
        .await
        .with_client_secret_id_tokens()
        .build()
        .expect("HS256 keyed by the client secret is allowed");
}

/// A provider discovered with an empty client secret has no key to check an
/// `HS*` ID token with: allowing them refuses the build.
#[tokio::test]
async fn client_secret_id_tokens_without_a_client_secret_fail_the_build() {
    use axess_factors::oauth::OAuthError;
    let server = MockServer::start().await;
    let (_, jwk) = ed25519_jwk("ed-key");
    match idp_builder_with_secret(&server, &["RS256", "HS256"], jwk, "")
        .await
        .with_client_secret_id_tokens()
        .build()
    {
        Err(OAuthError::Config(message)) => {
            assert!(message.contains("client secret"), "{message}");
        }
        other => panic!(
            "expected the build to be refused, got {:?}",
            other.map(|_| ())
        ),
    }
}
