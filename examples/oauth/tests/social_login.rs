//! A provider without OIDC signs a user in through the same three calls as an
//! OIDC one, held to the same state, claim lock and tenant.

use axess::SystemRng;
use axess::authn::{
    AuthnError, AuthnService, EntityState, RequestAuthnService, Tenant, TenantId, User, UserId,
    ZeroizedString,
};
use axess::federation::oauth::{EgressPolicy, OAuthCallbackRoute, OAuthError, OAuthLoginOptions};
use axess::social::{SocialClaims, SocialError, SocialProvider, SocialProviderConfig};
use axess::testing::{MockClock, MockFactorStore, MockIdentityStore};
use axess_core::testing::test_session;
use axess_example_oauth::social_login::SocialLogin;
use std::collections::HashMap;
use std::sync::Arc;
use wiremock::matchers::{body_string_contains, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const PROVIDER: &str = "code-host";
const ISSUER: &str = "https://code-host.example.com";

type Service = AuthnService<MockIdentityStore, MockFactorStore>;

/// A provider that answers one code, for the user whose id is 7.
async fn provider() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("code=good"))
        .and(body_string_contains("code_verifier="))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "opaque", "token_type": "bearer",
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/user"))
        .and(header("authorization", "Bearer opaque"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({"id": 7, "name": "Sam Sample"})),
        )
        .mount(&server)
        .await;
    server
}

fn mapper(raw: &serde_json::Value) -> Result<SocialClaims, SocialError> {
    let id = raw["id"]
        .as_i64()
        .ok_or_else(|| SocialError::ClaimMapping("missing numeric `id`".into()))?;
    Ok(SocialClaims {
        subject: id.to_string(),
        email: None,
        email_verified: false,
        display_name: raw["name"].as_str().map(String::from),
        raw: raw.clone(),
    })
}

fn service(server: &MockServer) -> Service {
    axess::tls::install_default_provider().expect("the default provider is in force");
    let social = SocialProvider::new_screened(
        SocialProviderConfig {
            name: PROVIDER.into(),
            authorization_endpoint: format!("{}/authorize", server.uri()),
            token_endpoint: format!("{}/token", server.uri()),
            userinfo_endpoint: format!("{}/user", server.uri()),
            client_id: "example-api".into(),
            client_secret: ZeroizedString::new("secret"),
            redirect_uri: "https://app.example.com/callback".into(),
            scopes: vec!["read:user".into()],
        },
        mapper,
        EgressPolicy::screened_allowing_loopback_http(),
    )
    .expect("a loopback provider is allowed here");
    let (tenant, user) = (tenant(), user());
    let clock = Arc::new(MockClock::at_reference());
    AuthnService::builder(
        MockIdentityStore::new()
            .with_clock(clock.clone())
            .with_tenant(tenant)
            .with_user(user),
        MockFactorStore::new(),
    )
    .with_clock(clock)
    .with_oauth_provider(SocialLogin {
        issuer: ISSUER.into(),
        provider: social,
    })
    .build()
}

fn tenant_id() -> TenantId {
    TenantId::try_new("00000000-0000-0000-0000-000000000010").expect("tenant id")
}

fn tenant() -> Tenant {
    Tenant::new(
        tenant_id().to_string(),
        "acme",
        "Acme",
        EntityState::Active,
        UserId::system(),
        MockClock::reference_time(),
    )
    .expect("tenant")
}

fn user() -> User {
    User::new(
        "00000000-0000-0000-0000-000000000011",
        tenant_id().to_string(),
        "sam",
        "Sam Sample",
        EntityState::Active,
        UserId::system(),
        MockClock::reference_time(),
    )
    .expect("user")
}

/// Begin in `tenant` and answer the state the provider would echo.
async fn begin(
    authn: &RequestAuthnService<MockIdentityStore, MockFactorStore>,
    tenant: &TenantId,
    session: &axess::AuthSession,
) -> String {
    let (url, _) = authn
        .begin_oauth_login_in_tenant(PROVIDER, &OAuthLoginOptions::default(), tenant, session)
        .await
        .expect("the login begins");
    let query: HashMap<String, String> = url.query_pairs().into_owned().collect();
    assert_eq!(query["scope"], "read:user");
    query["state"].clone()
}

#[tokio::test]
async fn a_social_login_ends_in_a_session() {
    let server = provider().await;
    let service = service(&server);
    let authn = service.without_client();
    let session = test_session();

    let state = begin(&authn, &tenant_id(), &session).await;
    let claims = authn
        .finish_oauth_login(
            OAuthCallbackRoute::global(PROVIDER),
            "good",
            &state,
            None,
            &session,
        )
        .await
        .expect("the callback is accepted");
    assert_eq!(
        (claims.subject.as_str(), &*claims.provider),
        ("7", PROVIDER)
    );
    assert_eq!(claims.additional_claims["iss"], ISSUER);
    assert!(!session.is_authenticated().await, "claims sign no one in");

    authn
        .complete_oauth_login(&user(), &claims, &session)
        .await
        .expect("the login completes");
    assert_eq!(session.user_id().await, Some(user().id));
}

#[tokio::test]
async fn another_state_is_refused_before_the_code_is_spent() {
    let server = provider().await;
    let service = service(&server);
    let authn = service.without_client();
    let session = test_session();
    begin(&authn, &tenant_id(), &session).await;

    let refused = authn
        .finish_oauth_login(
            OAuthCallbackRoute::global(PROVIDER),
            "good",
            "another-state",
            None,
            &session,
        )
        .await;

    assert!(
        matches!(refused, Err(OAuthError::CsrfMismatch)),
        "{refused:?}"
    );
    let requests = server.received_requests().await.expect("recorded");
    assert!(requests.is_empty(), "the provider was asked: {requests:?}");
}

#[tokio::test]
async fn claims_the_login_did_not_return_do_not_complete() {
    let server = provider().await;
    let service = service(&server);
    let authn = service.without_client();
    let session = test_session();
    let state = begin(&authn, &tenant_id(), &session).await;
    let mut claims = authn
        .finish_oauth_login(
            OAuthCallbackRoute::global(PROVIDER),
            "good",
            &state,
            None,
            &session,
        )
        .await
        .expect("the callback is accepted");
    claims.subject = "8".into();

    let refused = authn.complete_oauth_login(&user(), &claims, &session).await;

    assert!(matches!(refused, Err(AuthnError::NoFlow)), "{refused:?}");
    assert!(!session.is_authenticated().await);
}

#[tokio::test]
async fn a_user_of_another_tenant_does_not_complete() {
    let server = provider().await;
    let service = service(&server);
    let authn = service.without_client();
    let session = test_session();
    let state = begin(&authn, &tenant_id(), &session).await;
    let claims = authn
        .finish_oauth_login(
            OAuthCallbackRoute::global(PROVIDER),
            "good",
            &state,
            None,
            &session,
        )
        .await
        .expect("the callback is accepted");
    let mut stranger = user();
    stranger.tenant_id = TenantId::new(&SystemRng);

    let refused = authn
        .complete_oauth_login(&stranger, &claims, &session)
        .await;

    assert!(
        matches!(refused, Err(AuthnError::CrossTenant)),
        "{refused:?}"
    );
    assert!(!session.is_authenticated().await);
}
