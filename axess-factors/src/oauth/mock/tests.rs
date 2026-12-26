//! Tests of the mock OAuth provider.

use super::*;

fn payload_of(token: &str) -> serde_json::Value {
    MockOAuthProvider::new("any")
        .verify_logout_jwt(token)
        .unwrap()
}

#[test]
fn logout_token_iat_comes_from_the_injected_clock() {
    let clock = axess_clock::testing::MockClock::at_reference();
    let start = clock.now().unix_seconds();
    let provider = MockOAuthProvider::new("idp").with_clock(Arc::new(clock.clone()));

    let first = payload_of(&provider.mock_logout_token(Some("u"), None));
    assert_eq!(first["iat"], start);

    clock.advance_secs(90);
    let later = payload_of(&provider.mock_logout_token(Some("u"), None));
    assert_eq!(later["iat"], start + 90);
}

/// A login is recorded under the `iss` of its ID token when a tenant
/// brought the provider, and the provider's logout token names that
/// issuer: without `iss` in the claims such a token ends nothing.
#[tokio::test]
async fn the_claims_carry_the_issuer_the_logout_token_names() {
    let provider = MockOAuthProvider::new("idp")
        .with_issuer("https://login.example.org")
        .with_user("alice", "a@example.com", vec!["staff"], vec![]);
    let claims = provider
        .exchange_code("code", String::new(), String::new(), None)
        .await
        .expect("a user is configured");

    let logout = payload_of(&provider.mock_logout_token(Some("alice"), None));
    assert_eq!(claims.additional_claims["iss"], logout["iss"]);
    assert_eq!(
        claims.additional_claims["groups"],
        serde_json::json!(["staff"])
    );
}

/// The authorization URL comes back as named fields: the state and nonce
/// are in the URL, and the verifier is not.
#[test]
fn the_authorization_url_result_names_its_fields() {
    let provider = MockOAuthProvider::new("idp");
    let rng = axess_rng::testing::MockRng::new(5);
    let auth = provider
        .build_auth_url(&OAuthLoginOptions::default(), &rng)
        .unwrap();
    let query = auth.url.query().unwrap_or_default().to_owned();
    assert!(
        query.contains(&format!("state={}", auth.csrf_state)),
        "{query}"
    );
    assert!(query.contains(&format!("nonce={}", auth.nonce)), "{query}");
    assert!(!query.contains(&auth.pkce_verifier));
    let shown = format!("{auth:?}");
    assert!(!shown.contains(&auth.pkce_verifier), "{shown}");
}

/// `fetch_userinfo` and `refresh_token` on the trait check `sub`; the
/// unchecked forms are the ones that do not.
#[tokio::test]
async fn userinfo_and_refresh_check_the_subject_by_default() {
    let provider =
        MockOAuthProvider::new("idp").with_user("alice", "a@example.com", vec![], vec![]);

    assert!(provider.fetch_userinfo("tok", "alice", None).await.is_ok());
    assert!(matches!(
        provider.fetch_userinfo("tok", "mallory", None).await,
        Err(OAuthError::SubjectMismatch)
    ));
    assert_eq!(
        provider
            .fetch_userinfo_unchecked("tok", None)
            .await
            .unwrap()
            .sub,
        "alice"
    );

    assert!(
        provider
            .refresh_token("rt", "alice", None, None)
            .await
            .is_ok()
    );
    let refused = provider.refresh_token("rt", "mallory", None, None).await;
    assert!(
        matches!(refused, Err(OAuthError::IdTokenValidation(_))),
        "{refused:?}"
    );
    assert!(
        provider
            .refresh_token_unchecked("rt", None, None)
            .await
            .is_ok()
    );
}

#[test]
fn two_logout_tokens_in_one_second_have_different_jtis() {
    let clock = axess_clock::testing::MockClock::at_reference();
    let iat = clock.now().unix_seconds();
    let provider = MockOAuthProvider::new("idp").with_clock(Arc::new(clock));

    let a = payload_of(&provider.mock_logout_token(Some("u"), None));
    let b = payload_of(&provider.mock_logout_token(Some("u"), None));
    assert_eq!(a["jti"], format!("mock-jti-{iat}-1"));
    assert_eq!(b["jti"], format!("mock-jti-{iat}-2"));
}

#[test]
fn build_claims_omits_groups_key_when_user_groups_empty() {
    let provider =
        MockOAuthProvider::new("google").with_user("user-1", "alice@example.com", vec![], vec![]);
    let claims = provider.build_claims(false).unwrap();
    let additional = claims
        .additional_claims
        .as_object()
        .expect("additional_claims must be an object");
    assert!(
        !additional.contains_key("groups"),
        "empty user.groups must not insert the 'groups' key"
    );
}

#[test]
fn build_claims_inserts_groups_key_when_user_groups_present() {
    let provider = MockOAuthProvider::new("google").with_user(
        "user-1",
        "alice@example.com",
        vec!["engineers"],
        vec![],
    );
    let claims = provider.build_claims(false).unwrap();
    let additional = claims
        .additional_claims
        .as_object()
        .expect("additional_claims must be an object");
    let groups = additional
        .get("groups")
        .expect("'groups' key must be present");
    let arr = groups.as_array().expect("'groups' must be an array");
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0], "engineers");
}

#[test]
fn build_claims_omits_roles_key_when_user_roles_empty() {
    let provider =
        MockOAuthProvider::new("google").with_user("user-1", "alice@example.com", vec![], vec![]);
    let claims = provider.build_claims(false).unwrap();
    let additional = claims
        .additional_claims
        .as_object()
        .expect("additional_claims must be an object");
    assert!(
        !additional.contains_key("roles"),
        "empty user.roles must not insert the 'roles' key"
    );
}

#[test]
fn build_claims_inserts_roles_key_when_user_roles_present() {
    let provider = MockOAuthProvider::new("google").with_user(
        "user-1",
        "alice@example.com",
        vec![],
        vec!["admin"],
    );
    let claims = provider.build_claims(false).unwrap();
    let additional = claims
        .additional_claims
        .as_object()
        .expect("additional_claims must be an object");
    let roles = additional
        .get("roles")
        .expect("'roles' key must be present");
    let arr = roles.as_array().expect("'roles' must be an array");
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0], "admin");
}

#[test]
fn scopes_returns_default_oidc_scopes() {
    let provider = MockOAuthProvider::new("google");
    let scopes: Vec<&str> = provider.scopes().iter().map(|s| s.as_str()).collect();
    assert_eq!(scopes, vec!["openid", "email", "profile"]);
}

#[test]
fn ceremony_timeout_returns_configured_value() {
    let provider =
        MockOAuthProvider::new("google").with_ceremony_timeout(std::time::Duration::from_secs(123));
    assert_eq!(
        provider.ceremony_timeout(),
        std::time::Duration::from_secs(123)
    );
}

#[test]
fn ceremony_timeout_default_is_600_seconds() {
    let provider = MockOAuthProvider::new("google");
    assert_eq!(
        provider.ceremony_timeout(),
        std::time::Duration::from_secs(600)
    );
}
