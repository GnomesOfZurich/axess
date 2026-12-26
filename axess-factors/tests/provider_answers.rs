#![cfg(feature = "oauth")]
//! What a discovered provider answers about itself, to which token of its
//! issuer it answers a logout, and where it sends a browser that signs out.

use axess_clock::Clock as _;
use axess_clock::testing::MockClock;
use axess_factors::egress::EgressPolicy;
use axess_factors::oauth::{OAuthError, OAuthProvider, OAuthProviderBuilder, OAuthProviderConfig};
use axess_testing::oauth_wiremock::{oauth_discovery_document, oauth_generate_rsa_keypair};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use wiremock::matchers::path;
use wiremock::{Mock, MockServer, ResponseTemplate};

const APP: &str = "https://app.example/signed-out";

/// A loopback identity provider with `extra` in its discovery document and
/// `keys` as its key set.
async fn idp(extra: serde_json::Value, keys: serde_json::Value) -> MockServer {
    let server = MockServer::start().await;
    let mut document = oauth_discovery_document(&server.uri());
    for (name, value) in extra.as_object().expect("an object") {
        document[name] = value.clone();
    }
    Mock::given(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(document))
        .mount(&server)
        .await;
    serve_keys(&server, keys).await;
    server
}

/// Serve `keys` as the key set, ahead of any served before.
async fn serve_keys(server: &MockServer, keys: serde_json::Value) {
    Mock::given(path("/jwks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "keys": keys })))
        .up_to_n_times(1)
        .mount(server)
        .await;
}

async fn discovered(server: &MockServer, clock: &MockClock) -> OAuthProviderBuilder {
    let _ = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().install_default();
    OAuthProviderConfig::discover_screened(
        "idp",
        &server.uri(),
        "client-1",
        "secret",
        "https://rp.example/callback",
        EgressPolicy::screened_allowing_loopback_http(),
    )
    .await
    .expect("discovery")
    .with_clock(Arc::new(clock.clone()))
}

#[tokio::test]
async fn a_provider_answers_with_what_it_was_discovered_and_built_with() {
    let clock = MockClock::at_reference();
    let named = idp(
        json!({
            "authorization_response_iss_parameter_supported": true,
            "dpop_signing_alg_values_supported": ["ES256"],
        }),
        json!([]),
    )
    .await;
    let set = discovered(&named, &clock)
        .await
        .with_scopes(vec!["openid".into(), "groups".into()])
        .with_ceremony_timeout(Duration::from_secs(900))
        .build()
        .expect("build");
    assert_eq!(set.issuer(), Some(named.uri().as_str()));
    assert_eq!(set.client_id(), Some("client-1"));
    assert_eq!(set.scopes(), ["openid", "groups"]);
    assert_eq!(set.ceremony_timeout(), Duration::from_secs(900));
    assert!(set.authorization_response_iss_required());
    assert!(set.binds_to_dpop());

    let silent = idp(json!({}), json!([])).await;
    let plain = discovered(&silent, &clock).await.build().expect("build");
    assert!(!plain.authorization_response_iss_required());
    assert!(!plain.binds_to_dpop());
    assert!(plain.fapi_config().is_none());
    assert!(!plain.authorization_response_jwt_required());
}

/// The browser is sent on after a sign-out only to an address on the list,
/// whole: a longer path or another host under the same start is dropped.
#[tokio::test]
async fn a_sign_out_goes_on_only_to_an_address_of_the_list() {
    let clock = MockClock::at_reference();
    let server = idp(json!({}), json!([])).await;
    let provider = discovered(&server, &clock)
        .await
        .with_end_session_endpoint("https://idp.example/logout")
        .with_allowed_post_logout_redirect_uris([APP])
        .build()
        .expect("build");
    let query = |redirect: &str| -> Vec<(String, String)> {
        provider
            .build_end_session_url(Some("hint-1"), Some(redirect), Some("s-1"))
            .expect("an end-session endpoint")
            .query_pairs()
            .into_owned()
            .collect()
    };
    let owned = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(name, value)| ((*name).into(), (*value).into()))
            .collect()
    };
    assert_eq!(
        query(APP),
        owned(&[
            ("id_token_hint", "hint-1"),
            ("post_logout_redirect_uri", APP),
            ("state", "s-1"),
        ])
    );
    for elsewhere in [
        "https://app.example/signed-out/more",
        "https://app.example.other.example/signed-out",
        "https://app.example/",
        "",
    ] {
        assert_eq!(
            query(elsewhere),
            owned(&[("id_token_hint", "hint-1"), ("state", "s-1")]),
            "{elsewhere}"
        );
    }
}

/// A logout token is one the issuer signed for this client, by a key of its
/// set: another token of the same key, and one of another key, is refused,
/// and a key the issuer rotated in is taken after a refresh.
#[tokio::test]
async fn a_logout_is_answered_only_to_a_logout_token_of_the_issuer() {
    let clock = MockClock::at_reference();
    let (first_der, first_jwk, first_kid) = oauth_generate_rsa_keypair();
    let (other_der, mut other_jwk, _) = oauth_generate_rsa_keypair();
    let other_kid = "rotated-in";
    other_jwk["kid"] = json!(other_kid);
    let server = idp(json!({}), json!([first_jwk])).await;
    let provider = discovered(&server, &clock).await.build().expect("build");

    let now = clock.now().unix_seconds();
    let token = |typ: &str, kid: &str, der: &[u8]| {
        let mut header = Header::new(Algorithm::RS256);
        header.typ = Some(typ.to_string());
        header.kid = Some(kid.to_string());
        let claims = json!({
            "iss": server.uri(), "aud": "client-1", "sub": "user-1",
            "iat": now, "exp": now + 120, "jti": "logout-1",
        });
        axess_factors::jwt::encode(&header, &claims, &EncodingKey::from_rsa_der(der))
            .expect("a token")
    };

    let payload = provider
        .verify_logout_jwt(&token("logout+jwt", &first_kid, &first_der))
        .expect("the issuer's own");
    assert_eq!(payload["sub"], "user-1");

    let of_another_type = token("dpop+jwt", &first_kid, &first_der);
    assert!(provider.verify_logout_jwt(&of_another_type).is_err());
    let forged = token("logout+jwt", &first_kid, &other_der);
    assert!(provider.verify_logout_jwt(&forged).is_err());

    let rotated = token("logout+jwt", other_kid, &other_der);
    assert!(matches!(
        provider.verify_logout_jwt(&rotated),
        Err(OAuthError::UnknownKid(kid)) if kid == other_kid
    ));
    serve_keys(&server, json!([other_jwk])).await;
    OAuthProvider::refresh_jwks(&provider)
        .await
        .expect("a refresh");
    let payload = provider.verify_logout_jwt(&rotated).expect("rotated in");
    assert_eq!(payload["jti"], "logout-1");
}
