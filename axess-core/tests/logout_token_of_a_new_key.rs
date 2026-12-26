//! A logout token signed by a key the provider published moments after the key
//! set was last fetched.

#![cfg(all(feature = "oauth", feature = "testing", feature = "memory"))]

use std::sync::Arc;

use axess_core::federation::backchannel_logout::{BackChannelLogoutHandler, LogoutParams};
use axess_core::federation::sid_map::SidMap;
use axess_core::session::store::{
    MemorySessionRegistry, SessionRegistryAdapter, SessionRegistryHandle,
};
use axess_core::testing::fixtures as common;
use axess_factors::oauth::{OAuthProvider, OAuthProviderConfig};
use axum::extract::{Form, State};
use axum::response::IntoResponse;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::json;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn post(handler: &BackChannelLogoutHandler, logout_token: String) -> u16 {
    BackChannelLogoutHandler::handle_backchannel_logout(
        State(handler.clone()),
        Form(LogoutParams { logout_token }),
    )
    .await
    .into_response()
    .status()
    .as_u16()
}

/// An RSA key and its JWK under `kid`.
fn rsa_key(kid: &str) -> (Vec<u8>, serde_json::Value) {
    use rsa::{pkcs1::EncodeRsaPrivateKey, traits::PublicKeyParts};
    let key = rsa::PrivateKey::new(&mut getrandom::SysRng, 2048).expect("key");
    let der = key.to_pkcs1_der().expect("der").as_bytes().to_vec();
    let public = key.to_public_key();
    let jwk = json!({
        "kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid,
        "n": URL_SAFE_NO_PAD.encode(public.n_bytes()),
        "e": URL_SAFE_NO_PAD.encode(public.e_bytes()),
    });
    (der, jwk)
}

fn signed(issuer: &str, kid: &str, der: &[u8], sid: &str, jti: &str) -> String {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(kid.into());
    let claims = json!({
        "iss": issuer, "aud": "client", "iat": common::start().unix_seconds(),
        "exp": common::start().unix_seconds() + 120,
        "jti": jti, "sid": sid,
        "events": { "http://schemas.openid.net/event/backchannel-logout": {} },
    });
    let key = EncodingKey::from_rsa_der(der);
    axess_factors::jwt::encode(&header, &claims, &key).expect("signed")
}

async fn publish(server: &MockServer, keys: serde_json::Value) {
    server.reset().await;
    let issuer = server.uri();
    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": format!("{issuer}/token"),
            "jwks_uri": format!("{issuer}/jwks"),
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
        })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/jwks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "keys": keys })))
        .mount(server)
        .await;
}

/// The key set was fetched moments ago, on the word of a token anyone can
/// post, and the provider has published a new key since. Its logout token names
/// that key, which the endpoint does not look for so soon after a fetch: it
/// knows nothing of the token, and asks for it again.
#[tokio::test]
async fn a_token_whose_key_was_not_looked_for_is_asked_for_again() {
    axess_core::tls::install_default_provider().expect("provider");
    let server = MockServer::start().await;
    let issuer = server.uri();
    let (_, old) = rsa_key("old");
    let (new_der, new) = rsa_key("new");
    let (stranger, _) = rsa_key("stranger");
    publish(&server, json!([old])).await;
    let clock = common::test_clock();
    let provider = OAuthProviderConfig::discover_screened(
        "idp",
        &issuer,
        "client",
        "secret",
        "http://localhost:3000/callback",
        axess_factors::egress::EgressPolicy::screened_allowing_loopback_http(),
    )
    .await
    .expect("discovery")
    .with_clock(Arc::new(clock.clone()))
    .build()
    .expect("build");
    let registry = MemorySessionRegistry::new().with_clock(Arc::new(clock.clone()));
    let handle: Arc<dyn SessionRegistryHandle> = Arc::new(SessionRegistryAdapter(registry));
    let providers: Vec<Arc<dyn OAuthProvider>> = vec![Arc::new(provider)];
    let handler = BackChannelLogoutHandler::new(
        &providers,
        handle.clone(),
        SidMap::new(),
        Arc::new(clock.clone()),
    )
    .expect("handler");

    // Anyone: signed by a key of the sender's own, under a made-up `kid`.
    let junk = signed(&issuer, "made-up", &stranger, "x", "junk");
    assert_ne!(post(&handler, junk).await, 200);

    publish(&server, json!([old, new])).await;
    clock.advance_secs(30);
    let token = signed(&issuer, "new", &new_der, "s1", "j1");
    let answer = post(&handler, token.clone()).await;

    // The token is good: it verifies as soon as the key is looked for.
    clock.advance_secs(31);
    let later = post(&handler, token).await;
    assert_eq!(later, 200, "the same token, later");
    assert_eq!(answer, 503, "the key was not looked for: ask again");
}
