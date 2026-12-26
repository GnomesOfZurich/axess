//! A token endpoint and the API its tokens are for, on loopback.

use std::collections::HashMap;
use std::sync::Arc;

use axess::jwt::verifier::JwtVerifier;
use axess::local_idp::{LocalIdpFixture, LocalIdpSigningKey};
use axum::extract::{Form, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::json;

/// A token endpoint and the API its tokens are for, on one loopback address.
pub struct Downstream {
    /// The token endpoint.
    pub token_url: String,
    /// The base of the API's URLs.
    pub api: String,
}

/// The one scope the token endpoint grants.
const SCOPE: &str = "https://api.downstream.example/.default";

/// A key with which the client `billing-api-prod` signs its assertions: what
/// the token endpoint knows of it, and the private key, PKCS#8 PEM.
pub fn client_key() -> Result<(LocalIdpFixture, String), Box<dyn std::error::Error>> {
    let pem = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?.serialize_pem();
    let key = LocalIdpSigningKey::from_ec_pem(&pem, "2026-10", jsonwebtoken::Algorithm::ES256)?;
    let registered = LocalIdpFixture::with_signing_key("billing-api-prod", key);
    Ok((registered, pem))
}

impl Downstream {
    /// Serves both until the process ends. The token endpoint grants the
    /// scope `https://api.downstream.example/.default` to the client
    /// `billing-api-prod`: by the secret `example-secret` in a Basic header,
    /// or by an assertion the key `registered` signed. The API answers `/data`
    /// to the token granted.
    pub async fn start(registered: Option<&LocalIdpFixture>) -> std::io::Result<Self> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let base = format!("http://{}", listener.local_addr()?);
        let token_url = format!("{base}/oauth/token");
        let assertions = registered.map(|client| {
            let verifier = JwtVerifier::new(client.jwks_handle())
                .with_issuer(client.issuer())
                .with_audience(token_url.clone());
            Arc::new(verifier)
        });
        let routes = Router::new()
            .route("/oauth/token", post(token))
            .with_state(assertions)
            .route("/data", get(data));
        tokio::spawn(async move { axum::serve(listener, routes).await });
        Ok(Self {
            token_url,
            api: base,
        })
    }
}

/// The grant to a client that authenticated.
async fn token(
    State(assertions): State<Option<Arc<JwtVerifier>>>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let known = match (&assertions, form.get("client_assertion")) {
        (Some(verifier), Some(assertion)) => verifier
            .verify::<serde_json::Value>(assertion)
            .await
            .is_ok(),
        // `billing-api-prod:example-secret`
        _ => has_authorization(
            &headers,
            "Basic YmlsbGluZy1hcGktcHJvZDpleGFtcGxlLXNlY3JldA==",
        ),
    };
    if !known {
        let refused = Json(json!({ "error": "invalid_client" }));
        return (StatusCode::UNAUTHORIZED, refused).into_response();
    }
    let granted = |name: &str, value: &str| form.get(name).is_some_and(|sent| sent == value);
    if !granted("grant_type", "client_credentials") || !granted("scope", SCOPE) {
        let refused = Json(json!({ "error": "invalid_scope" }));
        return (StatusCode::BAD_REQUEST, refused).into_response();
    }
    Json(json!({
        "access_token": "downstream-token",
        "token_type": "Bearer",
        "expires_in": 300,
    }))
    .into_response()
}

/// The API's one resource.
async fn data(headers: HeaderMap) -> Response {
    if has_authorization(&headers, "Bearer downstream-token") {
        "the report".into_response()
    } else {
        StatusCode::UNAUTHORIZED.into_response()
    }
}

fn has_authorization(headers: &HeaderMap, value: &str) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .is_some_and(|sent| sent == value)
}
