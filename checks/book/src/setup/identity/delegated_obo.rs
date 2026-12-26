//! A token service and a downstream on loopback, and the check of the listed
//! credential store.

use std::collections::HashMap;

use axum::extract::Form;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};

/// Holds the `DelegatedCredentialStore` a chapter lists to the library's,
/// whole.
#[macro_export]
macro_rules! same_credential_store {
    ($listed:ident) => {
        struct Held<S>(S);
        $crate::same_trait!(axess::delegated::stored::DelegatedCredentialStore => $listed as Held {
            async fn load(
                tenant: &TenantId,
                user: &UserId,
                provider: &str,
            ) -> Result<Option<StoredDelegation>, String>;
            async fn save(
                tenant: &TenantId,
                user: &UserId,
                credential: StoredDelegation,
            ) -> Result<(), String>;
            async fn save_if_unchanged(
                tenant: &TenantId,
                user: &UserId,
                expected: &StoredDelegation,
                replacement: StoredDelegation,
            ) -> Result<CredentialSwap, String>;
            async fn can_save() -> Result<(), String>;
            async fn revoke(tenant: &TenantId, user: &UserId, provider: &str) -> Result<(), String>;
        });
    };
}

/// A token service and the downstream its tokens are for, on one loopback
/// address.
pub struct Downstream {
    /// The token service's endpoint.
    pub token_endpoint: String,
    /// The base of the downstream's URLs.
    pub api: String,
}

impl Downstream {
    /// Serves both until the process ends. The token service exchanges the
    /// subject token `session-credential` of the client `example-api`, with
    /// the secret `example-secret`, for a token to the audience
    /// `https://api.example.org` with the scope `read:data`; the downstream
    /// answers `/data` to that token.
    pub async fn start() -> std::io::Result<Self> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let base = format!("http://{}", listener.local_addr()?);
        let routes = Router::new()
            .route("/token", post(exchange))
            .route("/data", get(data));
        tokio::spawn(async move { axum::serve(listener, routes).await });
        Ok(Self {
            token_endpoint: format!("{base}/token"),
            api: base,
        })
    }
}

/// The token service's one exchange.
async fn exchange(headers: HeaderMap, Form(form): Form<HashMap<String, String>>) -> Response {
    // `example-api:example-secret`
    let client = "Basic ZXhhbXBsZS1hcGk6ZXhhbXBsZS1zZWNyZXQ=";
    let expected = [
        (
            "grant_type",
            "urn:ietf:params:oauth:grant-type:token-exchange",
        ),
        ("subject_token", "session-credential"),
        (
            "subject_token_type",
            "urn:ietf:params:oauth:token-type:access_token",
        ),
        ("audience", "https://api.example.org"),
        ("scope", "read:data"),
    ];
    let as_expected = expected
        .iter()
        .all(|(name, value)| form.get(*name).is_some_and(|sent| sent == value));
    if !as_expected || !has_authorization(&headers, client) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    Json(serde_json::json!({
        "access_token": "downstream-token",
        "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
        "token_type": "Bearer",
        "expires_in": 300,
    }))
    .into_response()
}

/// The downstream's one resource.
async fn data(headers: HeaderMap) -> Response {
    if has_authorization(&headers, "Bearer downstream-token") {
        "the user's data".into_response()
    } else {
        StatusCode::UNAUTHORIZED.into_response()
    }
}

fn has_authorization(headers: &HeaderMap, value: &str) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .is_some_and(|sent| sent == value)
}
