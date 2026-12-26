//! The token services of the three clouds, on loopback, each with one trust
//! configured in it.

use std::collections::HashMap;

use axum::extract::{Form, Path};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router, routing::post};
use serde_json::{Value, json};

/// The workload's own token, the one every service of [`Clouds`] trusts.
pub const TOKEN: &str = "workload-token";

/// The token services of the three clouds, on one loopback address.
pub struct Clouds {
    base: String,
}

impl Clouds {
    /// Serves them until the process ends. Each trusts [`TOKEN`] for one role:
    /// at AWS `billing-api-prod`, at GCP the provider `external-oidc` of the
    /// pool `axess` and the service account `billing-api`, at Azure the
    /// application `11111111-1111-1111-1111-111111111111`.
    pub async fn start() -> std::io::Result<Self> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let base = format!("http://{}", listener.local_addr()?);
        let routes = Router::new()
            .route("/aws", post(aws))
            .route("/gcp", post(gcp))
            .route("/v1/projects/-/serviceAccounts/{call}", post(gcp_account))
            .route("/azure", post(azure));
        tokio::spawn(async move { axum::serve(listener, routes).await });
        Ok(Self { base })
    }

    /// The endpoint of AWS STS.
    pub fn aws(&self) -> String {
        format!("{}/aws", self.base)
    }

    /// The endpoint of the token exchange at GCP.
    pub fn gcp(&self) -> String {
        format!("{}/gcp", self.base)
    }

    /// The base of GCP's IAM Credentials API.
    pub fn gcp_accounts(&self) -> String {
        self.base.clone()
    }

    /// The token endpoint of the Azure tenant.
    pub fn azure(&self) -> String {
        format!("{}/azure", self.base)
    }
}

/// Whether `form` holds each of `expected`.
fn holds(form: &HashMap<String, String>, expected: &[(&str, &str)]) -> bool {
    expected
        .iter()
        .all(|(name, value)| form.get(*name).is_some_and(|sent| sent == value))
}

fn refused(error: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": error }))).into_response()
}

/// `AssumeRoleWithWebIdentity`: the trust policy of one role.
async fn aws(Form(form): Form<HashMap<String, String>>) -> Response {
    let trusted = [
        ("Action", "AssumeRoleWithWebIdentity"),
        ("RoleArn", "arn:aws:iam::123456789012:role/billing-api-prod"),
        ("WebIdentityToken", TOKEN),
    ];
    if !holds(&form, &trusted) {
        let body = "<ErrorResponse><Error><Type>Sender</Type><Code>AccessDenied</Code>\
                    <Message>Not authorized to perform sts:AssumeRoleWithWebIdentity</Message>\
                    </Error></ErrorResponse>";
        return (StatusCode::FORBIDDEN, body).into_response();
    }
    "<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult>\
     <SubjectFromWebIdentityToken>billing</SubjectFromWebIdentityToken>\
     <AssumedRoleUser>\
     <Arn>arn:aws:sts::123456789012:assumed-role/billing-api-prod/billing-api</Arn>\
     <AssumedRoleId>EXAMPLEROLE:billing-api</AssumedRoleId></AssumedRoleUser>\
     <Credentials><AccessKeyId>EXAMPLEKEY</AccessKeyId>\
     <SecretAccessKey>example-secret</SecretAccessKey>\
     <SessionToken>example-session</SessionToken>\
     <Expiration>2030-01-01T00:00:00Z</Expiration></Credentials>\
     </AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>"
        .into_response()
}

/// The token exchange at GCP, for one provider of one pool.
async fn gcp(Form(form): Form<HashMap<String, String>>) -> Response {
    let provider = "//iam.googleapis.com/projects/123456789/locations/global/\
                    workloadIdentityPools/axess/providers/external-oidc";
    if !holds(&form, &[("audience", provider), ("subject_token", TOKEN)]) {
        return refused("invalid_target");
    }
    Json(json!({
        "access_token": "federated-token",
        "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
        "token_type": "Bearer",
        "expires_in": 3600,
    }))
    .into_response()
}

/// The impersonation of one service account at GCP.
async fn gcp_account(Path(call): Path<String>, headers: HeaderMap, body: Json<Value>) -> Response {
    let known = call == "billing-api@my-project.iam.gserviceaccount.com:generateAccessToken";
    let caller = headers.get("authorization");
    if !known || caller.is_none_or(|sent| sent != "Bearer federated-token") {
        return StatusCode::FORBIDDEN.into_response();
    }
    if body["scope"][0].as_str().is_none() {
        return refused("INVALID_ARGUMENT");
    }
    Json(json!({
        "accessToken": "service-account-token",
        "expireTime": "2030-01-01T00:00:00Z",
    }))
    .into_response()
}

/// The federated credential of one application at Azure.
async fn azure(Form(form): Form<HashMap<String, String>>) -> Response {
    let trusted = [
        ("grant_type", "client_credentials"),
        ("client_id", "11111111-1111-1111-1111-111111111111"),
        ("client_assertion", TOKEN),
        ("scope", "https://storage.azure.com/.default"),
    ];
    if !holds(&form, &trusted) {
        return refused("invalid_client");
    }
    Json(json!({
        "access_token": "storage-token",
        "token_type": "Bearer",
        "expires_in": 3600,
    }))
    .into_response()
}
