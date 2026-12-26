//! A token exchange of a cloud on loopback.

use std::collections::HashMap;
use std::sync::Arc;

use axess::jwt::verifier::JwtVerifier;
use axum::Router;
use axum::extract::{Form, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;

/// Serves `AssumeRoleWithWebIdentity` until the process ends, and answers
/// with the URL of it: credentials for a token `verifier` accepts, a refusal
/// for any other.
pub async fn aws_sts(verifier: JwtVerifier) -> std::io::Result<String> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    let routes = Router::new()
        .route("/", post(assume_role))
        .with_state(Arc::new(verifier));
    tokio::spawn(async move { axum::serve(listener, routes).await });
    Ok(url)
}

async fn assume_role(
    State(verifier): State<Arc<JwtVerifier>>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let token = form.get("WebIdentityToken").cloned().unwrap_or_default();
    let Ok(verified) = verifier.verify::<serde_json::Value>(&token).await else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let subject = verified.sub.unwrap_or_default();
    format!(
        "<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult>\
         <SubjectFromWebIdentityToken>{subject}</SubjectFromWebIdentityToken>\
         <AssumedRoleUser><Arn>arn:aws:sts::123456789012:assumed-role/reader/worker</Arn>\
         <AssumedRoleId>AROAEXAMPLE:worker</AssumedRoleId></AssumedRoleUser>\
         <Credentials><AccessKeyId>ASIAEXAMPLE</AccessKeyId>\
         <SecretAccessKey>example-secret</SecretAccessKey>\
         <SessionToken>example-session</SessionToken>\
         <Expiration>2030-01-01T00:00:00Z</Expiration></Credentials>\
         </AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>"
    )
    .into_response()
}
