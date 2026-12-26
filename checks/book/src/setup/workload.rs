//! What the chapters under `docs/workload-identity/` leave out: a registry of
//! tenants and the tokens of an issuer, and in the modules the certificates of
//! a trust domain, the services the outbound chapters call and a node with a
//! SPIRE agent.

use std::collections::HashMap;

use axess::authn::TenantId;
use axess::local_idp::{LocalIdpFixture, MintClaims};
use axess::testing::Shift as _;
use axess::{Clock, SignedDuration, SystemClock};
use axum::Router;
use axum::http::Request;
use tower::ServiceExt as _;

pub mod clouds;
pub mod downstream;
#[cfg(unix)]
pub mod spire;
pub mod tls;

/// The registry of an application with one tenant, `acme`, which its workloads
/// name `slug`.
pub fn tenants(slug: &str) -> HashMap<String, TenantId> {
    HashMap::from([(slug.to_owned(), axess::testing::tenant("acme"))])
}

/// A token of `issuer` for `audience`, valid for five minutes from now, with
/// the subject `sub` and the object `claims` beside the registered claims.
pub fn minted(
    issuer: &LocalIdpFixture,
    audience: &str,
    sub: &str,
    claims: serde_json::Value,
) -> String {
    let now = SystemClock.now();
    let mut claimed = MintClaims::new(sub, now.plus(SignedDuration::minutes(5)))
        .with_audience(audience)
        .with_issued_at(now);
    if let serde_json::Value::Object(custom) = claims {
        claimed.custom = custom;
    }
    issuer.mint(&claimed)
}

/// The issuer of the trust domain `prod.example.com` and the JWT-SVID it minted
/// for `spiffe://prod.example.com/billing/acme`, to be presented to
/// `https://api.example.com`. It names the tenant of [`tenants`]`("acme")`.
pub fn billing_svid() -> (LocalIdpFixture, String) {
    let issuer = LocalIdpFixture::new("https://spire.prod.example.com");
    let token = minted(
        &issuer,
        "https://api.example.com",
        "spiffe://prod.example.com/billing/acme",
        serde_json::json!({ "tid": axess::testing::tenant("acme") }),
    );
    (issuer, token)
}

/// What `app` answers to `request`: the status and the body.
pub async fn answer(
    app: &Router,
    request: Request<axum::body::Body>,
) -> Result<(u16, String), Box<dyn std::error::Error>> {
    let answer = app.clone().oneshot(request).await?;
    let status = answer.status().as_u16();
    let body = axum::body::to_bytes(answer.into_body(), 4096).await?;
    Ok((status, String::from_utf8(body.to_vec())?))
}
