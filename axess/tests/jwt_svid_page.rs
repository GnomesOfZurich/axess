//! The wiring of *Inbound: JWT-SVID* (`docs/workload-identity/jwt-svid.md`),
//! compiled: the resolver as a workload step under the stack's workload
//! check, with the page's placeholder (`bearer_from`) given a body of its
//! own.

#![cfg(feature = "jwt-svid")]

use std::sync::Arc;

use axess::client_address::TrustedProxies;
use axess::jwt::svid::JwtSvidResolver;
use axess::jwt::verifier::JwtVerifier;
use axess::{AuthStack, Edge, Presented, Sessionless, Stacked, WorkloadSteps, level};
use axess_core::principal::AuthWorkloadPrincipal;
use axess_identity::{TenantId, TrustDomain};
use axum::Router;
use axum::http::HeaderMap;
use axum::routing::get;

fn bearer_from(headers: &HeaderMap) -> Option<String> {
    let value = headers.get("authorization")?.to_str().ok()?;
    value.strip_prefix("Bearer ").map(str::to_owned)
}

async fn report(workload: AuthWorkloadPrincipal) -> String {
    format!("hello, {}", workload.workload_id)
}

/// "Wiring the resolver": the routes only workloads call.
fn services(
    verifier: Arc<JwtVerifier>,
    trust_domain: TrustDomain,
    acme: TenantId,
) -> Router<Stacked<Sessionless>> {
    let stack = AuthStack::new((), Edge::new(TrustedProxies::default()));
    let svid = WorkloadSteps::new(move |presented: &Presented<'_>| {
        let token = bearer_from(presented.headers())?;
        Some(
            JwtSvidResolver::new(verifier.clone(), trust_domain.clone(), token)
                .with_tenant_lookup(move |slug| (slug == "acme").then_some(acme)),
        )
    });
    let services: Router<Stacked<level::Workload>> = Router::new().route("/report", get(report));
    stack.workloads(svid, services)
}

#[test]
fn the_jwt_svid_page_composes() {
    let _ = services;
}
