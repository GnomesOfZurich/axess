// A tenant source implements `provider_with_kind`, which answers a
// tenant's provider and the kind its logins record from one read. A source
// that answers them only apart, as this one does, would let a change of the
// tenant's configuration between the two reads have an audit row or a
// session name a kind the provider it reached was not configured with, so
// the compiler must refuse it.
use std::sync::Arc;

use axess_core::authn::factor::FederatedProvider;
use axess_core::authn::ids::TenantId;
use axess_core::federation::oauth_tenant::{
    IssuerFuture, IssuerProviders, KindFuture, ProviderFuture, TenantOAuthProviders,
};
use axess_factors::oauth::OAuthProvider;

struct ReadApart;

impl TenantOAuthProviders for ReadApart {
    fn provider<'a>(&'a self, _: &'a TenantId, _: &'a str) -> ProviderFuture<'a> {
        Box::pin(async { Ok(None) })
    }
    fn provider_kind<'a>(&'a self, _: &'a TenantId, name: &'a str) -> KindFuture<'a> {
        Box::pin(std::future::ready(FederatedProvider::Custom(
            name.to_string(),
        )))
    }
    fn providers_for_issuer<'a>(&'a self, _: &'a str) -> IssuerFuture<'a> {
        Box::pin(async { Ok(IssuerProviders::default()) })
    }
    fn built_providers(&self) -> Vec<Arc<dyn OAuthProvider>> {
        Vec::new()
    }
}

fn main() {}
