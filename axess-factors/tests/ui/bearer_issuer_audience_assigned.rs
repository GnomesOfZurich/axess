// `BearerIssuerConfig`'s audience is private: a pinned issuer cannot be
// switched to any audience after it was built.
use axess_factors::bearer::{Audience, BearerIssuerConfig};
use jsonwebtoken::jwk::JwkSet;
use std::sync::Arc;

fn main() {
    let mut issuer = BearerIssuerConfig::new(
        "https://idp.example.com",
        "api",
        Arc::new(JwkSet { keys: Vec::new() }),
    );
    issuer.audience = Audience::AnyDangerous;
}
