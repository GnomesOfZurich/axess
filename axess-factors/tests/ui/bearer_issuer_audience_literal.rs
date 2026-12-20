// `BearerIssuerConfig`'s audience is private: an issuer that accepts any
// audience is built only by `BearerIssuerConfig::any_audience_dangerous`.
use axess_factors::bearer::{Audience, BearerIssuerConfig};
use jsonwebtoken::jwk::JwkSet;
use std::sync::Arc;

fn main() {
    let _ = BearerIssuerConfig {
        issuer: "https://idp.example.com".to_owned(),
        audience: Audience::AnyDangerous,
        jwks: Arc::new(JwkSet { keys: Vec::new() }),
        extra_claims: Vec::new(),
    };
}
