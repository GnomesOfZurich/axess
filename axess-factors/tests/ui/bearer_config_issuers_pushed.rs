// `BearerConfig`'s issuer list is private: an issuer joins it through
// `BearerConfig::new`, `with_issuer` or `push_issuer`, each of which warns
// about one with no audience pin.
use axess_factors::bearer::{BearerConfig, BearerIssuerConfig};

fn add(config: &mut BearerConfig, issuer: BearerIssuerConfig) {
    config.issuers.push(issuer);
}

fn main() {
    let _ = add;
}
