#![cfg(all(feature = "bearer", feature = "testing"))]
//! An issuer with no audience pin is warned about however it joins the
//! bearer configuration: at construction, through `with_issuer` and through
//! `push_issuer`. Its own test binary: these assertions read a thread-scoped
//! tracing capture, which sibling tests in a shared binary can disturb.

use std::sync::Arc;

use axess_clock::testing::MockClock;
use axess_factors::bearer::{BearerConfig, BearerIssuerConfig};
use axess_testing::mock_tracing::TracingCapture;
use jsonwebtoken::jwk::JwkSet;

const TARGET: &str = "axess::factors::bearer";

fn jwks() -> Arc<JwkSet> {
    Arc::new(JwkSet { keys: Vec::new() })
}

/// The issuers named by a warning about a missing audience pin.
fn warned_issuers(capture: &TracingCapture) -> Vec<String> {
    capture
        .events()
        .iter()
        .filter(|e| {
            e.target == TARGET
                && e.level == tracing::Level::WARN
                && e.message.contains("no audience pin")
        })
        .map(|e| {
            e.message
                .split_whitespace()
                .find_map(|word| word.strip_prefix("issuer="))
                .unwrap_or_default()
                .to_owned()
        })
        .collect()
}

#[test]
fn every_way_an_issuer_without_an_audience_pin_joins_is_warned_about() {
    let capture = TracingCapture::install();
    let mut config = BearerConfig::new(vec![
        BearerIssuerConfig::any_audience_dangerous("https://a.example.com", jwks()),
        BearerIssuerConfig::new("https://pinned.example.com", "api", jwks()),
    ])
    .with_clock(Arc::new(MockClock::at_reference()))
    .with_issuer(BearerIssuerConfig::any_audience_dangerous(
        "https://b.example.com",
        jwks(),
    ))
    .with_issuer(BearerIssuerConfig::new(
        "https://pinned.example.com",
        "jobs",
        jwks(),
    ));
    config.push_issuer(BearerIssuerConfig::any_audience_dangerous(
        "https://c.example.com",
        jwks(),
    ));
    config.push_issuer(BearerIssuerConfig::new(
        "https://pinned.example.com",
        "invoices",
        jwks(),
    ));
    assert_eq!(
        warned_issuers(&capture),
        [
            "https://a.example.com",
            "https://b.example.com",
            "https://c.example.com"
        ],
        "one warning per issuer with no pin, none for a pinned one"
    );
    assert_eq!(config.issuers().len(), 6);
}
