#![cfg(feature = "bearer")]
//! A bearer token whose payload nests JSON texts in string values under
//! serde_json's private `RawValue` key, as deep as the token size limit
//! allows. The payload is read to find its issuer before any signature is
//! checked, from a request that needs no session. The `bearer` feature
//! turns on serde_json's `raw_value` feature through axum's `json`, under
//! which serde_json before 1.0.157 read each nested text by recursion past
//! its depth limit. The token is refused as malformed on a stack the size
//! of a Tokio worker's.

use axess_clock::testing::MockClock;
use axess_factors::bearer::{BearerConfig, BearerError, validate_bearer_token};
use axess_factors::jwt::claims::MAX_JWT_BYTES;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use std::sync::Arc;

/// The stack of a Tokio worker thread, on which a handler and the layers
/// around it run.
const STACK_BYTES: usize = 2 * 1024 * 1024;

/// A JSON object that holds, under serde_json's private `RawValue` key, a
/// text that opens 126 arrays around the next such object, `layers` deep.
/// The arrays are left open: a reader descends through them before it could
/// find that they never close.
fn nested_raw_value(layers: usize) -> String {
    let mut nested = "1".to_owned();
    for _ in 0..layers {
        let text = format!("{}{nested}", "[".repeat(126))
            .replace('\\', "\\u005c")
            .replace('"', "\\u0022");
        nested = format!(r#"{{"$serde_json::private::RawValue":"{text}"}}"#);
    }
    nested
}

/// A token whose payload is [`nested_raw_value`] with as many layers as
/// [`MAX_JWT_BYTES`] admits.
fn deepest_token_within_the_limit() -> String {
    let token = |layers| {
        format!(
            "e30.{}.c2ln",
            URL_SAFE_NO_PAD.encode(nested_raw_value(layers))
        )
    };
    let layers = (1..)
        .take_while(|&layers| token(layers).len() <= MAX_JWT_BYTES)
        .last()
        .expect("one layer fits");
    token(layers)
}

#[test]
fn a_payload_nesting_raw_value_keys_is_refused_as_malformed_on_a_worker_stack() {
    let header = format!("Bearer {}", deepest_token_within_the_limit());
    let config = BearerConfig::new(Vec::new()).with_clock(Arc::new(MockClock::at_reference()));
    let verdict = std::thread::Builder::new()
        .stack_size(STACK_BYTES)
        .spawn(move || validate_bearer_token(Some(&header), &config).map(|_| ()))
        .expect("a thread starts")
        .join()
        .expect("the check does not panic");
    assert!(
        matches!(verdict, Err(BearerError::InvalidToken(_))),
        "the token must be refused as malformed, got {verdict:?}"
    );
}
