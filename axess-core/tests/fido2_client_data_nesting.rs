#![cfg(all(feature = "testing", feature = "fido2"))]
//! A FIDO2 assertion whose `clientDataJSON` carries, in a member the
//! WebAuthn specification leaves open, JSON texts nested in string values
//! under serde_json's private `RawValue` key. `webauthn-rs` reads the client
//! data with serde_json into a type that keeps unknown members as `Value`,
//! before any signature is checked, during a login that needs no session.
//! axess-core turns on serde_json's `raw_value` feature through axum's
//! `json`, under which serde_json before 1.0.157 read each nested text by
//! recursion past its depth limit. The assertion is refused as malformed on
//! a stack the size of a Tokio worker's.

use axess_factors::fido2::{DefaultFido2Provider, Fido2Provider};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use url::Url;
use webauthn_rs::prelude::*;

/// The stack of a Tokio worker thread, on which a handler runs.
const STACK_BYTES: usize = 2 * 1024 * 1024;

/// How many texts nest in one another: with 120 arrays each, about 60 KB of
/// JSON, which one request body carries.
const LAYERS: usize = 64;

/// A JSON object that holds, under serde_json's private `RawValue` key, a
/// text of 120 nested arrays around the next such object, `layers` deep.
fn nested_raw_value(layers: usize) -> String {
    let mut nested = "1".to_owned();
    for _ in 0..layers {
        let text = format!("{}{nested}{}", "[".repeat(120), "]".repeat(120))
            .replace('\\', "\\u005c")
            .replace('"', "\\u0022");
        nested = format!(r#"{{"$serde_json::private::RawValue":"{text}"}}"#);
    }
    nested
}

/// A passkey with credential id `id` (URL-safe base64) and a placeholder
/// public key.
fn passkey(id: &str) -> Passkey {
    let coord = format!("{}A", "A".repeat(42));
    serde_json::from_value(serde_json::json!({
        "cred": {
            "cred_id": id,
            "cred": { "type_": "ES256",
                "key": { "EC_EC2": { "curve": "SECP256R1", "x": coord, "y": coord } } },
            "counter": 1,
            "transports": null,
            "user_verified": true,
            "backup_eligible": false,
            "backup_state": false,
            "registration_policy": "required",
            "extensions": {},
            "attestation": { "data": "None", "metadata": "None" },
            "attestation_format": "none"
        }
    }))
    .expect("passkey fixture")
}

/// A discoverable login with an assertion for the stored key `AAAA` whose
/// authenticator data is well formed and whose client data is `client_data`.
fn finish_with_client_data(client_data: &str) -> WebauthnResult<AuthenticationResult> {
    let origin = Url::parse("https://example.com").expect("origin");
    let webauthn = WebauthnBuilder::new("example.com", &origin)
        .expect("builder")
        .build()
        .expect("webauthn");
    let provider = DefaultFido2Provider::new(webauthn);
    let (_, state) = provider
        .start_discoverable_authentication()
        .expect("ceremony starts");
    let assertion: PublicKeyCredential = serde_json::from_value(serde_json::json!({
        "id": "AAAA", "rawId": "AAAA", "type": "public-key",
        "response": {
            "authenticatorData": URL_SAFE_NO_PAD.encode([0u8; 37]),
            "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data),
            "signature": "AAAA",
            "userHandle": null
        }
    }))
    .expect("assertion");
    let keys = [DiscoverableKey::from(&passkey("AAAA"))];
    provider.finish_discoverable_authentication(&assertion, state, &keys)
}

#[test]
fn client_data_nesting_raw_value_keys_is_refused_as_malformed_on_a_worker_stack() {
    let client_data = format!(
        r#"{{"type":"webauthn.get","challenge":"AAAA","origin":"https://example.com","extra":{}}}"#,
        nested_raw_value(LAYERS)
    );
    let verdict = std::thread::Builder::new()
        .stack_size(STACK_BYTES)
        .spawn(move || finish_with_client_data(&client_data))
        .expect("a thread starts")
        .join()
        .expect("the login does not panic");
    assert!(
        matches!(verdict, Err(WebauthnError::ParseJSONFailure(_))),
        "the client data must be refused as malformed JSON, got {verdict:?}"
    );
}
