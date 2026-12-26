//! What a DPoP-bound token answer must say: its type, and the key an access
//! token that names one is bound to.

use super::*;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::json;

fn key(seed: u64) -> DpopKey {
    DpopKey::generate(&axess_rng::testing::MockRng::new(seed))
}

/// A JWT with `payload`; its signature is not a check of these functions.
fn jwt(payload: serde_json::Value) -> String {
    format!(
        "{}.{}.c2ln",
        URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","typ":"at+jwt"}"#),
        URL_SAFE_NO_PAD.encode(payload.to_string())
    )
}

fn check(token_type: &str, access: &str) -> Result<(), String> {
    OAuthProviderConfig::check_bound_token(token_type, access, &key(1)).map_err(|e| e.to_string())
}

/// The type is `DPoP` in any case (RFC 6749 section 5.1), and nothing else.
#[test]
fn a_bound_token_answer_names_the_dpop_type() {
    for named in ["DPoP", "dpop", "DPOP"] {
        assert_eq!(check(named, "opaque"), Ok(()), "{named}");
    }
    for other in ["Bearer", "bearer", "", "DPoP ", "dpo"] {
        let refused = check(other, "opaque").expect_err(other);
        assert!(refused.contains("token_type is not DPoP"), "{refused}");
    }
}

/// An access token that says which key it is bound to names the key that
/// signed the proof.
#[test]
fn a_token_bound_to_another_key_is_refused() {
    let own = key(1).thumbprint().expect("a thumbprint");
    let other = key(2).thumbprint().expect("a thumbprint");
    let bound = |jkt: &str| jwt(json!({ "sub": "u", "cnf": { "jkt": jkt } }));
    assert_eq!(check("DPoP", &bound(&own)), Ok(()));
    for wrong in [other.as_str(), "", &own[1..], &own.to_uppercase()] {
        let refused = check("DPoP", &bound(wrong)).expect_err(wrong);
        assert!(refused.contains("cnf.jkt"), "{refused}");
    }
    // The type is judged first, so a bearer answer is refused as one.
    let refused = check("Bearer", &bound(&own)).expect_err("a bearer answer");
    assert!(refused.contains("token_type is not DPoP"), "{refused}");
}

/// The binding is read where it can be read: an opaque token, one of
/// another number of parts, and a JWT that names no key are the
/// authorization server's own affair, and only the type speaks for them.
#[test]
fn a_token_that_names_no_key_is_taken_on_its_type() {
    let other = key(2).thumbprint().expect("a thumbprint");
    let named = jwt(json!({ "cnf": { "jkt": other } }));
    let payload = named.split('.').nth(1).expect("a payload");
    for access in [
        "opaque".to_string(),
        "a.b".to_string(),
        "a.b.c".to_string(),
        format!("{payload}.{payload}"),
        format!("{named}.{payload}"),
        jwt(json!({ "sub": "u" })),
        jwt(json!({ "cnf": {} })),
        jwt(json!({ "cnf": { "x5t#S256": other } })),
        jwt(json!({ "cnf": { "jkt": 7 } })),
    ] {
        assert_eq!(check("DPoP", &access), Ok(()), "{access}");
    }
}

/// The response's own two members are what is judged: its type and its
/// access token, not its refresh token.
#[test]
fn a_parsed_response_is_judged_by_its_type_and_access_token() {
    let own = jwt(json!({ "cnf": { "jkt": key(1).thumbprint().expect("a thumbprint") } }));
    let other = jwt(json!({ "cnf": { "jkt": key(2).thumbprint().expect("a thumbprint") } }));
    let judge = |token_type: &str, access: &str, refresh: &str| {
        let response = serde_json::from_value(json!({
            "token_type": token_type,
            "access_token": access,
            "refresh_token": refresh,
        }))
        .expect("a token response");
        OAuthProviderConfig::check_token_type(&response, Some(&key(1))).map_err(|e| e.to_string())
    };
    assert_eq!(judge("DPoP", &own, &other), Ok(()));
    let refused = judge("DPoP", &other, &own).expect_err("another key's token");
    assert!(refused.contains("cnf.jkt"), "{refused}");
    let refused = judge("Bearer", &own, &own).expect_err("a bearer answer");
    assert!(refused.contains("token_type is not DPoP"), "{refused}");
}
