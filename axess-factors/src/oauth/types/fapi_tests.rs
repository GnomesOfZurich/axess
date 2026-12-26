//! What the values of a login show when they are printed.

use super::dpop_key::DpopKey;
use super::fapi::{DpopSigner, JarmResponse};
use super::provider::AuthUrlResult;

/// The authorization code redeems for tokens and the `state` is the
/// ceremony's CSRF value: neither reaches a log through `{:?}`.
#[test]
fn the_debug_output_of_a_jarm_response_redacts_the_code_and_the_state() {
    let response = JarmResponse {
        iss: "https://idp.example".into(),
        code: Some("SplxlOBeZQQYbYS6WxSbIA".into()),
        state: Some("af0ifjsldkj".into()),
        error: None,
    };

    let printed = format!("{response:?}");

    assert!(!printed.contains("SplxlOBeZQQYbYS6WxSbIA"), "{printed}");
    assert!(!printed.contains("af0ifjsldkj"), "{printed}");
    assert!(printed.contains("https://idp.example"), "{printed}");
    assert!(printed.contains("[redacted]"), "{printed}");

    let refusal = JarmResponse {
        iss: "https://idp.example".into(),
        code: None,
        state: None,
        error: Some("access_denied".into()),
    };
    let printed = format!("{refusal:?}");
    assert!(
        printed.contains("access_denied") && printed.contains("None"),
        "{printed}"
    );
}

/// The PKCE verifier is the one value of the ceremony that is not in the
/// URL; it is named and not shown.
#[test]
fn the_debug_output_of_an_authorization_url_redacts_the_pkce_verifier() {
    let begun = AuthUrlResult {
        url: "https://idp.example/authorize".parse().expect("a URL"),
        csrf_state: "state-1".into(),
        nonce: "nonce-1".into(),
        pkce_verifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".into(),
    };
    let printed = format!("{begun:?}");
    assert!(!printed.contains("dBjftJeZ4CVP"), "{printed}");
    for shown in [
        "idp.example",
        "state-1",
        "nonce-1",
        r#"pkce_verifier: "[redacted]""#,
    ] {
        assert!(printed.contains(shown), "{shown}: {printed}");
    }
}

/// A signer prints as its key does, which shows no private part.
#[test]
fn the_debug_output_of_a_dpop_signer_is_that_of_its_key() {
    let key = DpopKey::generate(&axess_rng::testing::MockRng::new(1));
    let signer = DpopSigner {
        key: &key,
        rng: &axess_rng::SystemRng,
    };
    assert_eq!(
        format!("{signer:?}"),
        format!("DpopSigner {{ key: {key:?}, .. }}")
    );
}
