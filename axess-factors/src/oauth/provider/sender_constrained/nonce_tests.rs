//! When a server's answer asks for a DPoP nonce, and what a refreshed ID
//! token's own nonce must be.

use super::super::refresh_response::refresh_nonce_check;
use super::*;

/// Only an `error` of `use_dpop_nonce` inside a `DPoP` challenge asks for a
/// nonce, wherever the challenge stands in the header and however it is
/// spelled; the same words inside another scheme or a quoted string do not.
#[test]
fn a_nonce_is_asked_for_only_by_a_dpop_challenge() {
    for asks in [
        r#"DPoP error="use_dpop_nonce""#,
        r#"dpop ERROR=use_dpop_nonce"#,
        r#"DPoP algs="ES256", error="use_dpop_nonce""#,
        r#"DPoP realm="a, b", error="use_dpop_nonce", algs="ES256 ES384""#,
        r#"Bearer realm="api", DPoP algs="ES256", error="use_dpop_nonce""#,
        r#"DPoP error="use_dpop_nonce", Bearer realm="api""#,
        r#"DPoP realm="a \", b", error="use_dpop_nonce""#,
        r#"DPoP , error="use_dpop_nonce""#,
    ] {
        assert!(challenges_ask_for_a_nonce(asks), "{asks}");
    }
    for asks_not in [
        "",
        "DPoP",
        r#"DPoP error="invalid_token""#,
        r#"DPoP algs="use_dpop_nonce""#,
        r#"Bearer error="use_dpop_nonce""#,
        r#"DPoP algs="ES256", Bearer error="use_dpop_nonce""#,
        r#"DPoP realm="x, error=use_dpop_nonce""#,
        r#"DPoP realm="\", error=use_dpop_nonce, ""#,
        r#"DPoP realm="x\\\", error=use_dpop_nonce, ""#,
        r#"error="use_dpop_nonce""#,
        r#"DPoP \, error="invalid_token""#,
    ] {
        assert!(!challenges_ask_for_a_nonce(asks_not), "{asks_not}");
    }
    // A backslash outside a quoted string escapes nothing.
    assert!(challenges_ask_for_a_nonce(
        r#"Bearer \, DPoP error="use_dpop_nonce""#
    ));
}

#[test]
fn the_nonce_is_read_from_its_header() {
    let mut headers = reqwest::header::HeaderMap::new();
    assert_eq!(dpop_nonce_header(&headers), None);
    headers.insert("DPoP-Nonce", "nonce-1".parse().unwrap());
    assert_eq!(dpop_nonce_header(&headers).as_deref(), Some("nonce-1"));
}

/// A refreshed ID token may leave the nonce out; one it carries is the
/// login's, and with no login to compare with it is refused.
#[test]
fn a_refreshed_id_token_repeats_the_nonce_of_the_login_or_carries_none() {
    let nonce = |text: &str| openidconnect::Nonce::new(text.to_string());
    assert!(refresh_nonce_check(None, None).is_ok());
    assert!(refresh_nonce_check(None, Some("n-1")).is_ok());
    assert!(refresh_nonce_check(Some(&nonce("n-1")), Some("n-1")).is_ok());
    for (carried, original) in [
        ("n-2", Some("n-1")),
        ("n-", Some("n-1")),
        ("", Some("n-1")),
        ("n-1", None),
        ("", None),
    ] {
        let carried = nonce(carried);
        assert!(refresh_nonce_check(Some(&carried), original).is_err());
    }
}
