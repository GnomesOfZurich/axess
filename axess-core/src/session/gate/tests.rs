//! Tests of the login redirect URL a gate built with `redirect_to` answers
//! with.

use super::*;

fn run(url: &str) -> String {
    url_with_redirect_query(url, "next", "/back".parse().unwrap())
        .unwrap()
        .to_string()
}

#[test]
fn name_that_merely_contains_the_field_does_not_suppress_the_redirect() {
    let out = run("/login?ref=nextgen");
    assert!(out.contains("next=%2Fback"), "{out}");
    assert!(out.contains("ref=nextgen"), "{out}");
}

#[test]
fn value_containing_the_field_does_not_suppress_the_redirect() {
    let out = run("/login?utm=next");
    assert!(out.contains("next=%2Fback"), "{out}");
}

#[test]
fn existing_parameter_is_left_alone() {
    assert_eq!(run("/login?next=/there"), "/login?next=/there");
    assert_eq!(run("/login?a=1&next=/there"), "/login?a=1&next=/there");
}

#[test]
fn percent_encoded_parameter_name_is_recognised() {
    assert_eq!(run("/login?%6Eext=/there"), "/login?%6Eext=/there");
}

#[test]
fn no_query_gets_the_redirect() {
    assert_eq!(run("/login"), "/login?next=%2Fback");
}

/// The login redirect implements no extractor: a gate reads the session
/// itself and hands the redirect only the request's head, so nothing here
/// reads the session for a handler under a state the stack's bounds do not
/// hold.
#[test]
fn the_login_redirect_implements_no_extractor() {
    let source = include_str!("../gate.rs");
    for extractor in ["FromRequestParts", "FromRequest<"] {
        assert!(
            !source.contains(extractor),
            "the login redirect implements {extractor}"
        );
    }
}
