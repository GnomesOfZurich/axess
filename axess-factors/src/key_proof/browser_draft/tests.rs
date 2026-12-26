//! One test per constant. A test that fails here after an edit is the
//! reminder to check the edit against the draft's text.

use super::*;

/// A final refusal must be a status the draft has a browser end its
/// session on: from 400 to 499 and none of the three it treats apart.
#[test]
fn refresh_refused_status() {
    assert_eq!(REFRESH_REFUSED_STATUS, 400);
    assert!((400..500).contains(&REFRESH_REFUSED_STATUS));
    assert!(![CHALLENGE_STATUS, 407, 429].contains(&REFRESH_REFUSED_STATUS));
}

/// Six signatures in nine minutes, beside a refresh with two minutes left.
#[test]
fn shortest_steady_lifetime() {
    assert_eq!(SHORTEST_STEADY_LIFETIME, Duration::from_secs(210));
}

/// A request header's string is read quoted, as the draft defines it,
/// and bare, as its algorithm appends it; parameters are ignored.
#[test]
fn a_request_header_string_is_read_quoted_and_bare() {
    for value in [
        "a.b.c",
        "\"a.b.c\"",
        "\"a.b.c\";x=1",
        "\"a.b.c\"; x=\"y\"",
        " \"a.b.c\" ",
        "a.b.c;x=1",
        " a.b.c ",
    ] {
        assert_eq!(request_header_string(value), Some("a.b.c"), "{value:?}");
    }
    assert_eq!(request_header_string("\"\""), Some(""));
    assert_eq!(request_header_string(""), Some(""));
    for value in ["\"a.b.c", "\"", "\"a\\\"b\"", "\"a\\\\b\""] {
        assert_eq!(request_header_string(value), None, "{value:?}");
    }
}

#[test]
fn the_two_header_values() {
    assert_eq!(
        registration_header_value(&PROOF_ALGORITHMS.join(" "), "/axess/device-key", "v1.9.abc"),
        r#"(ES384 ES256);path="/axess/device-key";challenge="v1.9.abc""#
    );
    assert_eq!(
        challenge_header_value("c2lnbg", "tenant.device"),
        r#""c2lnbg";id="tenant.device""#
    );
}

#[test]
fn skipped_header() {
    assert_eq!(SKIPPED_HEADER, "secure-session-skipped");
    assert_eq!(SKIPPED_ID_PARAM, "session_identifier");
    assert_eq!(
        SkipReason::ALL.map(SkipReason::token),
        ["unreachable", "server_error", "quota_exceeded"]
    );
}

/// The reason is read for the registration asked about, from a list
/// that may name others, as the draft's example has it.
#[test]
fn a_skip_reason_is_read_for_its_registration() {
    for reason in SkipReason::ALL {
        let token = reason.token();
        for value in [
            format!("{token};session_identifier=\"t.d\""),
            format!("{token}; session_identifier=\"t.d\""),
            format!("  {token};session_identifier=\"t.d\"  "),
            format!("{token};x=1;session_identifier=\"t.d\";y"),
            format!("{token};x=\"a,b;c\";session_identifier=\"t.d\""),
            format!("unreachable;session_identifier=\"o\", {token};session_identifier=\"t.d\""),
            // An escape in a string of another item, or of another parameter.
            format!(r#"unreachable;x="\\", {token};session_identifier="t.d""#),
            format!(r#"unreachable;x="\",y;z=", {token};session_identifier="t.d""#),
            format!(r#"unreachable;session_identifier="o\"", {token};session_identifier="t.d""#),
            format!(r#"{token};x="\";y\\";session_identifier="t.d""#),
            format!("later;session_identifier=\"o\",{token};session_identifier=\"t.d\""),
            format!("{token};session_identifier=\"t.d\", unreachable;session_identifier=\"o\""),
            format!("{token};session_identifier=\"t.d\", later;session_identifier=\"t.d\""),
        ] {
            assert_eq!(SkipReason::read(&value, "t.d"), Some(reason), "{value:?}");
        }
    }
}

/// An item for another registration, one that names none, a token the
/// draft does not have, and a value that is no list say nothing.
#[test]
fn a_skip_reason_that_is_not_the_registrations_is_not_read() {
    for value in [
        "",
        ",",
        // Before an item that would be read: a backslash outside a string,
        // one before a character that is not escaped, and one that takes
        // the quote that would have closed its string.
        r#"unreachable;x="\n", server_error;session_identifier="t.d""#,
        r#"unreachable;x="\", server_error;session_identifier=t.d"#,
        r#"un\reachable, server_error;session_identifier="t.d""#,
        ";",
        "unreachable",
        "unreachable;session_identifier",
        "unreachable;session_identifier=",
        "unreachable;session_identifier=t.d",
        "unreachable;session_identifier=\"t.d",
        "unreachable;session_identifier=\"t.d\"x",
        "unreachable;session_identifier=\"t.d2\"",
        "unreachable;session_identifier=\"t\"",
        "unreachable;identifier=\"t.d\"",
        "Unreachable;session_identifier=\"t.d\"",
        "\"unreachable\";session_identifier=\"t.d\"",
        "later;session_identifier=\"t.d\"",
        ";session_identifier=\"t.d\"",
        "unreachable;session_identifier=\"t\\.d\"",
        "unreachable;x=\"\\",
        "unreachable;x=\";session_identifier=\"t.d\"",
        "unreachable, x;session_identifier=\"t.d\"",
    ] {
        assert_eq!(SkipReason::read(value, "t.d"), None, "{value:?}");
    }
}

#[test]
fn registration_header() {
    assert_eq!(REGISTRATION_HEADER, "secure-session-registration");
}

#[test]
fn challenge_header() {
    assert_eq!(CHALLENGE_HEADER, "secure-session-challenge");
}

#[test]
fn response_header() {
    assert_eq!(RESPONSE_HEADER, "secure-session-response");
}

#[test]
fn session_id_header() {
    assert_eq!(SESSION_ID_HEADER, "sec-secure-session-id");
}

/// A header name is compared in lower case, and an upper-case letter in
/// one of these would make `HeaderName::from_static` panic.
#[test]
fn header_names_are_lower_case_tokens() {
    for name in [
        REGISTRATION_HEADER,
        CHALLENGE_HEADER,
        RESPONSE_HEADER,
        SESSION_ID_HEADER,
        SKIPPED_HEADER,
    ] {
        assert!(
            name.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
            "{name}"
        );
    }
}

#[test]
fn registration_path_param() {
    assert_eq!(REGISTRATION_PATH_PARAM, "path");
}

#[test]
fn registration_challenge_param() {
    assert_eq!(REGISTRATION_CHALLENGE_PARAM, "challenge");
}

#[test]
fn challenge_id_param() {
    assert_eq!(CHALLENGE_ID_PARAM, "id");
}

#[test]
fn challenge_status() {
    assert_eq!(CHALLENGE_STATUS, 403);
}

#[test]
fn ended_status() {
    assert_eq!(ENDED_STATUS, 200);
}

#[test]
fn ended_body() {
    assert_eq!(ENDED_BODY, "{\"continue\":false}");
    let parsed: serde_json::Value = serde_json::from_str(ENDED_BODY).unwrap();
    assert_eq!(parsed["continue"], serde_json::Value::Bool(false));
}

/// The two algorithms of the draft that sign with a key on an elliptic
/// curve, each a structured-field token as it stands.
#[test]
fn proof_algorithms() {
    assert_eq!(PROOF_ALGORITHMS, ["ES384", "ES256"]);
}

#[test]
fn proof_typ() {
    assert_eq!(PROOF_TYP, "dbsc+jwt");
}

#[test]
fn proof_challenge_claim() {
    assert_eq!(PROOF_CHALLENGE_CLAIM, "jti");
}

#[test]
fn proof_audience_claim() {
    assert_eq!(PROOF_AUDIENCE_CLAIM, None);
}

#[test]
fn proof_key_place() {
    assert_eq!(PROOF_KEY_PLACE, KeyPlace::Header);
}

#[test]
fn proof_key_member() {
    assert_eq!(PROOF_KEY_MEMBER, "jwk");
}

#[test]
fn session_identifier_member() {
    assert_eq!(session::IDENTIFIER, "session_identifier");
}

#[test]
fn session_refresh_url_member() {
    assert_eq!(session::REFRESH_URL, "refresh_url");
}

#[test]
fn session_scope_members() {
    assert_eq!(session::SCOPE, "scope");
    assert_eq!(session::SCOPE_ORIGIN, "origin");
    assert_eq!(session::SCOPE_INCLUDE_SITE, "include_site");
}

#[test]
fn session_credential_members() {
    assert_eq!(session::CREDENTIALS, "credentials");
    assert_eq!(session::CREDENTIAL_TYPE, "type");
    assert_eq!(session::CREDENTIAL_TYPE_COOKIE, "cookie");
    assert_eq!(session::CREDENTIAL_NAME, "name");
    assert_eq!(session::CREDENTIAL_ATTRIBUTES, "attributes");
    assert_eq!(
        session::ALLOWED_REFRESH_INITIATORS,
        "allowed_refresh_initiators"
    );
}
