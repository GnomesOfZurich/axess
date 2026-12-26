//! What a logout token's claims must hold, and how long its `jti` is
//! remembered.

use super::*;
use serde_json::json;

/// A token is taken from 60 seconds before its `iat` until the end of the
/// 300th second after it, so its `jti` is kept for both and a second more.
#[test]
fn a_jti_is_remembered_for_the_whole_window_a_token_is_taken_in() {
    assert_eq!(JTI_RETENTION, Duration::from_secs(361));
}

/// The audience is this client's whether it is written as a string or as a
/// list, and is compared whole.
#[test]
fn a_single_audience_is_compared_whole() {
    assert!(aud_contains(
        &json!({ "aud": "this-client" }),
        "this-client"
    ));
    for payload in [
        json!({ "aud": "other-client" }),
        json!({ "aud": "this-client-2" }),
        json!({ "aud": "" }),
        json!({ "aud": 7 }),
        json!({ "aud": [7, null] }),
        json!({ "aud": [] }),
        json!({}),
    ] {
        assert!(!aud_contains(&payload, "this-client"), "{payload}");
    }
}

/// An ID token carries no `events`, so one replayed at the logout endpoint
/// stops here; so does a token of another event.
#[test]
fn only_the_back_channel_logout_event_makes_a_logout_token() {
    let events = |name: &str| json!({ "events": { name: {} } });
    assert!(events_contains_logout(&events(
        "http://schemas.openid.net/event/backchannel-logout"
    )));
    for payload in [
        json!({ "sub": "example-user" }),
        json!({ "events": {} }),
        json!({ "events": BACKCHANNEL_LOGOUT_EVENT }),
        json!({ "events": [BACKCHANNEL_LOGOUT_EVENT] }),
        events("http://schemas.openid.net/event/another"),
    ] {
        assert!(!events_contains_logout(&payload), "{payload}");
    }
}
