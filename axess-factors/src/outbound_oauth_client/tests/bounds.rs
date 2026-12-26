//! The bounds of the client: a token at the instant its refresh is due and
//! at the instant it expires, and which token URL may be plain HTTP.

use super::*;

/// Due for refresh this long after [`t0`], and expired this long after it.
const DUE_SECS: i64 = 70;
const LIFETIME_SECS: i64 = 100;

/// A client whose endpoint answers the token `first` once and then
/// `then`, and that has fetched `first`, with its clock.
async fn holding_first(
    then: ResponseTemplate,
) -> (OutboundOAuthClient, Arc<MockClock>, MockServer) {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(token("first"))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .respond_with(then)
        .mount(&server)
        .await;
    let clock = Arc::new(MockClock::at(t0()));
    let client = loopback_new(token_url(&server), basic())
        .expect("a loopback token URL")
        .with_clock(clock.clone())
        .with_refresh_threshold(Duration::from_secs((LIFETIME_SECS - DUE_SECS) as u64));
    assert_eq!(client.get_access_token().await.expect("a token"), "first");
    (client, clock, server)
}

fn token(name: &str) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "access_token": name,
        "token_type": "Bearer",
        "expires_in": LIFETIME_SECS,
    }))
}

#[tokio::test]
async fn a_token_is_refreshed_at_the_instant_it_is_due() {
    let (client, clock, server) = holding_first(token("second")).await;
    clock.advance_secs(DUE_SECS - 1);
    assert_eq!(client.get_access_token().await.expect("a token"), "first");
    assert_eq!(server.received_requests().await.expect("requests").len(), 1);
    clock.advance_secs(1);
    assert_eq!(client.get_access_token().await.expect("a token"), "second");
}

/// Once a refresh has failed, the token still serves a second before it
/// expires and no longer at the instant it does.
#[tokio::test]
async fn a_failed_refresh_serves_no_token_at_the_instant_it_expires() {
    let (client, clock, server) = holding_first(ResponseTemplate::new(503)).await;
    clock.advance_secs(LIFETIME_SECS - 1);
    assert_eq!(client.get_access_token().await.expect("a token"), "first");
    clock.advance_secs(1);
    let refused = client.get_access_token().await;
    assert!(
        matches!(
            refused,
            Err(OAuthClientError::TokenEndpoint { status: 503, .. })
        ),
        "{refused:?}"
    );
    drop(server);
}

/// While another caller fetches, a token serves until it expires; at that
/// instant the caller waits for the fetch.
#[tokio::test]
async fn a_caller_waits_for_the_fetch_in_flight_once_the_token_expires() {
    let (client, clock, server) = holding_first(token("second")).await;
    let fetching = client.refresh_gate.lock().await;
    clock.advance_secs(LIFETIME_SECS - 1);
    assert_eq!(client.get_access_token().await.expect("a token"), "first");
    clock.advance_secs(1);
    tokio::select! {
        biased;
        served = client.get_access_token() => panic!("served while expired: {served:?}"),
        () = std::future::ready(()) => {}
    }
    drop(fetching);
    assert_eq!(client.get_access_token().await.expect("a token"), "second");
    drop(server);
}

/// A caller that waited while another fetched takes that fetch's token
/// until it expires; at that instant it fetches itself.
#[tokio::test]
async fn a_caller_that_waited_takes_no_token_at_the_instant_it_expires() {
    let (client, clock, server) = holding_first(token("second")).await;
    let before_the_fetch = 0;
    clock.advance_secs(LIFETIME_SECS - 1);
    let taken = client.settle(before_the_fetch).await;
    assert_eq!(taken.expect("a token"), "first");
    clock.advance_secs(1);
    let fetched = client.settle(before_the_fetch).await;
    assert_eq!(fetched.expect("a token"), "second");
    drop(server);
}

/// A token URL is HTTPS, or plain HTTP to this host alone, and carries no
/// user or password.
#[test]
fn a_token_url_is_https_or_plain_http_to_this_host() {
    for (url, accepted) in [
        ("https://idp.example/token", true),
        ("http://localhost/token", true),
        ("http://127.0.0.1/token", true),
        ("http://127.8.8.8/token", true),
        ("http://[::1]/token", true),
        ("http://192.0.2.1/token", false),
        ("http://[2001:db8::1]/token", false),
        ("http://idp.example/token", false),
        ("http://localhost.idp.example/token", false),
        ("ftp://localhost/token", false),
        ("https://user@idp.example/token", false),
        ("https://:secret@idp.example/token", false),
        ("https://user:secret@idp.example/token", false),
        ("http://localhost@idp.example/token", false),
    ] {
        let answer = require_secure_token_url(&Url::parse(url).expect("a URL"));
        assert_eq!(answer.is_ok(), accepted, "{url}: {answer:?}");
        assert!(
            matches!(answer, Ok(()) | Err(OAuthClientError::InsecureEndpoint)),
            "{url}: {answer:?}"
        );
    }
}
