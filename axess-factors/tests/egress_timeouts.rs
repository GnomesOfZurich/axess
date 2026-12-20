#![cfg(feature = "egress")]
//! A client that carries credentials (a client secret, an assertion, a
//! subject token) holds its timeouts to the library's maxima, whatever the
//! caller's settings ask for: a token endpoint that stalls holds a request,
//! and the credentials with it, for two minutes at most. A client that
//! carries none keeps the timeouts it was given.

use std::time::Duration;

use axess_factors::egress::{
    EgressPolicy, MAX_CREDENTIAL_CONNECT_TIMEOUT, MAX_CREDENTIAL_REQUEST_TIMEOUT,
};

fn install_provider() {
    let _ = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().install_default();
}

#[test]
fn the_maxima_are_two_minutes_for_a_request_and_thirty_seconds_to_connect() {
    assert_eq!(MAX_CREDENTIAL_REQUEST_TIMEOUT, Duration::from_secs(120));
    assert_eq!(MAX_CREDENTIAL_CONNECT_TIMEOUT, Duration::from_secs(30));
}

#[test]
fn a_credential_client_clamps_a_ten_minute_timeout() {
    install_provider();
    let ten_minutes = Duration::from_secs(600);
    for policy in [EgressPolicy::screened(), EgressPolicy::unscreened()] {
        let client = policy
            .build_credential_client(|settings| {
                settings.timeout(ten_minutes).connect_timeout(ten_minutes)
            })
            .expect("a client");
        assert_eq!(
            client.request_timeout(),
            Some(MAX_CREDENTIAL_REQUEST_TIMEOUT),
            "{policy:?}"
        );
        assert_eq!(
            client.connect_timeout(),
            Some(MAX_CREDENTIAL_CONNECT_TIMEOUT),
            "{policy:?}"
        );
    }
}

#[test]
fn a_credential_client_keeps_a_shorter_timeout_and_bounds_a_missing_one() {
    install_provider();
    let shorter = EgressPolicy::unscreened()
        .build_credential_client(|settings| {
            settings
                .timeout(Duration::from_secs(5))
                .connect_timeout(Duration::from_secs(2))
        })
        .expect("a client");
    assert_eq!(shorter.request_timeout(), Some(Duration::from_secs(5)));
    assert_eq!(shorter.connect_timeout(), Some(Duration::from_secs(2)));

    let unset = EgressPolicy::unscreened()
        .build_credential_client(|settings| settings)
        .expect("a client");
    assert_eq!(
        unset.request_timeout(),
        Some(MAX_CREDENTIAL_REQUEST_TIMEOUT)
    );
    assert_eq!(
        unset.connect_timeout(),
        Some(MAX_CREDENTIAL_CONNECT_TIMEOUT)
    );
}

#[test]
fn a_client_that_carries_no_credentials_keeps_the_timeouts_it_was_given() {
    install_provider();
    let ten_minutes = Duration::from_secs(600);
    let client = EgressPolicy::screened()
        .build_client(|settings| settings.timeout(ten_minutes))
        .expect("a client");
    assert_eq!(client.request_timeout(), Some(ten_minutes));
    assert_eq!(client.connect_timeout(), None);
}

#[test]
fn a_request_that_carries_credentials_is_bounded_on_any_client() {
    install_provider();
    let ten_minutes = Duration::from_secs(600);
    let long = EgressPolicy::screened()
        .build_client(|settings| settings.timeout(ten_minutes))
        .expect("a client");
    assert_eq!(
        long.credential_request_timeout(),
        MAX_CREDENTIAL_REQUEST_TIMEOUT
    );
    let unbounded = EgressPolicy::screened()
        .build_client(|settings| settings)
        .expect("a client");
    assert_eq!(
        unbounded.credential_request_timeout(),
        MAX_CREDENTIAL_REQUEST_TIMEOUT
    );
    let short = EgressPolicy::screened()
        .build_client(|settings| settings.timeout(Duration::from_secs(5)))
        .expect("a client");
    assert_eq!(short.credential_request_timeout(), Duration::from_secs(5));
}
