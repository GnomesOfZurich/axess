//! A session assembly checks the whole session configuration once, in
//! `sessions(..)`, whatever order the setters ran in, and refuses a setting
//! no browser honours with the setting named, without a panic.

#![cfg(all(feature = "memory", feature = "testing"))]

use axess_core::testing::fixtures as common;

use axess_clock::testing::MockClock;
use axess_core::session::{
    config::{SameSite, SessionConfig},
    layer::Sessions,
    store::MemorySessionStore,
};
use axess_core::stack::{AuthStack, SessionOnly, StackError, Stacked};
use axum::Router;
use std::time::Duration;

fn base(clock: &MockClock) -> Sessions<MemorySessionStore> {
    Sessions::new(
        MemorySessionStore::new().with_clock(std::sync::Arc::new(clock.clone())),
        axess_core::testing::test_signing_key(1),
        axess_core::MemorySessionRegistry::new()
            .with_clock(std::sync::Arc::new(clock.clone()))
            .handle(),
        axess_core::session::UnrecordedSessionEnds::insecure(),
    )
    .with_clock(clock.clone())
}

/// What `sessions(..)` answers for `sessions`.
fn assemble(sessions: Sessions<MemorySessionStore>) -> Result<(), StackError> {
    let routes: Router<Stacked<SessionOnly>> = Router::new();
    AuthStack::new((), axess_core::testing::test_edge())
        .session_without_csrf(routes)
        .sessions(
            sessions,
            axess_core::principal::SessionPrincipals::session(),
        )
        .map(|_| ())
}

fn build(sessions: Sessions<MemorySessionStore>) {
    assemble(sessions).expect("the settings stand");
}

/// `sessions` is refused, with a message that holds `named`.
fn refused(sessions: Sessions<MemorySessionStore>, named: &str) {
    match assemble(sessions) {
        Err(StackError::SessionSettings(message)) => {
            assert!(
                message.contains(named),
                "{message:?} does not name {named:?}"
            )
        }
        other => panic!("not refused for {named:?}: {other:?}"),
    }
}

#[test]
fn the_default_sessions_build() {
    let clock = common::test_clock();
    build(base(&clock));
}

#[test]
fn a_config_from_the_builder_builds() {
    let clock = common::test_clock();
    build(base(&clock).with_config(SessionConfig::builder().build()));
}

#[test]
fn dev_sessions_without_secure_fall_back_to_the_unprefixed_name() {
    let clock = common::test_clock();
    build(base(&clock).with_secure(false));
    build(base(&clock).with_path("/app"));
}

#[test]
fn setter_order_does_not_matter() {
    let clock = common::test_clock();
    build(base(&clock).with_cookie_name("__Host-a").with_secure(true));
    build(
        base(&clock)
            .with_secure(false)
            .with_cookie_name("plain")
            .with_secure(true),
    );
}

#[test]
fn host_prefix_with_a_path_is_refused() {
    let clock = common::test_clock();
    refused(
        base(&clock).with_cookie_name("__Host-a").with_path("/app"),
        "requires `path",
    );
}

#[test]
fn secure_prefix_without_secure_is_refused() {
    let clock = common::test_clock();
    refused(
        base(&clock)
            .with_cookie_name("__Secure-a")
            .with_secure(false),
        "requires `secure = true`",
    );
}

#[test]
fn host_prefix_without_secure_is_refused() {
    let clock = common::test_clock();
    refused(
        base(&clock).with_cookie_name("__Host-a").with_secure(false),
        "requires `secure = true`",
    );
}

#[test]
fn zero_ttl_is_refused() {
    let clock = common::test_clock();
    refused(base(&clock).with_ttl(Duration::ZERO), "ttl must be > 0");
}

#[test]
fn empty_cookie_name_is_refused() {
    let clock = common::test_clock();
    refused(base(&clock).with_cookie_name(""), "must not be empty");
}

#[test]
fn a_cookie_name_with_a_separator_is_refused() {
    let clock = common::test_clock();
    refused(
        base(&clock).with_cookie_name("a;b"),
        "not valid in a cookie name",
    );
}

#[test]
fn same_site_none_without_secure_is_refused() {
    let clock = common::test_clock();
    refused(
        base(&clock)
            .with_same_site(SameSite::None)
            .with_secure(false),
        "SameSite=None",
    );
}

#[test]
fn zero_session_age_is_refused() {
    let clock = common::test_clock();
    refused(
        base(&clock).with_max_session_age(Some(Duration::ZERO)),
        "max_authenticated_age must be > 0",
    );
}

#[test]
fn zero_impersonation_age_is_refused() {
    let clock = common::test_clock();
    refused(
        base(&clock).with_max_impersonation_age(Some(Duration::ZERO)),
        "max_impersonation_age must be > 0",
    );
}

#[test]
fn the_default_config_caps_a_session_at_seven_days_and_an_impersonation_at_an_hour() {
    let config = SessionConfig::default();
    assert_eq!(
        config.max_authenticated_age(),
        Some(Duration::from_secs(7 * 24 * 3600))
    );
    assert_eq!(
        config.max_impersonation_age(),
        Some(Duration::from_secs(3600))
    );
}
