//! A session assembly checks the whole session configuration once, in
//! `sessions(..)`, whatever order the setters ran in, and refuses a setting
//! no browser honours with the setting named, without a panic.

#![cfg(all(feature = "memory", feature = "testing"))]

use axess_core::testing::fixtures as common;

use axess_clock::testing::MockClock;
use axess_core::authn::ids::UserId;
use axess_core::session::{
    config::{SameSite, SessionConfig},
    data::SessionData,
    extractor::AuthSession,
    id::SessionKey,
    layer::Sessions,
    store::{ConditionalUpdate, CycleOutcome, MemorySessionStore, SessionStore},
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

/// A memory store that states the largest row it takes.
#[derive(Clone)]
struct Bounded(MemorySessionStore, Option<usize>);

impl SessionStore for Bounded {
    type Error = std::convert::Infallible;
    fn is_unreadable_row(never: &Self::Error) -> bool {
        match *never {}
    }
    fn max_row_bytes(&self) -> Option<usize> {
        self.1
    }
    async fn find_sessions_for_user(
        &self,
        user: &UserId,
        limit: usize,
    ) -> Result<Vec<(SessionKey, SessionData)>, Self::Error> {
        self.0.find_sessions_for_user(user, limit).await
    }
    async fn load(&self, key: &SessionKey) -> Result<Option<SessionData>, Self::Error> {
        self.0.load(key).await
    }
    async fn save(
        &self,
        key: &SessionKey,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<(), Self::Error> {
        self.0.save(key, data, ttl).await
    }
    async fn delete(&self, key: &SessionKey) -> Result<(), Self::Error> {
        self.0.delete(key).await
    }
    async fn update(
        &self,
        key: &SessionKey,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<bool, Self::Error> {
        self.0.update(key, data, ttl).await
    }
    async fn update_if_revision(
        &self,
        key: &SessionKey,
        expected: u64,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<ConditionalUpdate, Self::Error> {
        self.0.update_if_revision(key, expected, data, ttl).await
    }
    async fn cycle(
        &self,
        old: &SessionKey,
        new: &SessionKey,
        data: &SessionData,
        ttl: Duration,
        require_old: bool,
    ) -> Result<CycleOutcome, Self::Error> {
        self.0.cycle(old, new, data, ttl, require_old).await
    }
    async fn prune_expired(&self) -> Result<u64, Self::Error> {
        self.0.prune_expired().await
    }
}

/// Sessions with a custom-data cap of `cap` bytes on a store whose largest
/// row is `row`.
fn bounded_sessions(clock: &MockClock, cap: usize, row: Option<usize>) -> Sessions<Bounded> {
    Sessions::without_registry_insecure(
        Bounded(
            MemorySessionStore::new().with_clock(std::sync::Arc::new(clock.clone())),
            row,
        ),
        axess_core::testing::test_signing_key(1),
        axess_core::session::UnrecordedSessionEnds::insecure(),
    )
    .with_clock(clock.clone())
    .with_max_custom_bytes(cap)
}

/// What `sessions(..)` answers for them.
fn bounded(clock: &MockClock, cap: usize, row: Option<usize>) -> Result<(), StackError> {
    let routes: Router<Stacked<SessionOnly>> = Router::new();
    AuthStack::new((), axess_core::testing::test_edge())
        .session_without_csrf(routes)
        .sessions(
            bounded_sessions(clock, cap, row),
            axess_core::principal::SessionPrincipals::session(),
        )
        .map(|_| ())
}

/// A custom-data cap the store's row cannot hold beside what the library
/// puts there is refused at assembly, naming the cap and the row, and the
/// refusal says the row the cap needs: with that one the sessions build.
#[test]
fn a_custom_data_cap_the_store_cannot_hold_is_refused() {
    const CAP: usize = 65_536;
    let clock = common::test_clock();
    let bounded = |cap, row| bounded(&clock, cap, row);
    let Err(StackError::SessionSettings(message)) = bounded(CAP, Some(CAP)) else {
        panic!("a row no longer than the cap has no room for the session itself");
    };
    let numbers: Vec<usize> = message
        .split(|c: char| !c.is_ascii_digit())
        .filter_map(|digits| digits.parse().ok())
        .collect();
    let [cap, library, needed, row] = numbers[..] else {
        panic!("the message names four numbers: {message}");
    };
    assert_eq!((cap, row, needed), (CAP, CAP, CAP + library), "{message}");

    bounded(CAP, Some(needed)).expect("the row the message asks for is enough");
    assert!(bounded(CAP, Some(needed - 1)).is_err());
    bounded(CAP, None).expect("a store that states no largest row is not checked");
    // Without a cap the row is the limit, and it still holds the session.
    bounded(0, Some(library)).expect("room for the session itself");
    assert!(bounded(0, Some(library - 1)).is_err());
}

/// Without a cap an edit is held to the store's row: one that fits is taken,
/// and one longer than the row is refused, whichever stores are built in.
#[tokio::test]
async fn custom_data_longer_than_the_stores_row_is_refused() {
    const ROW: usize = 16_384;
    let clock = common::test_clock();
    let sessions = bounded_sessions(&clock, 0, Some(ROW));
    let app = common::serve_session_only(
        Router::<Stacked<SessionOnly>>::new().route(
            "/",
            axum::routing::get(|session: AuthSession| async move {
                let edit = |bytes: usize| serde_json::json!("x".repeat(bytes));
                let fits = session.set_custom("k", edit(1_000)).await;
                let past = session.set_custom("k", edit(ROW)).await;
                format!("{fits} {past}")
            }),
        ),
        sessions,
    );
    let request = axum::http::Request::get("/").body(axum::body::Body::empty());
    let response = tower::ServiceExt::oneshot(app, request.unwrap()).await;
    let body = axum::body::to_bytes(response.unwrap().into_body(), ROW).await;
    assert_eq!(body.unwrap().as_ref(), b"true false");
}

/// What a configuration says of its cookie flags and its custom-data cap is
/// what it was built with, so an application that shows or checks its own
/// settings reads the ones in force.
#[test]
fn a_config_reads_back_its_cookie_flags_and_its_custom_data_cap() {
    for (secure, http_only) in [(true, false), (false, true)] {
        let config = SessionConfig::builder()
            .secure(secure)
            .http_only(http_only)
            .max_custom_bytes(4321)
            .build();
        assert_eq!(
            (
                config.secure(),
                config.http_only(),
                config.max_custom_bytes()
            ),
            (secure, http_only, 4321)
        );
    }
}

/// The cookie's `Max-Age` counts whole seconds, so a lifetime below one
/// second would tell the browser to drop the cookie at once.
#[test]
fn a_session_lifetime_below_one_second_is_refused() {
    let clock = common::test_clock();
    refused(
        base(&clock).with_ttl(Duration::from_millis(500)),
        "ttl must be",
    );
}
