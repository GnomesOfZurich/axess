//! Tests for the parent `ratelimit` module.
//!
//! Lives in a sibling sub-module so the production module stays free of the
//! fixture scaffolding.

use super::keys::{self, MAX_KEY_LEN, Target};
use super::store::{Acquire, BucketStore, HARD_BUCKET_CAP};
use super::*;
use crate::client_address::Ipv6Grouping;
use axess_clock::Timestamp;
use axess_clock::testing::MockClock;
use axess_clock::testing::Shift;
use axum::Router;
use axum::http::{HeaderValue, StatusCode};
use axum::routing::get;
use fixtures::*;
use std::sync::atomic::Ordering;

mod attachment;
#[cfg(all(feature = "bearer", feature = "local-idp"))]
mod bearer_workload;
mod carried_client;
mod fixtures;
mod group_budget;
mod hardening;
mod key_bounds;
mod login_limit;
mod login_multipart;
mod login_tenant;
mod misconfig;
mod route_params;
#[cfg(feature = "service-secret")]
mod service_caller;
mod shards;
mod sliding_window;
mod sweep;
mod workload_principal;

/// A fixed origin well away from the real clock.
fn t_zero() -> Timestamp {
    Timestamp::from_utc(2031, 3, 1, 12, 0, 0).unwrap()
}

fn secs(t: Timestamp, n: i64) -> Timestamp {
    t.plus(axess_clock::SignedDuration::seconds(n))
}

fn test_store(max: u32, window: Duration) -> BucketStore {
    BucketStore::new(max, window, Arc::new(MockClock::at(t_zero())))
}

/// A router whose one route `/` is behind `limiter`, at the sessionless
/// level.
fn limited(limiter: RateLimiter<limit_key::ClientAddress>) -> Router {
    Router::new()
        .route("/", get(ok))
        .route_layer(at::<_, crate::stack::Sessionless>(limiter))
}

fn by_address(max: u32, window: Duration) -> Router {
    limited(RateLimiter::by_client_address(
        RateLimitConfig::builder()
            .max_requests(max)
            .window(window)
            .build(),
    ))
}

fn from_ip(ip: &str) -> axum::http::Request<axum::body::Body> {
    let ip: std::net::IpAddr = ip.parse().unwrap();
    let octets = match ip {
        std::net::IpAddr::V4(v4) => v4.octets(),
        std::net::IpAddr::V6(_) => [0, 0, 0, 0],
    };
    let mut request = get_from("/", octets, None);
    request
        .extensions_mut()
        .insert(crate::client_address::Resolved {
            ip,
            source: crate::client_address::Source::Peer,
            grouping: Ipv6Grouping::default(),
        });
    request
}

#[tokio::test]
async fn request_within_limit_passes() {
    let app = by_address(5, Duration::from_secs(60));
    assert_eq!(send(&app, from_ip("1.2.3.4")).await, StatusCode::OK);
}

#[tokio::test]
async fn request_exceeding_limit_returns_429() {
    let app = by_address(2, Duration::from_secs(60));
    assert_eq!(send(&app, from_ip("10.0.0.1")).await, StatusCode::OK);
    assert_eq!(send(&app, from_ip("10.0.0.1")).await, StatusCode::OK);
    assert_eq!(
        send(&app, from_ip("10.0.0.1")).await,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn window_reset_allows_new_requests() {
    let store = test_store(1, Duration::from_secs(1));
    let t0 = t_zero();
    assert!(matches!(
        store.try_acquire_at("k", t0),
        Acquire::Allowed { .. }
    ));
    assert!(matches!(
        store.try_acquire_at("k", t0),
        Acquire::Limited { .. }
    ));
    assert!(matches!(
        store.try_acquire_at("k", secs(t0, 2)),
        Acquire::Allowed { .. }
    ));
}

#[tokio::test]
async fn per_key_isolation() {
    let app = by_address(1, Duration::from_secs(60));
    assert_eq!(send(&app, from_ip("10.0.0.1")).await, StatusCode::OK);
    assert_eq!(
        send(&app, from_ip("10.0.0.1")).await,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(send(&app, from_ip("10.0.0.2")).await, StatusCode::OK);
}

#[tokio::test]
async fn retry_after_header_present_when_configured() {
    let app = limited(RateLimiter::by_client_address(
        RateLimitConfig::builder()
            .max_requests(1)
            .window(Duration::from_secs(120))
            .retry_after(true)
            .build(),
    ));
    send(&app, from_ip("5.5.5.5")).await;
    let res = tower::ServiceExt::oneshot(app, from_ip("5.5.5.5"))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
    let header = res.headers().get("retry-after").expect("Retry-After");
    let secs: u64 = header.to_str().unwrap().parse().unwrap();
    assert!(secs > 0);
}

#[tokio::test]
async fn retry_after_header_absent_when_disabled() {
    let app = limited(RateLimiter::by_client_address(
        RateLimitConfig::builder()
            .max_requests(1)
            .window(Duration::from_secs(60))
            .retry_after(false)
            .build(),
    ));
    send(&app, from_ip("6.6.6.6")).await;
    let res = tower::ServiceExt::oneshot(app, from_ip("6.6.6.6"))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(res.headers().get("retry-after").is_none());
}

#[tokio::test]
async fn concurrent_access_does_not_panic() {
    let app = by_address(1000, Duration::from_secs(60));
    let handles: Vec<_> = (0..50)
        .map(|i| {
            let app = app.clone();
            tokio::spawn(async move {
                let ip = format!("10.0.{}.{}", i / 256, i % 256);
                assert_eq!(send(&app, from_ip(&ip)).await, StatusCode::OK);
            })
        })
        .collect();
    for h in handles {
        h.await.unwrap();
    }
}

#[tokio::test]
async fn evict_expired_removes_stale_buckets() {
    let store = test_store(1, Duration::from_secs(10));
    let t0 = t_zero();
    store.try_acquire_at("stale", t0);
    let t1 = secs(t0, 20);
    store.try_acquire_at("fresh", t1);
    store.evict_expired_at(t1);
    assert!(!store.contains("stale"));
    assert!(store.contains("fresh"));
}

#[test]
fn login_keys_refuse_empty_input() {
    assert!(keys::LoginKey::new("").is_none());
    assert!(keys::LoginKey::new("   ").is_none());
    assert!(keys::LoginKey::new("alice").is_some());
}

/// The `evict_expired` wrapper reads the store's clock: advancing the mock
/// clock past the window is what ages the bucket out.
#[tokio::test]
async fn evict_expired_reads_the_store_clock() {
    let clock = MockClock::at(t_zero());
    let store = BucketStore::new(1, Duration::from_secs(20), Arc::new(clock.clone()));
    store.try_acquire("aged-out");
    assert!(store.contains("aged-out"));
    store.evict_expired();
    assert!(
        store.contains("aged-out"),
        "a bucket inside its window survives"
    );
    clock.advance_secs(21);
    store.evict_expired();
    assert!(
        store.contains("aged-out"),
        "one window on it still weighs on the estimate"
    );
    clock.advance_secs(20);
    store.evict_expired();
    assert!(
        !store.contains("aged-out"),
        "evict_expired() must read the injected clock"
    );
}

/// `evict_expired_at` retains buckets while
/// `now - window_start < 2 * window`: strict less-than.
#[tokio::test]
async fn evict_expired_at_evicts_when_age_equals_window() {
    let store = test_store(1, Duration::from_secs(10));
    let t0 = t_zero();
    store.try_acquire_at("at-cutoff", t0);
    store.evict_expired_at(secs(t0, 20));
    assert!(
        !store.contains("at-cutoff"),
        "at age == two windows the bucket must evict (strict `<`, not `<=`)"
    );
}

/// The peer key reads axum's connect info of the edge's peer type: one
/// bucket per peer, whatever client the edge resolved behind it.
#[tokio::test]
async fn the_peer_key_reads_the_connect_info() {
    let app = Router::new()
        .route("/", get(ok))
        .route_layer(at::<_, crate::stack::Sessionless>(RateLimiter::by_peer(
            RateLimitConfig::builder().max_requests(1).build(),
        )));
    assert_eq!(send(&app, get_from("/", A, None)).await, StatusCode::OK);
    let mut behind = get_from("/", A, None);
    resolve(&mut behind, B);
    assert_eq!(
        send(&app, behind).await,
        StatusCode::TOO_MANY_REQUESTS,
        "one peer, one bucket"
    );
}

#[test]
fn warn_threshold_helpers_have_strict_bounds() {
    assert!(should_warn_very_low_max_requests(0));
    assert!(should_warn_very_low_max_requests(4));
    assert!(!should_warn_very_low_max_requests(5));
    assert!(!should_warn_very_low_max_requests(100));
    assert!(!should_warn_very_long_window(Duration::from_secs(3600)));
    assert!(should_warn_very_long_window(Duration::from_secs(3601)));
    assert!(!should_warn_very_long_window(Duration::from_secs(60)));
}

/// A forwarded header is not read: rotating it on one resolved client buys
/// no fresh bucket.
#[tokio::test]
async fn forged_forwarded_headers_share_one_bucket() {
    let app = by_address(1, Duration::from_secs(60));
    let forged = |value: &str| {
        let mut request = from_ip("10.0.0.9");
        request
            .headers_mut()
            .insert("x-forwarded-for", HeaderValue::from_str(value).unwrap());
        request
    };
    assert_eq!(send(&app, forged("10.0.0.1")).await, StatusCode::OK);
    assert_eq!(
        send(&app, forged("10.0.0.2")).await,
        StatusCode::TOO_MANY_REQUESTS,
        "a different forged header must not reset the bucket"
    );
}

/// A header value spelled like an address lives in a different bucket from
/// the client at that address.
#[test]
fn header_key_and_address_key_do_not_collide() {
    let user = axess_identity::testing::user("u-a");
    let a = keys::header_target(&user, Some(&HeaderValue::from_static("10.0.0.5")));
    let b = Target::address("10.0.0.5".parse().unwrap(), Ipv6Grouping::default(), "ip:");
    assert_ne!(a.key, b.key);
    assert!(a.key.starts_with("h:") && b.key.starts_with("ip:"));
}

/// The limiter passes its inner service's readiness on: pending while the
/// inner service is pending, and the inner service's error when its
/// readiness fails.
#[test]
fn the_limiter_passes_readiness_through() {
    use axess_testing::readiness::{NotReady, Unready, poll_ready_once};
    use std::task::Poll;
    type Inner = Unready<axum::http::Response<axum::body::Body>>;
    let limiter = RateLimiter::by_client_address(RateLimitConfig::builder().build());
    let wrap =
        |inner: Inner| limiter.service::<_, crate::stack::Sessionless, std::net::SocketAddr>(inner);
    let inner = Inner::pending();
    let mut service = wrap(inner.clone());
    assert!(poll_ready_once::<_, axum::extract::Request>(&mut service).is_pending());
    assert_eq!(inner.polls(), 1);
    let inner = Inner::failing();
    let mut service = wrap(inner.clone());
    assert_eq!(
        poll_ready_once::<_, axum::extract::Request>(&mut service),
        Poll::Ready(Err(NotReady::Failed))
    );
}
