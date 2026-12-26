//! What a limiter does with a request whose key it cannot read: a direct
//! principal key's guest, limited per client address and reported once per
//! route at `error`; a login value that names no identifier, per client
//! address at `warn`; an authenticated caller without the keyed header, on
//! a fixed slot of its own.

use super::*;
use axess_testing::mock_tracing::TracingCapture;
use tracing::Level;

/// A request that names no principal is limited with its own client
/// address, so one anonymous client cannot use up a budget everyone shares.
#[tokio::test]
async fn a_missing_principal_is_keyed_on_the_client_address() {
    for limiter in [RateLimiter::by_user(cfg(1))] {
        let app = Router::new()
            .route("/", get(ok))
            .route_layer(at::<_, crate::stack::Guarded>(limiter.clone()));
        let guest = guest();
        assert_eq!(
            send(&app, get_from("/", A, Some(&guest))).await,
            StatusCode::OK
        );
        assert_eq!(
            send(&app, get_from("/", B, Some(&guest))).await,
            StatusCode::OK
        );
        let keys: Vec<String> = limiter.shared.store.keys();
        assert!(keys.iter().all(|key| key.starts_with("anon:")), "{keys:?}");
        assert_eq!(keys.len(), 2, "two addresses, two buckets");
    }
}

/// The guest of a direct principal key is wiring the type could not check:
/// reported at `error`, once for the route.
#[tokio::test]
async fn a_missing_principal_is_reported_once_per_route() {
    let capture = TracingCapture::install();
    let app = Router::new()
        .route("/", get(ok))
        .route_layer(at::<_, crate::stack::Guarded>(RateLimiter::by_tenant(cfg(
            10,
        ))));
    let guest = guest();
    for _ in 0..3 {
        send(&app, get_from("/", A, Some(&guest))).await;
    }
    let errors = capture
        .events()
        .iter()
        .filter(|e| e.level == Level::ERROR)
        .count();
    assert_eq!(errors, 1, "{:?}", capture.events());
}

/// A session that could not be checked is no sign of how the limiter is
/// attached: it is limited per client address, and nothing is reported.
#[tokio::test]
async fn an_unverified_session_is_no_wiring_fault() {
    let capture = TracingCapture::install();
    let app = Router::new()
        .route("/", get(ok))
        .route_layer(at::<_, crate::stack::Guarded>(RateLimiter::by_user(cfg(1))));
    let unverified = unverified();
    for (ip, status) in [
        (A, StatusCode::OK),
        (A, StatusCode::TOO_MANY_REQUESTS),
        (B, StatusCode::OK),
    ] {
        assert_eq!(
            send(&app, get_from("/", ip, Some(&unverified))).await,
            status
        );
    }
    assert!(!capture.contains("no signed-in principal"));
}

/// An authenticated caller who leaves out the keyed header, or sends a value
/// that is not text, holds one fixed slot of its own, not a second budget in
/// the address bucket.
#[test]
fn an_authenticated_caller_without_the_header_has_a_fixed_user_slot() {
    let user = axess_identity::testing::user("u-a");
    let other = axess_identity::testing::user("u-b");
    let absent = keys::header_target(&user, None).key;
    let binary =
        keys::header_target(&user, Some(&HeaderValue::from_bytes(b"\xff\xfe").unwrap())).key;
    assert_eq!(absent, binary, "one slot for every unusable value");
    assert!(absent.starts_with(&format!("h:{user}:")), "{absent}");
    assert_ne!(absent, keys::header_target(&other, None).key, "per user");
}

/// A request whose key the limiter reads is limited on that key.
#[tokio::test]
async fn a_present_principal_is_limited_on_it() {
    let app = Router::new()
        .route("/", get(ok))
        .route_layer(at::<_, crate::stack::Guarded>(RateLimiter::by_user(cfg(1))));
    let user = signed_in("u-p", "t-p").await;
    assert_eq!(
        send(&app, get_from("/", A, Some(&user))).await,
        StatusCode::OK
    );
    assert_eq!(
        send(&app, get_from("/", B, Some(&user))).await,
        StatusCode::TOO_MANY_REQUESTS,
        "one user from two addresses, one bucket"
    );
}
