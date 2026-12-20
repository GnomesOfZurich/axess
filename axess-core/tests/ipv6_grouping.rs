//! One IPv6 grouping, set on the stack's edge, names a client to the request
//! rate limiter, the login throttle and the device fingerprint alike: under
//! a /48 grouping two addresses of one /48 are one client to all three, and
//! under the default /64 they are two. A grouping outside 32 to 64 bits is
//! refused when it is built.

#![cfg(all(feature = "testing", feature = "device"))]

use axess_clock::testing::MockClock;
use axess_core::authn::RequestAudit;
use axess_core::authn::factor::{FactorCredential, ZeroizedString};
use axess_core::authn::service::{AuthnService, FactorOutcome, LoginOutcome};
use axess_core::authn::types::{LockoutPolicy, Throttle};
use axess_core::authn::{TenantId, UserId};
use axess_core::blocking::KdfExecutor;
use axess_core::client_address::{ClientAddress, Ipv6Grouping, TrustedProxies};
use axess_core::device::{
    DefaultFingerprintExtractor, DeviceFingerprintExtractor, ResolveContext, TenantPepperResolver,
};
use axess_core::stack::prelude::*;
use axess_core::stack::{AuthStack, Edge, Sessionless, Stacked};
use axess_core::testing::fixtures as common;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_core::testing::test_session;
use axess_core::{RateLimitConfig, RateLimiter};
use axum::Router;
use axum::body::Body;
use axum::http::{Extensions, HeaderMap, HeaderValue, Request, StatusCode, header};
use axum::routing::get;
use http_body_util::BodyExt;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tower::ServiceExt;

/// Two clients of one /48, in different /64s.
const FIRST: &str = "2001:db8:1:1::7";
const SECOND: &str = "2001:db8:1:2::9";

fn ip(text: &str) -> IpAddr {
    text.parse().expect("an IP address")
}

fn grouped_48() -> Ipv6Grouping {
    Ipv6Grouping::new(48).expect("48 bits is a grouping")
}

/// An edge behind a loopback proxy, which names the client in
/// `X-Forwarded-For`, with `grouping` set or left at its default.
fn edge(grouping: Option<Ipv6Grouping>) -> Edge {
    let edge = Edge::new(TrustedProxies::loopback_only());
    match grouping {
        Some(grouping) => edge.ipv6_grouping(grouping),
        None => edge,
    }
}

/// `routes` served under `edge`, reached through a loopback proxy.
fn served(edge: Edge, routes: Router<Stacked<Sessionless>>) -> Router {
    AuthStack::new((), edge)
        .edge(routes)
        .serve()
        .into_test_router(SocketAddr::from(([127, 0, 0, 1], 40_000)))
}

/// One request the proxy forwards for `client`: its status and body.
async fn from(app: &Router, client: &str) -> (StatusCode, String) {
    let request = Request::builder()
        .uri("/")
        .header("X-Forwarded-For", client)
        .body(Body::empty())
        .expect("a request");
    let response = app.clone().oneshot(request).await.expect("infallible");
    let status = response.status();
    let body = response
        .into_body()
        .collect()
        .await
        .expect("a body")
        .to_bytes();
    (status, String::from_utf8(body.to_vec()).expect("utf-8"))
}

#[test]
fn a_grouping_outside_32_to_64_bits_is_refused() {
    for prefix in [0, 16, 31, 65, 96, 128, 255] {
        let refused = Ipv6Grouping::new(prefix).expect_err("outside 32 to 64 bits");
        assert_eq!(refused.prefix(), prefix);
    }
    for prefix in [32, 40, 48, 56, 64] {
        assert_eq!(
            Ipv6Grouping::new(prefix).expect("a grouping").prefix(),
            prefix
        );
    }
    assert_eq!(Ipv6Grouping::default().prefix(), 64, "the default is /64");
}

/// The edge's grouping is the one a handler's `ClientAddress` carries.
#[tokio::test]
async fn the_edge_hands_its_grouping_to_the_client_address() {
    async fn seen(address: ClientAddress) -> String {
        format!(
            "{} /{} {}",
            address.ip(),
            address.ipv6_grouping().prefix(),
            address.network()
        )
    }
    let routes = || Router::new().route("/", get(seen));
    let grouped = served(edge(Some(grouped_48())), routes());
    assert_eq!(
        from(&grouped, FIRST).await,
        (StatusCode::OK, format!("{FIRST} /48 2001:db8:1::")),
    );
    let default = served(edge(None), routes());
    assert_eq!(
        from(&default, FIRST).await,
        (StatusCode::OK, format!("{FIRST} /64 2001:db8:1:1::")),
    );
}

/// Under a /48 grouping the second client of one /48 draws on the first
/// one's bucket; under the default each /64 has its own.
#[tokio::test]
async fn under_a_48_grouping_two_addresses_of_one_48_share_a_rate_limit_bucket() {
    let clock = common::test_clock();
    let limited = |grouping| {
        let config = RateLimitConfig::builder()
            .max_requests(1)
            .window(Duration::from_secs(60))
            .clock(clock.clone())
            .build();
        served(
            edge(grouping),
            Router::new()
                .route("/", get(|| async { "ok" }))
                .gate(RateLimiter::by_client_address(config)),
        )
    };
    let grouped = limited(Some(grouped_48()));
    assert_eq!(from(&grouped, FIRST).await.0, StatusCode::OK);
    assert_eq!(
        from(&grouped, SECOND).await.0,
        StatusCode::TOO_MANY_REQUESTS,
        "two addresses of one /48 are two buckets under a /48 grouping"
    );
    let default = limited(None);
    assert_eq!(from(&default, FIRST).await.0, StatusCode::OK);
    assert_eq!(
        from(&default, SECOND).await.0,
        StatusCode::OK,
        "two /64s share a bucket under the default grouping"
    );
}

/// The audit records the edge's requests carry, kept as a handler read them.
async fn audits(grouping: Option<Ipv6Grouping>) -> Vec<RequestAudit> {
    let kept: Arc<Mutex<Vec<RequestAudit>>> = Arc::default();
    let into = Arc::clone(&kept);
    let routes = Router::new().route(
        "/",
        get(move |audit: RequestAudit| {
            let into = Arc::clone(&into);
            async move {
                into.lock().expect("unpoisoned").push(audit);
                "kept"
            }
        }),
    );
    let app = served(edge(grouping), routes);
    for client in [FIRST, SECOND] {
        assert_eq!(from(&app, client).await.0, StatusCode::OK);
    }
    kept.lock().expect("unpoisoned").clone()
}

/// A wrong password from the client `audit` names, on a fresh session.
async fn wrong_guess(
    service: &AuthnService<MockIdentityStore, MockFactorStore>,
    audit: RequestAudit,
) -> FactorOutcome {
    let service = service.with_audit_context(audit);
    let session = test_session();
    let begun = service
        .begin_login("alice", "default", &session)
        .await
        .expect("a login begins");
    assert!(
        matches!(begun, LoginOutcome::FactorRequired(_)),
        "{begun:?}"
    );
    service
        .verify_factor(
            &FactorCredential::Password(ZeroizedString::new("wrong")),
            &session,
        )
        .await
        .expect("a verdict")
}

/// A service whose one user, `alice`, signs in with a password, on `clock`.
fn password_service(clock: &MockClock) -> AuthnService<MockIdentityStore, MockFactorStore> {
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(common::test_tenant())
        .with_user(common::test_user("u1", "alice"))
        .with_lockout_policy(LockoutPolicy {
            max_attempts: 100,
            ..LockoutPolicy::default()
        });
    let factors = MockFactorStore::new()
        .with_factor(common::user_scope(), common::password_config("Sample2+"))
        .with_method(&common::uid("u1"), common::password_method());
    AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .with_kdf_executor(Arc::new(KdfExecutor::inline()))
        .build()
}

/// Under a /48 grouping a wrong guess from one /64 delays the next guess
/// from another /64 of the same /48; under the default it does not.
#[tokio::test]
async fn under_a_48_grouping_two_addresses_of_one_48_share_a_throttle_key() {
    let subject = |address: &str, grouping| {
        Throttle::default().subject(
            &TenantId::system(),
            &UserId::system(),
            Some(ip(address)),
            grouping,
        )
    };
    assert_eq!(subject(FIRST, grouped_48()), subject(SECOND, grouped_48()));
    assert_ne!(
        subject(FIRST, Ipv6Grouping::default()),
        subject(SECOND, Ipv6Grouping::default())
    );

    let clock = common::test_clock();
    let [first, second] =
        <[RequestAudit; 2]>::try_from(audits(Some(grouped_48())).await).expect("two requests");
    let service = password_service(&clock);
    assert!(matches!(
        wrong_guess(&service, first).await,
        FactorOutcome::InvalidCredential
    ));
    let next = wrong_guess(&service, second).await;
    assert!(
        matches!(next, FactorOutcome::Throttled { .. }),
        "a guess from the same /48 is not delayed: {next:?}"
    );

    let [first, second] = <[RequestAudit; 2]>::try_from(audits(None).await).expect("two requests");
    let service = password_service(&clock);
    assert!(matches!(
        wrong_guess(&service, first).await,
        FactorOutcome::InvalidCredential
    ));
    let next = wrong_guess(&service, second).await;
    assert!(
        matches!(next, FactorOutcome::InvalidCredential),
        "a guess from another /64 is delayed under the default grouping: {next:?}"
    );
}

fn browser() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(header::USER_AGENT, HeaderValue::from_static("Mozilla/5.0"));
    headers
}

/// Under a /48 grouping two addresses of one /48 fingerprint alike; under
/// the default they do not. A resolver reads the grouping the edge set from
/// its context.
#[tokio::test]
async fn under_a_48_grouping_two_addresses_of_one_48_share_a_fingerprint() {
    let pepper: TenantPepperResolver = Arc::new(|_: &TenantId| [7u8; 32]);
    let extractor = DefaultFingerprintExtractor::new(pepper);
    let tenant = TenantId::system();
    let print = |address: &str, grouping| {
        extractor
            .extract(&tenant, &browser(), Some(ip(address)), grouping)
            .expect("a fingerprint")
    };
    assert_eq!(print(FIRST, grouped_48()), print(SECOND, grouped_48()));
    assert_ne!(
        print(FIRST, Ipv6Grouping::default()),
        print(SECOND, Ipv6Grouping::default())
    );

    let kept: Arc<Mutex<Option<Extensions>>> = Arc::default();
    let into = Arc::clone(&kept);
    let routes = Router::new().route(
        "/",
        get(move |extensions: Extensions| {
            let into = Arc::clone(&into);
            async move {
                *into.lock().expect("unpoisoned") = Some(extensions);
                "kept"
            }
        }),
    );
    let app = served(edge(Some(grouped_48())), routes);
    assert_eq!(from(&app, FIRST).await.0, StatusCode::OK);
    let (mut head, ()) = Request::new(()).into_parts();
    head.extensions = kept
        .lock()
        .expect("unpoisoned")
        .take()
        .expect("the handler ran");
    let context = ResolveContext::for_test(&head);
    assert_eq!(context.address(), Some(ip(FIRST)));
    assert_eq!(context.ipv6_grouping(), grouped_48());
}
