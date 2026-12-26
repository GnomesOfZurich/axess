#![cfg(all(feature = "service-secret", feature = "testing", feature = "jwt"))]
//! Signed requests with a replay store shared between replicas: a signature
//! one replica accepted is refused at another that shares the store, a store
//! that records nothing is refused when the route is built, a store that
//! cannot answer refuses the request, and a record is kept for the whole span
//! over which its stamp is accepted, and for the tolerance again.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axess_clock::Timestamp;
use axess_clock::testing::MockClock;
use axess_core::middleware::service_secret::{
    SIGNATURE_HEADER, ServiceSecret, ServiceSecretCaller, ServiceSecretCheck, ServiceSecretError,
    ServiceSecrets, SignedRequests,
};
use axess_core::replay::MemoryJtiReplayStore;
use axess_core::stack::{AuthStack, Stacked, level};
use axess_core::testing::fixtures::TEST_PEER;
use axess_factors::jwt::verifier::{JtiReplayError, JtiReplayStore, NoReplay};
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::{Router, routing::post};
use tower::ServiceExt;

const RELAY: &str = "relay-secret-0123456789abcdef0123456789";
const EPOCH: i64 = 1_790_000_000;

async fn echo(caller: ServiceSecretCaller, body: String) -> String {
    format!("{}:{body}", caller.name())
}

fn clock() -> MockClock {
    MockClock::at(Timestamp::from_unix_seconds(EPOCH).expect("valid"))
}

fn secrets() -> ServiceSecrets {
    [ServiceSecret::new("relay", RELAY).expect("long enough")]
        .into_iter()
        .collect()
}

/// A replica: `/hook` addressed to `audience`, with its own check and, when
/// given, the shared store.
fn replica(clock: &MockClock, audience: &str, store: Option<MemoryJtiReplayStore>) -> Router {
    let config = SignedRequests::default()
        .audience(audience)
        .clock(Arc::new(clock.clone()));
    let config = match store {
        Some(store) => config.with_replay_store(store),
        None => config,
    };
    let check = ServiceSecretCheck::signed(secrets(), config).expect("addressed");
    let stack = AuthStack::new((), axess_core::testing::test_edge());
    let routes: Router<Stacked<level::ServiceSecret>> = Router::new().route("/hook", post(echo));
    stack
        .edge(stack.service_secrets(check, routes))
        .serve()
        .into_test_router(TEST_PEER)
}

/// A request to `/hook` signed for `audience` at `at`.
fn signed(audience: &str, at: i64, body: &str) -> Request<Body> {
    let header = ServiceSecret::new("relay", RELAY)
        .expect("long enough")
        .signer()
        .sign_for(
            audience,
            at,
            &Method::POST,
            "/hook",
            &HeaderMap::new(),
            body.as_bytes(),
        );
    Request::builder()
        .method(Method::POST)
        .uri("/hook")
        .header(SIGNATURE_HEADER, header)
        .body(Body::from(body.to_owned()))
        .expect("request")
}

async fn status(app: &Router, req: Request<Body>) -> StatusCode {
    app.clone().oneshot(req).await.expect("infallible").status()
}

#[tokio::test]
async fn a_signature_replayed_to_a_second_replica_sharing_a_store_is_refused() {
    let clock = clock();
    let store = MemoryJtiReplayStore::new().with_clock(Arc::new(clock.clone()));
    let first = replica(&clock, "billing", Some(store.clone()));
    let second = replica(&clock, "billing", Some(store));
    assert_eq!(
        status(&first, signed("billing", EPOCH, "x")).await,
        StatusCode::OK
    );
    assert_eq!(
        status(&second, signed("billing", EPOCH, "x")).await,
        StatusCode::UNAUTHORIZED,
        "the second replica refuses what the first accepted"
    );
    assert_eq!(
        status(&first, signed("billing", EPOCH, "x")).await,
        StatusCode::UNAUTHORIZED,
        "and the first still refuses it"
    );
    assert_eq!(
        status(&second, signed("billing", EPOCH + 1, "x")).await,
        StatusCode::OK,
        "a fresh stamp is a fresh request"
    );
}

/// A stamp is accepted while the clock reads within the tolerance of it,
/// through the last second of that span. A request first accepted as soon
/// as its stamp came into the tolerance is still refused at another replica
/// in that last second, and a second later its stamp is stale.
#[tokio::test]
async fn a_replay_in_the_last_second_its_stamp_is_accepted_is_refused_at_another_replica() {
    let clock = clock();
    let store = MemoryJtiReplayStore::new().with_clock(Arc::new(clock.clone()));
    let first = replica(&clock, "billing", Some(store.clone()));
    let second = replica(&clock, "billing", Some(store));
    let stamp = EPOCH + 300;
    assert_eq!(
        status(&first, signed("billing", stamp, "x")).await,
        StatusCode::OK
    );
    clock.advance_secs(600);
    assert_eq!(
        status(&second, signed("billing", stamp, "x")).await,
        StatusCode::UNAUTHORIZED,
        "the second replica refuses the replay while the stamp is still accepted"
    );
    clock.advance_secs(1);
    assert_eq!(
        status(&second, signed("billing", stamp, "y")).await,
        StatusCode::UNAUTHORIZED,
        "a second later the stamp is stale"
    );
}

/// `req` with a body that ends only once the sender returned is sent on.
fn held_back(req: Request<Body>) -> (Request<Body>, tokio::sync::oneshot::Sender<()>) {
    use http_body_util::BodyExt as _;
    let (release, released) = tokio::sync::oneshot::channel::<()>();
    let req = req.map(|body| {
        Body::new(body.with_trailers(async move {
            released.await.expect("the test releases the body");
            None
        }))
    });
    (req, release)
}

/// The tolerance runs until the whole request is there: a request whose
/// head came in time and whose body came after its stamp had gone stale is
/// refused, at the replica that accepted it before and at another one,
/// whose shared record of it has lapsed by then.
#[tokio::test]
async fn a_body_that_arrives_after_the_stamp_went_stale_is_refused() {
    let clock = clock();
    let store = MemoryJtiReplayStore::new().with_clock(Arc::new(clock.clone()));
    let first = replica(&clock, "billing", Some(store.clone()));
    let second = replica(&clock, "billing", Some(store));
    assert_eq!(
        status(&first, signed("billing", EPOCH, "x")).await,
        StatusCode::OK
    );
    let (replayed, release) = held_back(signed("billing", EPOCH, "x"));
    let answer = tokio::spawn(async move { status(&second, replayed).await });
    // On the current-thread runtime a yield runs the task to the point where
    // it waits for the body.
    tokio::task::yield_now().await;

    clock.advance_secs(3_600);
    release.send(()).expect("the request waits for its body");

    assert_eq!(answer.await.expect("answered"), StatusCode::UNAUTHORIZED);
}

/// Without a shared store each replica remembers only what it accepted
/// itself: the default, for a single process.
#[tokio::test]
async fn without_a_shared_store_each_replica_remembers_only_its_own() {
    let clock = clock();
    let first = replica(&clock, "billing", None);
    let second = replica(&clock, "billing", None);
    assert_eq!(
        status(&first, signed("billing", EPOCH, "x")).await,
        StatusCode::OK
    );
    assert_eq!(
        status(&second, signed("billing", EPOCH, "x")).await,
        StatusCode::OK
    );
    assert_eq!(
        status(&first, signed("billing", EPOCH, "x")).await,
        StatusCode::UNAUTHORIZED
    );
}

/// Two recipients sharing one store keep apart: a request to one is not a
/// replay of the same request to the other.
#[tokio::test]
async fn two_recipients_sharing_a_store_do_not_refuse_each_others_requests() {
    let clock = clock();
    let store = MemoryJtiReplayStore::new().with_clock(Arc::new(clock.clone()));
    let billing = replica(&clock, "billing", Some(store.clone()));
    let invoices = replica(&clock, "invoices", Some(store));
    assert_eq!(
        status(&billing, signed("billing", EPOCH, "x")).await,
        StatusCode::OK
    );
    assert_eq!(
        status(&invoices, signed("invoices", EPOCH, "x")).await,
        StatusCode::OK
    );
}

#[test]
fn a_store_that_records_nothing_is_refused_when_the_route_is_built() {
    let err = ServiceSecretCheck::signed(
        secrets(),
        SignedRequests::default()
            .clock(Arc::new(clock()))
            .audience("billing")
            .with_replay_store(NoReplay),
    )
    .expect_err("a store that records nothing");
    assert!(
        matches!(err, ServiceSecretError::ReplayStoreRecordsNothing),
        "{err}"
    );
    assert!(err.to_string().contains("records nothing"), "{err}");
}

/// A store that answers with an error, and the records it was asked for.
#[derive(Clone, Default)]
struct Asked {
    fail: bool,
    asked: Arc<Mutex<Vec<(String, String, Duration)>>>,
}

impl JtiReplayStore for Asked {
    async fn check_and_record(
        &self,
        sender: &str,
        jti: &str,
        ttl: Duration,
    ) -> Result<(), JtiReplayError> {
        self.asked
            .lock()
            .expect("unpoisoned")
            .push((sender.to_owned(), jti.to_owned(), ttl));
        if self.fail {
            Err(JtiReplayError::Backend("unreachable".to_owned()))
        } else {
            Ok(())
        }
    }
}

fn served_over(store: Asked, tolerance: Duration) -> Router {
    let config = SignedRequests::default()
        .audience("billing")
        .tolerance(tolerance)
        .clock(Arc::new(clock()))
        .with_replay_store(store);
    let check = ServiceSecretCheck::signed(secrets(), config).expect("addressed");
    let stack = AuthStack::new((), axess_core::testing::test_edge());
    let routes: Router<Stacked<level::ServiceSecret>> = Router::new().route("/hook", post(echo));
    stack
        .edge(stack.service_secrets(check, routes))
        .serve()
        .into_test_router(TEST_PEER)
}

#[tokio::test]
async fn a_store_that_cannot_answer_refuses_the_request() {
    let app = served_over(
        Asked {
            fail: true,
            ..Asked::default()
        },
        Duration::from_secs(300),
    );
    assert_eq!(
        status(&app, signed("billing", EPOCH, "x")).await,
        StatusCode::SERVICE_UNAVAILABLE
    );
}

/// A stamp is accepted while the clock reads, in whole seconds, within the
/// tolerance either side of it, so the record is kept until the stamp leaves
/// it, a second past its last whole second, and for the tolerance again, for
/// a replica whose clock runs behind. The sender names the recipient and the
/// caller, and a refused signature is never recorded.
#[tokio::test]
async fn a_record_is_kept_for_the_whole_span_its_stamp_is_accepted() {
    let store = Asked::default();
    let app = served_over(store.clone(), Duration::from_secs(60));
    assert_eq!(
        status(&app, signed("billing", EPOCH, "x")).await,
        StatusCode::OK
    );
    assert_eq!(
        status(&app, signed("invoices", EPOCH, "y")).await,
        StatusCode::UNAUTHORIZED
    );
    for (stamp, body) in [(EPOCH - 60, "early"), (EPOCH + 60, "late")] {
        assert_eq!(
            status(&app, signed("billing", stamp, body)).await,
            StatusCode::OK
        );
    }
    let asked = store.asked.lock().expect("unpoisoned").clone();
    let ttls: Vec<Duration> = asked.iter().map(|(_, _, ttl)| *ttl).collect();
    assert_eq!(
        ttls,
        [121, 61, 181].map(Duration::from_secs),
        "the rest of the stamp's span, one second, and the tolerance again"
    );
    let (sender, jti, _) = &asked[0];
    assert!(
        sender.contains("billing") && sender.contains("relay"),
        "{sender}"
    );
    assert!(
        jti.len() == 64 && jti.bytes().all(|b| b.is_ascii_hexdigit()),
        "the request's digest in hex: {jti}"
    );
}

/// The `Debug` form of a configuration says whether a shared replay store
/// is set, so a start-up log does not claim a protection that is missing.
#[test]
fn debug_output_says_whether_a_shared_store_is_set() {
    let clock = clock();
    let without = SignedRequests::default()
        .clock(Arc::new(clock.clone()))
        .audience("billing");
    assert!(
        format!("{without:?}").contains("shared_replay_store: false"),
        "{without:?}"
    );
    let with = without.with_replay_store(MemoryJtiReplayStore::new().with_clock(Arc::new(clock)));
    assert!(
        format!("{with:?}").contains("shared_replay_store: true"),
        "{with:?}"
    );
}

/// A replay whose head reaches a second replica in the last second its stamp
/// is accepted, and whose body ends after the shared record has gone, is
/// refused there: the time a body takes does not outlast the record.
#[tokio::test]
async fn a_replay_with_a_slow_body_is_refused_at_another_replica() {
    use http_body_util::BodyExt as _;
    let clock = clock();
    let store = MemoryJtiReplayStore::new().with_clock(Arc::new(clock.clone()));
    let first = replica(&clock, "billing", Some(store.clone()));
    let second = replica(&clock, "billing", Some(store));
    assert_eq!(
        status(&first, signed("billing", EPOCH, "x")).await,
        StatusCode::OK
    );

    clock.advance_secs(300);
    let mut slow = signed("billing", EPOCH, "x");
    let later = clock.clone();
    *slow.body_mut() = Body::new(
        http_body_util::Full::new(axum::body::Bytes::from_static(b"x")).map_frame(move |frame| {
            later.advance_secs(302);
            frame
        }),
    );
    assert_eq!(status(&second, slow).await, StatusCode::UNAUTHORIZED);
}
