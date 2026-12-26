//! `tests`: the unit tests of `service_secret.rs`, kept beside it per the
//! 200-line inline-test rule in AGENTS.md.

use super::*;
use axess_clock::Timestamp;
use axess_clock::testing::MockClock;
use axum::{
    Router,
    http::{
        Method,
        header::{CONTENT_ENCODING, CONTENT_TYPE},
    },
    routing::post,
};
use std::time::Duration;
use tower::ServiceExt;

const RELAY: &str = "relay-secret-0123456789abcdef0123456789";
const OTHER: &str = "other-secret-0123456789abcdef0123456789";
const EPOCH: i64 = 1_790_000_000;
const AUDIENCE: &str = "billing";

/// The default configuration a route needs: addressed to [`AUDIENCE`].
fn addressed() -> SignedRequests {
    SignedRequests::default().audience(AUDIENCE)
}

fn secret(name: &str, value: &str) -> ServiceSecret {
    ServiceSecret::new(name, value).expect("long enough")
}

async fn echo(caller: ServiceSecretCaller, body: String) -> String {
    format!("{}:{body}", caller.name())
}

/// `/hook` under `check`, served through the stack.
fn app(check: ServiceSecretCheck) -> Router {
    let stack = crate::stack::AuthStack::new((), crate::testing::test_edge());
    let routes: Router<crate::stack::Stacked<crate::stack::level::ServiceSecret>> =
        Router::new().route("/hook", post(echo));
    stack
        .edge(stack.service_secrets(check, routes))
        .serve()
        .into_test_router(crate::testing::fixtures::TEST_PEER)
}

async fn send(app: &Router, req: Request<Body>) -> (StatusCode, HeaderMap, String) {
    let res = app.clone().oneshot(req).await.expect("infallible");
    let status = res.status();
    let headers = res.headers().clone();
    let body = axum::body::to_bytes(res.into_body(), 1024)
        .await
        .expect("body");
    (
        status,
        headers,
        String::from_utf8(body.to_vec()).expect("utf8"),
    )
}

fn post_with(header: Option<(&str, &str)>) -> Request<Body> {
    let mut req = Request::post("/hook");
    if let Some((name, value)) = header {
        req = req.header(name, value);
    }
    req.body(Body::empty()).expect("request")
}

#[tokio::test]
async fn a_matching_bearer_secret_names_its_caller() {
    let app = app(ServiceSecretCheck::bearer(
        ServiceSecrets::new().with(secret("mail-relay", RELAY)),
    ));
    let auth = format!("bearer {RELAY}");
    let (status, _, body) = send(&app, post_with(Some(("authorization", &auth)))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "mail-relay:");
}

#[tokio::test]
async fn a_wrong_or_missing_secret_is_unauthorized_with_a_bearer_challenge() {
    let app = app(ServiceSecretCheck::bearer(
        ServiceSecrets::new().with(secret("mail-relay", RELAY)),
    ));
    let basic = format!("Basic {RELAY}");
    for header in [
        None,
        Some(("authorization", "Bearer wrong")),
        Some(("authorization", basic.as_str())),
        Some(("authorization", "Bearer")),
    ] {
        let (status, headers, _) = send(&app, post_with(header)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{header:?}");
        assert_eq!(
            headers.get(WWW_AUTHENTICATE).map(HeaderValue::as_bytes),
            Some(&b"Bearer"[..]),
            "{header:?}"
        );
    }
}

#[tokio::test]
async fn an_unconfigured_route_answers_not_found_in_every_mode() {
    for check in [
        ServiceSecretCheck::bearer(ServiceSecrets::new()),
        ServiceSecretCheck::signed(ServiceSecrets::new(), addressed()).expect("addressed"),
    ] {
        let (status, _, _) =
            send(&app(check), post_with(Some(("authorization", "Bearer x")))).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
}

/// A path no route matches, answered by the routes of `/hook` under a
/// configured check and a public route, merged in the order given.
async fn unmatched(machine_merged_in: bool, public_fallback: bool) -> StatusCode {
    use crate::stack::{AuthStack, Sessionless, Stacked};
    let stack = AuthStack::new((), crate::testing::test_edge());
    let routes: Router<Stacked<crate::stack::level::ServiceSecret>> =
        Router::new().route("/hook", post(echo));
    let machine = stack.service_secrets(
        ServiceSecretCheck::bearer(ServiceSecrets::new().with(secret("mail-relay", RELAY))),
        routes,
    );
    let mut public: Router<Stacked<Sessionless>> =
        Router::new().route("/open", axum::routing::get(|| async { "open" }));
    if public_fallback {
        public = public.fallback(|| async { StatusCode::GONE });
    }
    let merged = if machine_merged_in {
        public.merge(machine)
    } else {
        machine.merge(public)
    };
    let app = stack
        .edge(merged)
        .serve()
        .into_test_router(crate::testing::fixtures::TEST_PEER);
    let request = Request::get("/nowhere")
        .body(Body::empty())
        .expect("request");
    send(&app, request).await.0
}

#[tokio::test]
async fn the_router_merged_in_answers_unmatched_paths_unless_the_other_sets_a_fallback() {
    assert_eq!(unmatched(true, false).await, StatusCode::UNAUTHORIZED);
    assert_eq!(unmatched(false, false).await, StatusCode::NOT_FOUND);
    assert_eq!(unmatched(true, true).await, StatusCode::GONE);
    assert_eq!(unmatched(false, true).await, StatusCode::GONE);
}

#[tokio::test]
async fn a_named_header_carries_the_whole_secret_without_a_challenge() {
    let check = ServiceSecretCheck::header(
        ServiceSecrets::new().with(secret("intake", RELAY)),
        HeaderName::from_static("x-intake-secret"),
    );
    let app = app(check);
    let padded = format!(" {RELAY} ");
    let (status, _, body) = send(&app, post_with(Some(("x-intake-secret", &padded)))).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "intake:"));

    let bearer = format!("Bearer {RELAY}");
    let (status, headers, _) = send(&app, post_with(Some(("authorization", &bearer)))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(headers.get(WWW_AUTHENTICATE).is_none());
}

#[test]
fn rotation_accepts_old_and_new_and_tells_them_apart() {
    let secrets: ServiceSecrets = [secret("relay-old", RELAY), secret("relay-new", OTHER)]
        .into_iter()
        .collect();
    let name = |s: &str| secrets.identify(s.as_bytes()).map(|c| c.name());
    assert_eq!(name(RELAY).as_deref(), Some("relay-old"));
    assert_eq!(name(OTHER).as_deref(), Some("relay-new"));
    assert!(name("neither").is_none());
    assert!(name("").is_none());
}

#[test]
fn a_short_secret_is_refused_and_surrounding_whitespace_is_trimmed() {
    let short = "x".repeat(MIN_SECRET_LEN - 1);
    assert!(matches!(
        ServiceSecret::new("x", &format!(" {short}\n")),
        Err(ServiceSecretError::TooShort { len, .. }) if len == MIN_SECRET_LEN - 1
    ));
    let secrets = ServiceSecrets::new().with(secret("x", &format!("{RELAY}\n")));
    assert!(secrets.identify(RELAY.as_bytes()).is_some());
}

#[test]
fn debug_output_names_the_caller_but_not_the_secret() {
    let rendered = format!(
        "{:?} {:?}",
        secret("relay", RELAY),
        secret("relay", RELAY).signer()
    );
    assert!(rendered.contains("relay"));
    assert!(!rendered.contains(RELAY));
}

#[test]
fn a_secret_file_is_read_and_a_missing_one_is_an_error() {
    let dir = std::env::temp_dir().join(format!("axess-service-secret-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("secret");
    std::fs::write(&path, format!("{RELAY}\n")).expect("write");
    let loaded = ServiceSecret::from_file("relay", &path).expect("readable");
    assert!(
        ServiceSecrets::new()
            .with(loaded)
            .identify(RELAY.as_bytes())
            .is_some()
    );

    assert!(matches!(
        ServiceSecret::from_file("relay", dir.join("absent")),
        Err(ServiceSecretError::Read { .. })
    ));
    std::fs::remove_dir_all(&dir).expect("cleanup");
}

/// A request rebuilt without its extensions after the check is the
/// defensive branch: a reader of its caller answers 500.
#[tokio::test]
async fn a_reader_of_a_request_the_check_never_saw_answers_500() {
    let mut parts = Request::post("/hook")
        .body(())
        .expect("a request")
        .into_parts()
        .0;
    let state = crate::stack::Stacked::<crate::stack::level::ServiceSecret>::new(());
    assert_eq!(
        ServiceSecretCaller::from_request_parts(&mut parts, &state).await,
        Err(StatusCode::INTERNAL_SERVER_ERROR)
    );
}

/// The check passes its inner service's readiness on: pending while the
/// inner service is pending, and the inner service's error when its
/// readiness fails. A check that answered `Ready` by itself would take
/// requests its inner service has no room for.
#[test]
fn the_check_passes_readiness_through() {
    use axess_testing::readiness::{NotReady, Unready, poll_ready_once};
    let layer =
        ServiceSecretCheck::bearer(ServiceSecrets::new().with(secret("relay", RELAY))).into_layer();

    let inner = Unready::<Response>::pending();
    let mut service = layer.layer(inner.clone());
    assert!(
        poll_ready_once::<_, Request<Body>>(&mut service).is_pending(),
        "a pending inner service leaves the check pending"
    );
    assert_eq!(inner.polls(), 1, "the inner service was asked");

    let inner = Unready::<Response>::failing();
    let mut service = layer.layer(inner.clone());
    assert_eq!(
        poll_ready_once::<_, Request<Body>>(&mut service),
        Poll::Ready(Err(NotReady::Failed)),
        "the inner service's readiness error is the check's"
    );
    assert_eq!(inner.polls(), 1, "the inner service was asked");
}

// ── Signed requests ───────────────────────────────────────────────────────

fn signed_app(clock: &MockClock, config: SignedRequests) -> Router {
    let secrets: ServiceSecrets = [secret("relay", RELAY), secret("other", OTHER)]
        .into_iter()
        .collect();
    app(
        ServiceSecretCheck::signed(secrets, config.clock(Arc::new(clock.clone())))
            .expect("addressed"),
    )
}

fn signed(value: &str, at: i64, method: Method, target: &str, body: &str) -> Request<Body> {
    let header = secret("caller", value).signer().sign_for(
        AUDIENCE,
        at,
        &method,
        target,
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

fn clock() -> MockClock {
    MockClock::at(Timestamp::from_unix_seconds(EPOCH).expect("valid"))
}

#[tokio::test]
async fn a_signed_request_reaches_the_handler_with_its_body_and_caller() {
    let app = signed_app(&clock(), addressed());
    let (status, _, body) = send(&app, signed(OTHER, EPOCH, Method::POST, "/hook", "{}")).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "other:{}"));
}

#[tokio::test]
async fn a_signature_over_anything_else_is_refused() {
    let app = signed_app(&clock(), addressed());
    let tampered = {
        let mut req = signed(RELAY, EPOCH, Method::POST, "/hook", "{}");
        *req.body_mut() = Body::from("{\"x\":1}");
        req
    };
    for req in [
        tampered,
        signed(RELAY, EPOCH, Method::PUT, "/hook", "{}"),
        signed(RELAY, EPOCH, Method::POST, "/other", "{}"),
        signed(
            "not-a-configured-secret-0123456789abcdef",
            EPOCH,
            Method::POST,
            "/hook",
            "{}",
        ),
        post_with(Some(("x-axess-signature", "t=1,v2=zz"))),
        post_with(None),
    ] {
        assert_eq!(send(&app, req).await.0, StatusCode::UNAUTHORIZED);
    }
}

#[tokio::test]
async fn a_signature_outside_the_tolerance_is_refused_either_side() {
    let config = addressed().tolerance(Duration::from_secs(60));
    let app = signed_app(&clock(), config);
    for at in [EPOCH - 61, EPOCH + 61] {
        let req = signed(RELAY, at, Method::POST, "/hook", "");
        assert_eq!(send(&app, req).await.0, StatusCode::UNAUTHORIZED, "{at}");
    }
    let req = signed(RELAY, EPOCH - 60, Method::POST, "/hook", "");
    assert_eq!(send(&app, req).await.0, StatusCode::OK);
}

#[tokio::test]
async fn a_replayed_signature_is_refused_and_forgotten_after_the_tolerance() {
    let clock = clock();
    let app = signed_app(&clock, addressed());
    let first = send(&app, signed(RELAY, EPOCH, Method::POST, "/hook", "x")).await;
    assert_eq!(first.0, StatusCode::OK);
    let again = send(&app, signed(RELAY, EPOCH, Method::POST, "/hook", "x")).await;
    assert_eq!(again.0, StatusCode::UNAUTHORIZED);
    // A fresh timestamp is a fresh signature.
    let later = send(&app, signed(RELAY, EPOCH + 1, Method::POST, "/hook", "x")).await;
    assert_eq!(later.0, StatusCode::OK);
}

#[tokio::test]
async fn a_body_over_the_limit_is_refused_before_the_signature_is_checked() {
    let app = signed_app(&clock(), addressed().max_body_bytes(4));
    let req = signed(RELAY, EPOCH, Method::POST, "/hook", "12345");
    assert_eq!(send(&app, req).await.0, StatusCode::PAYLOAD_TOO_LARGE);
}

/// The recipe the docs give a caller that is not written in Rust, computed
/// here without the library's own helpers.
#[test]
fn the_signature_header_follows_the_documented_recipe() {
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    let header = secret("relay", RELAY).signer().sign_for(
        AUDIENCE,
        EPOCH,
        &Method::POST,
        "/hook?a=1",
        &headers,
        b"body",
    );

    let mut key = crate::session::hmac::new_signer(RELAY.as_bytes());
    hmac::Mac::update(&mut key, b"axess-service-signature-v1");
    let key = hmac::Mac::finalize(key).into_bytes();
    let hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
    let tag = |message: String| {
        let mut mac = crate::session::hmac::new_signer(&key);
        hmac::Mac::update(&mut mac, message.as_bytes());
        hex(&hmac::Mac::finalize(mac).into_bytes())
    };
    let sha = |text: &str| hex(&sha2::Sha256::digest(text.as_bytes()));
    let v2 = tag(format!("v2\n{EPOCH}\nPOST\n/hook?a=1\nbilling\nbody"));
    let v3 = tag(format!(
        "v3\n{EPOCH}\nPOST\n/hook?a=1\nbilling\n{}\n{}\nbody",
        sha("application/json"),
        sha("")
    ));

    assert_eq!(
        header.to_str().expect("ascii"),
        format!("t={EPOCH},v2={v2},v3={v3}")
    );
}

// ── Replay memory ─────────────────────────────────────────────────────────

fn verifier(clock: &MockClock, config: SignedRequests) -> (Verifier, ServiceSecrets) {
    let secrets: ServiceSecrets = [secret("relay", RELAY)].into_iter().collect();
    (
        Verifier::new(config.clock(Arc::new(clock.clone()))),
        secrets,
    )
}

async fn verdict(v: &Verifier, secrets: &ServiceSecrets, at: i64, body: &str) -> StatusCode {
    match v
        .verify(secrets, signed(RELAY, at, Method::POST, "/hook", body))
        .await
    {
        Ok(_) => StatusCode::OK,
        Err(status) => status,
    }
}

/// With a tolerance of 80 s the sweep interval is 10 s. An entry that has
/// expired stays until the next sweep falls due, and is swept when it does.
#[tokio::test]
async fn expired_entries_are_swept_on_a_schedule_not_on_every_request() {
    let clock = clock();
    let config = addressed().tolerance(Duration::from_secs(80));
    let (v, secrets) = verifier(&clock, config);

    assert_eq!(verdict(&v, &secrets, EPOCH, "a").await, StatusCode::OK);
    clock.advance_secs(75);
    assert_eq!(verdict(&v, &secrets, EPOCH + 75, "b").await, StatusCode::OK);
    assert_eq!(v.remembered(), 2);

    // "a" is now 81 s old and expired, but the last sweep was 6 s ago: not
    // due, so it is still held, and a request every second would not change
    // that.
    clock.advance_secs(6);
    assert_eq!(verdict(&v, &secrets, EPOCH + 81, "c").await, StatusCode::OK);
    assert_eq!(v.remembered(), 3, "no sweep inside the interval");

    clock.advance_secs(5);
    assert_eq!(verdict(&v, &secrets, EPOCH + 86, "d").await, StatusCode::OK);
    assert_eq!(
        v.remembered(),
        3,
        "the sweep dropped only the expired entry"
    );
}

/// An expired entry that has not been swept yet does not turn a replay of its
/// signature into anything but the refusal it already gets.
#[tokio::test]
async fn an_unswept_expired_entry_changes_no_answer() {
    let clock = clock();
    let config = addressed().tolerance(Duration::from_secs(80));
    let (v, secrets) = verifier(&clock, config);
    assert_eq!(verdict(&v, &secrets, EPOCH, "a").await, StatusCode::OK);
    clock.advance_secs(75);
    assert_eq!(verdict(&v, &secrets, EPOCH + 75, "b").await, StatusCode::OK);
    clock.advance_secs(6);
    assert_eq!(
        verdict(&v, &secrets, EPOCH, "a").await,
        StatusCode::UNAUTHORIZED,
        "stale by timestamp, held or not"
    );
}

#[tokio::test]
async fn a_full_cache_refuses_a_new_signature_and_never_evicts_a_live_one() {
    let clock = clock();
    let config = addressed()
        .tolerance(Duration::from_secs(60))
        .max_remembered(3);
    let (v, secrets) = verifier(&clock, config);
    for body in ["1", "2", "3"] {
        assert_eq!(verdict(&v, &secrets, EPOCH, body).await, StatusCode::OK);
    }
    assert_eq!(
        verdict(&v, &secrets, EPOCH, "4").await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(v.remembered(), 3);
    // The oldest live entry is still held: replaying it is a replay, not a
    // free pass bought by the flood.
    assert_eq!(
        verdict(&v, &secrets, EPOCH, "1").await,
        StatusCode::UNAUTHORIZED
    );
    // Once the three expire, a sweep makes room.
    clock.advance_secs(61);
    assert_eq!(verdict(&v, &secrets, EPOCH + 61, "5").await, StatusCode::OK);
    assert_eq!(v.remembered(), 1);
}

#[tokio::test]
async fn a_full_cache_answers_503_through_the_layer() {
    let clock = clock();
    let app = signed_app(&clock, addressed().max_remembered(1));
    assert_eq!(
        send(&app, signed(RELAY, EPOCH, Method::POST, "/hook", "a"))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        send(&app, signed(RELAY, EPOCH, Method::POST, "/hook", "b"))
            .await
            .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
}

/// The unaddressed form an older caller still sends.
fn signed_v1(value: &str, at: i64, target: &str, body: &str) -> Request<Body> {
    let key = secret("caller", value).signing_key;
    let tag = signature::sign_bytes(&key, at, &Method::POST, target, body.as_bytes());
    let hex: String = tag.iter().map(|b| format!("{b:02x}")).collect();
    Request::builder()
        .method(Method::POST)
        .uri("/hook")
        .header(SIGNATURE_HEADER, format!("t={at},v1={hex}"))
        .body(Body::from(body.to_owned()))
        .expect("request")
}

fn signed_for(audience: &str, value: &str, at: i64, target: &str, body: &str) -> Request<Body> {
    let header = secret("caller", value).signer().sign_for(
        audience,
        at,
        &Method::POST,
        target,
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

/// A route takes only a `v2` signature made for its own audience. A request
/// signed for another recipient that shares the secret (`v2` with a different
/// name) and a plain `v1` are both refused by the default configuration,
/// which is the replay a `v1` signature allowed.
#[tokio::test]
async fn a_route_refuses_v1_and_a_v2_made_for_another_recipient() {
    let app = signed_app(&clock(), addressed());

    let ok = signed_for(AUDIENCE, RELAY, EPOCH, "/hook", "{}");
    assert_eq!(send(&app, ok).await.0, StatusCode::OK);

    for req in [
        signed_for("reports", RELAY, EPOCH, "/hook", "{}"),
        signed_v1(RELAY, EPOCH, "/hook", "{}"),
    ] {
        assert_eq!(send(&app, req).await.0, StatusCode::UNAUTHORIZED);
    }
}

/// An empty name is no name: two services whose setting was left empty would
/// be one recipient, and take each other's signed requests. It is refused
/// beside an unaddressed window as well.
#[test]
fn a_route_with_an_empty_audience_refuses_to_build() {
    let until = Timestamp::from_unix_seconds(4_000_000_000).unwrap();
    for name in ["", "  "] {
        let config = SignedRequests::default().audience(name);
        for config in [config.clone(), config.accept_unaddressed_until(until)] {
            let built = ServiceSecretCheck::signed(ServiceSecrets::new(), config);
            assert!(
                matches!(built, Err(ServiceSecretError::MissingAudience)),
                "{name:?}"
            );
        }
    }
}

/// An unaddressed route does not build: there is no default recipient to
/// fall back to, and the error names the missing setting.
#[test]
fn a_route_without_an_audience_or_a_window_refuses_to_build() {
    let err = ServiceSecretCheck::signed(ServiceSecrets::new(), SignedRequests::default())
        .expect_err("no audience");
    assert!(matches!(err, ServiceSecretError::MissingAudience));
    assert!(err.to_string().contains("audience"), "{err}");

    assert!(
        ServiceSecretCheck::signed(
            ServiceSecrets::new(),
            SignedRequests::default()
                .accept_unaddressed_until(axess_clock::testing::MockClock::reference_time()),
        )
        .is_ok(),
        "a window alone addresses the route"
    );
}

/// Inside the window the route reads `v1`; at the instant and after it,
/// nothing does, and a `v2` for its audience is read throughout.
#[tokio::test]
async fn v1_is_read_inside_the_window_and_refused_once_the_clock_passes_it() {
    let clock = clock();
    let until = Timestamp::from_unix_seconds(EPOCH + 1_000).expect("valid");
    let app = signed_app(&clock, addressed().accept_unaddressed_until(until));

    let inside = signed_v1(RELAY, EPOCH, "/hook", "a");
    assert_eq!(send(&app, inside).await.0, StatusCode::OK);
    let for_other = signed_for("reports", RELAY, EPOCH, "/hook", "a");
    assert_eq!(send(&app, for_other).await.0, StatusCode::UNAUTHORIZED);

    clock.advance_secs(1_000);
    let after = signed_v1(RELAY, EPOCH + 1_000, "/hook", "b");
    assert_eq!(send(&app, after).await.0, StatusCode::UNAUTHORIZED);
    let v2 = signed_for(AUDIENCE, RELAY, EPOCH + 1_000, "/hook", "b");
    assert_eq!(send(&app, v2).await.0, StatusCode::OK);
}

/// A route with a window and no audience reads `v1` inside it and nothing
/// after, and never a `v2`.
#[tokio::test]
async fn a_windowed_route_without_an_audience_reads_only_v1_until_the_instant() {
    let clock = clock();
    let until = Timestamp::from_unix_seconds(EPOCH + 100).expect("valid");
    let app = signed_app(
        &clock,
        SignedRequests::default().accept_unaddressed_until(until),
    );
    let v2 = signed_for(AUDIENCE, RELAY, EPOCH, "/hook", "a");
    assert_eq!(send(&app, v2).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(
        send(&app, signed_v1(RELAY, EPOCH, "/hook", "a")).await.0,
        StatusCode::OK
    );
    clock.advance_secs(100);
    let after = signed_v1(RELAY, EPOCH + 100, "/hook", "b");
    assert_eq!(send(&app, after).await.0, StatusCode::UNAUTHORIZED);
}

/// After the clock steps back past the last sweep, sweeping carries on: the
/// stamp in the future counted as "not due", so a full cache of entries
/// stamped by the later clock was never swept and refused every request
/// with 503 until the clock caught up.
#[tokio::test]
async fn sweeping_resumes_after_the_clock_steps_back() {
    let clock = clock();
    let config = addressed()
        .tolerance(Duration::from_secs(60))
        .max_remembered(3);
    let (v, secrets) = verifier(&clock, config);

    let later = EPOCH + 10_000;
    clock.advance_secs(10_000);
    for body in ["1", "2", "3"] {
        assert_eq!(verdict(&v, &secrets, later, body).await, StatusCode::OK);
    }
    assert_eq!(
        verdict(&v, &secrets, later, "4").await,
        StatusCode::SERVICE_UNAVAILABLE,
        "full at the later time"
    );

    // The clock steps back an hour; the three entries are now far in the
    // future and no longer count as live.
    clock.advance_secs(-3_600);
    let earlier = later - 3_600;
    assert_eq!(
        verdict(&v, &secrets, earlier, "5").await,
        StatusCode::OK,
        "the cache is swept even though its last sweep stamp is in the future"
    );
    assert_eq!(v.remembered(), 1);
}

/// A clock that steps forward past the tolerance sweeps what it accepted
/// before the step. When it steps back, those signatures are inside the
/// tolerance again, and a replay of one is still refused; a fresh request
/// stamped by the corrected clock is not.
#[tokio::test]
async fn a_replay_after_the_clock_steps_forward_and_back_is_refused() {
    let clock = clock();
    let (v, secrets) = verifier(&clock, addressed().tolerance(Duration::from_secs(60)));
    assert_eq!(verdict(&v, &secrets, EPOCH, "a").await, StatusCode::OK);

    clock.advance_secs(200);
    assert_eq!(
        verdict(&v, &secrets, EPOCH + 200, "b").await,
        StatusCode::OK
    );
    clock.advance_secs(-199);

    assert_eq!(
        verdict(&v, &secrets, EPOCH, "a").await,
        StatusCode::UNAUTHORIZED,
        "the swept signature is refused when the clock comes back"
    );
    assert_eq!(verdict(&v, &secrets, EPOCH + 1, "c").await, StatusCode::OK);
}

/// A clock that steps back past the tolerance leaves what it accepted ahead
/// of it. Those signatures are not counted against the cache, and a replay of
/// one is still refused once the clock has caught up with its stamp.
#[tokio::test]
async fn a_replay_after_the_clock_steps_back_and_forward_is_refused() {
    let clock = clock();
    let config = addressed()
        .tolerance(Duration::from_secs(60))
        .max_remembered(1);
    let (v, secrets) = verifier(&clock, config);
    assert_eq!(verdict(&v, &secrets, EPOCH, "a").await, StatusCode::OK);

    clock.advance_secs(-200);
    assert_eq!(
        verdict(&v, &secrets, EPOCH - 200, "b").await,
        StatusCode::OK,
        "the entry ahead of the clock does not fill the cache"
    );
    clock.advance_secs(200);

    assert_eq!(
        verdict(&v, &secrets, EPOCH, "a").await,
        StatusCode::UNAUTHORIZED,
        "the signature accepted before the step is still remembered"
    );
}

/// An entry set aside while the clock was behind comes back into the count
/// once the clock has caught up with its stamp, so it holds a place in the
/// cache again instead of being remembered for free.
#[tokio::test]
async fn an_entry_set_aside_counts_again_when_the_clock_catches_up() {
    let clock = clock();
    let config = addressed()
        .tolerance(Duration::from_secs(60))
        .max_remembered(1);
    let (v, secrets) = verifier(&clock, config);
    assert_eq!(verdict(&v, &secrets, EPOCH, "a").await, StatusCode::OK);

    clock.advance_secs(-200);
    assert_eq!(
        verdict(&v, &secrets, EPOCH - 200, "b").await,
        StatusCode::OK
    );
    clock.advance_secs(200);

    assert_eq!(
        verdict(&v, &secrets, EPOCH, "c").await,
        StatusCode::SERVICE_UNAVAILABLE,
        "the entry that was set aside fills the one place again"
    );
}

/// After a step back larger than the window, callers that stamp with the
/// server's clock are below the mark a sweep raised before the step, and are
/// refused as stale until the clock has passed the mark. It fails closed by
/// design: the signatures forgotten up to the mark cannot be told from a
/// replay of them.
#[tokio::test]
async fn a_step_back_leaves_server_stamped_callers_stale_until_the_clock_passes_the_mark() {
    let clock = clock();
    let (v, secrets) = verifier(&clock, addressed().tolerance(Duration::from_secs(60)));
    clock.advance_secs(1_000);
    assert_eq!(
        verdict(&v, &secrets, EPOCH + 1_000, "a").await,
        StatusCode::OK
    );
    clock.advance_secs(1_000);
    // This request's sweep forgets "a" for age and raises the mark to its
    // stamp.
    assert_eq!(
        verdict(&v, &secrets, EPOCH + 2_000, "b").await,
        StatusCode::OK
    );

    // The clock steps back 1500 s, past the window and below the mark.
    clock.advance_secs(-1_500);
    assert_eq!(
        verdict(&v, &secrets, EPOCH + 500, "c").await,
        StatusCode::UNAUTHORIZED,
        "a stamp below the mark is stale"
    );
    clock.advance_secs(500);
    assert_eq!(
        verdict(&v, &secrets, EPOCH + 1_000, "d").await,
        StatusCode::UNAUTHORIZED,
        "a stamp at the mark is stale"
    );
    clock.advance_secs(1);
    assert_eq!(
        verdict(&v, &secrets, EPOCH + 1_001, "e").await,
        StatusCode::OK,
        "past the mark the caller is served again"
    );
}

// ── Warn throttle ─────────────────────────────────────────────────────────

/// One warning per second; a clock that steps back re-arms the throttle
/// rather than silencing it until the clock passes the old stamp again.
#[test]
fn the_warn_throttle_survives_a_clock_step_back() {
    let (v, _) = verifier(&clock(), addressed());
    assert!(v.claim_warn(1000), "the first refusal warns");
    assert!(
        !v.claim_warn(1000),
        "a second in the same second is throttled"
    );
    assert!(
        v.claim_warn(900),
        "after a step back the next refusal must warn, not wait for the clock to reach 1000"
    );
    assert!(!v.claim_warn(900));
    assert!(v.claim_warn(901));
}

/// The acceptance case through the verifier: a replay warns, the clock
/// steps back, and the next replay still produces a warn-level line.
#[tokio::test]
async fn a_replay_after_a_clock_step_back_is_still_warned_about() {
    use axess_testing::mock_tracing::TracingCapture;
    let capture = TracingCapture::install();
    let clock = MockClock::at(Timestamp::from_unix_seconds(1000).expect("in range"));
    let (v, secrets) = verifier(&clock, addressed());

    assert_eq!(verdict(&v, &secrets, 1000, "a").await, StatusCode::OK);
    assert_eq!(
        verdict(&v, &secrets, 1000, "a").await,
        StatusCode::UNAUTHORIZED,
        "the replay is refused"
    );
    let warns_before = capture
        .events()
        .iter()
        .filter(|e| e.level == tracing::Level::WARN && e.target == "axess::service_secret")
        .count();
    assert_eq!(warns_before, 1, "the first replay warns");

    clock.set(Timestamp::from_unix_seconds(900).expect("in range"));
    assert_eq!(
        verdict(&v, &secrets, 900, "b").await,
        StatusCode::OK,
        "the stamp is inside the tolerance of the stepped-back clock"
    );
    assert_eq!(
        verdict(&v, &secrets, 900, "b").await,
        StatusCode::UNAUTHORIZED
    );
    let warns_after = capture
        .events()
        .iter()
        .filter(|e| e.level == tracing::Level::WARN && e.target == "axess::service_secret")
        .count();
    assert_eq!(
        warns_after, 2,
        "the replay after the step back must be warned about, not demoted to debug"
    );
}

// ── v3: the content headers are signed ────────────────────────────────────

/// A request signed with `content_type` and `content_encoding` (either may be
/// absent), delivered with `sent_type` and `sent_encoding`.
fn signed_with_headers(
    signed_as: (Option<&str>, Option<&str>),
    sent_as: (Option<&str>, Option<&str>),
    at: i64,
    body: &str,
) -> Request<Body> {
    let mut signed_headers = HeaderMap::new();
    if let Some(value) = signed_as.0 {
        signed_headers.insert(CONTENT_TYPE, HeaderValue::from_str(value).expect("valid"));
    }
    if let Some(value) = signed_as.1 {
        signed_headers.insert(
            CONTENT_ENCODING,
            HeaderValue::from_str(value).expect("valid"),
        );
    }
    let header = secret("caller", RELAY).signer().sign_for(
        AUDIENCE,
        at,
        &Method::POST,
        "/hook",
        &signed_headers,
        body.as_bytes(),
    );
    let mut req = Request::builder()
        .method(Method::POST)
        .uri("/hook")
        .header(SIGNATURE_HEADER, header);
    if let Some(value) = sent_as.0 {
        req = req.header(CONTENT_TYPE, value);
    }
    if let Some(value) = sent_as.1 {
        req = req.header(CONTENT_ENCODING, value);
    }
    req.body(Body::from(body.to_owned())).expect("request")
}

/// A signed request cannot be re-typed or re-encoded on its way: the content
/// headers are part of what is signed, whichever way they are changed.
#[tokio::test]
async fn a_changed_content_type_or_encoding_breaks_the_signature() {
    let app = signed_app(&clock(), addressed());
    let json = Some("application/json");
    let form = Some("application/x-www-form-urlencoded");
    let gzip = Some("gzip");
    let cases = [
        ((json, None), (form, None)),
        ((json, None), (None, None)),
        ((None, None), (json, None)),
        ((json, None), (json, gzip)),
        ((json, gzip), (json, None)),
    ];
    for (i, (signed_as, sent_as)) in cases.into_iter().enumerate() {
        let req = signed_with_headers(signed_as, sent_as, EPOCH, &format!("{{{i}}}"));
        assert_eq!(
            send(&app, req).await.0,
            StatusCode::UNAUTHORIZED,
            "{signed_as:?} sent as {sent_as:?}"
        );
    }
    for (i, same) in [(json, None), (None, None), (json, gzip)]
        .into_iter()
        .enumerate()
    {
        let req = signed_with_headers(same, same, EPOCH, &format!("[{i}]"));
        assert_eq!(send(&app, req).await.0, StatusCode::OK, "{same:?}");
    }
}

/// `v2` is refused by default, since it signs no header; a header that
/// carries both is judged by `v3`.
#[tokio::test]
async fn a_v2_only_signature_is_refused_unless_the_route_still_accepts_it() {
    let clock = clock();
    let v2_only = |at: i64, body: &str| {
        let key = secret("caller", RELAY).signing_key;
        let tag =
            signature::sign_bytes_v2(&key, at, &Method::POST, "/hook", AUDIENCE, body.as_bytes());
        let hex: String = tag.iter().map(|b| format!("{b:02x}")).collect();
        Request::builder()
            .method(Method::POST)
            .uri("/hook")
            .header(SIGNATURE_HEADER, format!("t={at},v2={hex}"))
            .body(Body::from(body.to_owned()))
            .expect("request")
    };
    let app = signed_app(&clock, addressed());
    assert_eq!(
        send(&app, v2_only(EPOCH, "a")).await.0,
        StatusCode::UNAUTHORIZED
    );

    let until = Timestamp::from_unix_seconds(EPOCH + 1_000).expect("valid");
    let app = signed_app(&clock, addressed().accept_v2_until(until));
    assert_eq!(send(&app, v2_only(EPOCH, "b")).await.0, StatusCode::OK);
    // Inside the window a header with a v3 is still judged by its v3: the
    // v2 beside it does not make a re-typed request pass.
    let retyped = signed_with_headers(
        (Some("application/json"), None),
        (Some("text/plain"), None),
        EPOCH,
        "c",
    );
    assert_eq!(send(&app, retyped).await.0, StatusCode::UNAUTHORIZED);

    clock.advance_secs(1_000);
    assert_eq!(
        send(&app, v2_only(EPOCH + 1_000, "d")).await.0,
        StatusCode::UNAUTHORIZED,
        "refused from the instant"
    );
}

/// The window of an older scheme is held to when the body has arrived: a
/// request begun inside it whose body ends after it is refused, with a stamp
/// that is still in the tolerance.
#[tokio::test]
async fn a_body_that_ends_after_an_older_schemes_window_is_refused() {
    use http_body_util::BodyExt as _;
    let until = Timestamp::from_unix_seconds(EPOCH + 10).expect("valid");
    let key = secret("caller", RELAY).signing_key;
    let v2 = signature::sign_bytes_v2(&key, EPOCH, &Method::POST, "/hook", AUDIENCE, b"a");
    let v2: String = v2.iter().map(|b| format!("{b:02x}")).collect();
    let v2 = Request::builder()
        .method(Method::POST)
        .uri("/hook")
        .header(SIGNATURE_HEADER, format!("t={EPOCH},v2={v2}"))
        .body(Body::from("a"))
        .expect("request");
    for (scheme, config, req) in [
        (
            "v1",
            addressed().accept_unaddressed_until(until),
            signed_v1(RELAY, EPOCH, "/hook", "a"),
        ),
        ("v2", addressed().accept_v2_until(until), v2),
    ] {
        for (waited, expected) in [(9, StatusCode::OK), (10, StatusCode::UNAUTHORIZED)] {
            let clock = clock();
            let app = signed_app(&clock, config.clone());
            let mut head = Request::new(());
            *head.method_mut() = req.method().clone();
            *head.uri_mut() = req.uri().clone();
            *head.headers_mut() = req.headers().clone();
            let (parts, ()) = head.into_parts();
            let (release, released) = tokio::sync::oneshot::channel::<()>();
            let body = Body::new(Body::from("a").with_trailers(async move {
                released.await.expect("the test releases the body");
                None
            }));
            let answer =
                tokio::spawn(async move { send(&app, Request::from_parts(parts, body)).await.0 });
            // On the current-thread runtime a yield runs the task to the
            // point where it waits for the body.
            tokio::task::yield_now().await;
            clock.advance_secs(waited);
            release.send(()).expect("the request waits for its body");
            assert_eq!(
                answer.await.expect("answered"),
                expected,
                "{scheme} after {waited} s"
            );
        }
    }
}

/// The default body limit is 256 KiB.
#[tokio::test]
async fn the_default_body_limit_is_256_kib() {
    let app = signed_app(&clock(), addressed());
    // The status only: the echo handler answers with the whole body.
    let status = |body: String, at: i64| {
        let app = app.clone();
        async move {
            app.oneshot(signed(RELAY, at, Method::POST, "/hook", &body))
                .await
                .expect("infallible")
                .status()
        }
    };
    assert_eq!(status("x".repeat(256 * 1024), EPOCH).await, StatusCode::OK);
    assert_eq!(
        status("x".repeat(256 * 1024 + 1), EPOCH + 1).await,
        StatusCode::PAYLOAD_TOO_LARGE
    );
}

// ── A request is accepted once, whichever scheme carried it ───────────────

fn hex_tag(tag: [u8; 32]) -> String {
    tag.iter().map(|b| format!("{b:02x}")).collect()
}

/// A request to `/hook` carrying `header` as its signature.
fn with_header(header: &str, body: &str) -> Request<Body> {
    Request::builder()
        .method(Method::POST)
        .uri("/hook")
        .header(SIGNATURE_HEADER, header)
        .body(Body::from(body.to_owned()))
        .expect("request")
}

/// `t=<at>,v1=<tag>` for the request the caller signs.
fn v1_header(at: i64, body: &str) -> String {
    let key = secret("caller", RELAY).signing_key;
    let tag = signature::sign_bytes(&key, at, &Method::POST, "/hook", body.as_bytes());
    format!("t={at},v1={}", hex_tag(tag))
}

/// `t=<at>,v2=<tag>` for the request the caller signs.
fn v2_header(at: i64, body: &str) -> String {
    let key = secret("caller", RELAY).signing_key;
    let tag = signature::sign_bytes_v2(&key, at, &Method::POST, "/hook", AUDIENCE, body.as_bytes());
    format!("t={at},v2={}", hex_tag(tag))
}

fn both_windows() -> SignedRequests {
    let until = Timestamp::from_unix_seconds(EPOCH + 1_000).expect("valid");
    addressed()
        .accept_v2_until(until)
        .accept_unaddressed_until(until)
}

/// What `sign_for` sends (`v2` and `v3`) is accepted once; the same request
/// with the `v3` stripped is a replay of it, not a fresh request.
#[tokio::test]
async fn a_replay_stripped_to_a_lower_scheme_is_refused() {
    let app = signed_app(&clock(), both_windows());
    let full = secret("caller", RELAY).signer().sign_for(
        AUDIENCE,
        EPOCH,
        &Method::POST,
        "/hook",
        &HeaderMap::new(),
        b"x",
    );
    let full = full.to_str().expect("ascii");
    assert_eq!(send(&app, with_header(full, "x")).await.0, StatusCode::OK);

    let stripped = v2_header(EPOCH, "x");
    assert_eq!(
        send(&app, with_header(&stripped, "x")).await.0,
        StatusCode::UNAUTHORIZED,
        "a v3 request replayed as v2"
    );
}

/// A request accepted under `v1` is not accepted again under `v2`, and one
/// accepted under `v2` is not accepted again under `v1`.
#[tokio::test]
async fn a_request_is_not_accepted_again_under_another_scheme() {
    let app = signed_app(&clock(), both_windows());
    assert_eq!(
        send(&app, with_header(&v1_header(EPOCH + 1, "y"), "y"))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        send(&app, with_header(&v2_header(EPOCH + 1, "y"), "y"))
            .await
            .0,
        StatusCode::UNAUTHORIZED,
        "a v1 request replayed as v2"
    );

    assert_eq!(
        send(&app, with_header(&v2_header(EPOCH + 2, "z"), "z"))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        send(&app, with_header(&v1_header(EPOCH + 2, "z"), "z"))
            .await
            .0,
        StatusCode::UNAUTHORIZED,
        "a v2 request replayed as v1"
    );
}

/// Two callers that send the same request in the same second are two
/// requests: what is remembered is the request of one caller.
#[tokio::test]
async fn the_same_request_from_two_callers_is_not_a_replay() {
    let app = signed_app(&clock(), addressed());
    for value in [RELAY, OTHER] {
        let req = signed(value, EPOCH, Method::POST, "/hook", "same");
        assert_eq!(send(&app, req).await.0, StatusCode::OK);
    }
}

/// A set grows through `extend` as it does through `with`: a secret rotated
/// in beside the old one is accepted and named, and the old one still is.
#[test]
fn a_secret_added_through_extend_is_accepted() {
    let mut secrets = ServiceSecrets::new().with(secret("relay-old", RELAY));
    secrets.extend([secret("relay-new", OTHER)]);
    let name = |s: &str| secrets.identify(s.as_bytes()).map(|c| c.name());
    assert_eq!(name(RELAY).as_deref(), Some("relay-old"));
    assert_eq!(name(OTHER).as_deref(), Some("relay-new"));
}

/// Several lines of one signed header are signed as the documented recipe
/// joins them, with `", "`: as the one line that says the same, and not as
/// the lines run together.
#[test]
fn several_lines_of_a_signed_header_are_joined_with_a_comma() {
    let signature = |lines: &[&'static str]| {
        let mut headers = HeaderMap::new();
        for line in lines {
            headers.append(CONTENT_ENCODING, HeaderValue::from_static(line));
        }
        secret("relay", RELAY).signer().sign_for(
            AUDIENCE,
            EPOCH,
            &Method::POST,
            "/hook",
            &headers,
            b"body",
        )
    };
    assert_eq!(signature(&["gzip", "br"]), signature(&["gzip, br"]));
    assert_ne!(signature(&["gzip", "br"]), signature(&["gzipbr"]));
}

/// Inside the window a `v1` signature is the documented HMAC, computed here
/// without the library's own helper: one made with the route's secret is
/// accepted, and one made with another secret, or a constant in its place,
/// is refused.
#[tokio::test]
async fn a_v1_signature_is_accepted_only_from_a_holder_of_the_secret() {
    let header = |value: &str, body: &str| {
        let mut key = crate::session::hmac::new_signer(value.as_bytes());
        hmac::Mac::update(&mut key, b"axess-service-signature-v1");
        let key = hmac::Mac::finalize(key).into_bytes();
        let mut mac = crate::session::hmac::new_signer(&key);
        hmac::Mac::update(
            &mut mac,
            format!("v1\n{EPOCH}\nPOST\n/hook\n{body}").as_bytes(),
        );
        let tag: [u8; 32] = hmac::Mac::finalize(mac).into_bytes().into();
        format!("t={EPOCH},v1={}", hex_tag(tag))
    };
    let app = signed_app(&clock(), both_windows());

    let genuine = with_header(&header(RELAY, "a"), "a");
    let (status, _, body) = send(&app, genuine).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "relay:a"));

    let wrong = header("not-a-configured-secret-0123456789abcdef", "b");
    let zeros = format!("t={EPOCH},v1={}", hex_tag([0; 32]));
    let ones = format!("t={EPOCH},v1={}", hex_tag([1; 32]));
    for forged in [wrong, zeros, ones] {
        assert_eq!(
            send(&app, with_header(&forged, "b")).await.0,
            StatusCode::UNAUTHORIZED,
            "{forged}"
        );
    }
}

/// A sweep is not repeated in the second of the last one. The clock reads
/// five seconds later for one request, which is stamped as far ahead as the
/// tolerance allows, and then the earlier second again: a sweep there would
/// find that entry beyond the tolerance and stop counting it.
#[tokio::test]
async fn no_second_sweep_runs_in_the_second_of_the_last_one() {
    let clock = clock();
    let config = addressed().tolerance(Duration::from_secs(80));
    let (v, secrets) = verifier(&clock, config);
    assert_eq!(verdict(&v, &secrets, EPOCH, "a").await, StatusCode::OK);

    clock.advance_secs(5);
    assert_eq!(verdict(&v, &secrets, EPOCH + 85, "b").await, StatusCode::OK);
    clock.advance_secs(-5);
    assert_eq!(verdict(&v, &secrets, EPOCH, "c").await, StatusCode::OK);
    assert_eq!(v.remembered(), 3, "all three are still counted");
}

/// A stamp exactly the tolerance old is still accepted, so a sweep at that
/// second forgets nothing stamped then: another request with that stamp is
/// taken, and a replay is refused.
#[tokio::test]
async fn a_sweep_keeps_what_is_exactly_the_tolerance_old() {
    let clock = clock();
    let config = addressed().tolerance(Duration::from_secs(80));
    let (v, secrets) = verifier(&clock, config);
    assert_eq!(verdict(&v, &secrets, EPOCH, "a").await, StatusCode::OK);

    clock.advance_secs(80);
    assert_eq!(verdict(&v, &secrets, EPOCH + 80, "b").await, StatusCode::OK);
    assert_eq!(v.remembered(), 2, "the sweep forgot nothing");
    assert_eq!(
        verdict(&v, &secrets, EPOCH, "c").await,
        StatusCode::OK,
        "a stamp at the edge of the tolerance is not below the mark"
    );
    assert_eq!(
        verdict(&v, &secrets, EPOCH, "a").await,
        StatusCode::UNAUTHORIZED
    );
}

/// An entry set aside while the clock was far behind it counts again as soon
/// as the clock is within the tolerance of its stamp, at the edge of the
/// tolerance and inside it, not only once the clock has reached the stamp:
/// from then on its stamp is one the route accepts.
#[tokio::test]
async fn an_entry_set_aside_counts_again_once_its_stamp_is_within_the_tolerance() {
    for behind in [60, 50] {
        let clock = clock();
        let config = addressed()
            .tolerance(Duration::from_secs(60))
            .max_remembered(1);
        let (v, secrets) = verifier(&clock, config);
        assert_eq!(verdict(&v, &secrets, EPOCH, "a").await, StatusCode::OK);

        clock.advance_secs(-200);
        assert_eq!(
            verdict(&v, &secrets, EPOCH - 200, "b").await,
            StatusCode::OK,
            "the entry ahead of the clock is set aside"
        );

        clock.advance_secs(200 - behind);
        assert_eq!(
            verdict(&v, &secrets, EPOCH - behind, "c").await,
            StatusCode::SERVICE_UNAVAILABLE,
            "{behind} s ahead, the entry fills the one place again"
        );
        assert_eq!(
            verdict(&v, &secrets, EPOCH, "a").await,
            StatusCode::UNAUTHORIZED,
            "{behind} s ahead, a replay is refused"
        );
    }
}

/// A signed request whose `Content-Length` says `declared`, whatever the
/// body holds.
fn declaring(declared: usize, body: &str) -> Request<Body> {
    let mut req = signed(RELAY, EPOCH, Method::POST, "/hook", body);
    req.headers_mut().insert(
        axum::http::header::CONTENT_LENGTH,
        HeaderValue::from(declared),
    );
    req
}

/// A declared length over the limit is refused by the declaration: the body
/// here is within the limit, so a route that read it would accept it.
#[tokio::test]
async fn a_declared_length_over_the_limit_is_refused_whatever_the_body_holds() {
    let app = signed_app(&clock(), addressed().max_body_bytes(4));
    assert_eq!(
        send(&app, declaring(5, "1234")).await.0,
        StatusCode::PAYLOAD_TOO_LARGE
    );
}

/// The limit is inclusive for a declared length, as it is for the body read.
#[tokio::test]
async fn a_declared_length_up_to_the_limit_is_accepted() {
    let app = signed_app(&clock(), addressed().max_body_bytes(4));
    for body in ["12", "1234"] {
        assert_eq!(
            send(&app, declaring(body.len(), body)).await.0,
            StatusCode::OK,
            "{body}"
        );
    }
}

/// `req` with a body that ends `secs` after its head arrived.
fn ending_after(mut req: Request<Body>, clock: &MockClock, secs: i64) -> Request<Body> {
    use http_body_util::BodyExt as _;
    let clock = clock.clone();
    *req.body_mut() = Body::new(std::mem::take(req.body_mut()).map_frame(move |frame| {
        clock.advance_secs(secs);
        frame
    }));
    req
}

/// A request is as old as its last byte: one whose head arrives inside the
/// tolerance and whose body ends after it is refused as stale, or a captured
/// request could be delivered at any time by sending its body slowly. One
/// that ends in the last second of the tolerance is accepted.
#[tokio::test]
async fn a_request_whose_body_ends_after_the_tolerance_is_refused() {
    for (secs, answer) in [(60, StatusCode::OK), (61, StatusCode::UNAUTHORIZED)] {
        let clock = clock();
        let app = signed_app(&clock, addressed().tolerance(Duration::from_secs(60)));
        let req = signed(RELAY, EPOCH, Method::POST, "/hook", "x");
        let answered = send(&app, ending_after(req, &clock, secs)).await.0;
        assert_eq!(answered, answer, "a body that ends {secs} s after the head");
    }
}

/// A migration window that closes while the body is on its way is closed:
/// the older scheme is judged by the last byte too.
#[tokio::test]
async fn a_request_whose_body_ends_after_its_schemes_window_is_refused() {
    for (secs, answer) in [(9, StatusCode::OK), (10, StatusCode::UNAUTHORIZED)] {
        let clock = clock();
        let until = Timestamp::from_unix_seconds(EPOCH + 10).expect("valid");
        let app = signed_app(&clock, addressed().accept_unaddressed_until(until));
        let req = signed_v1(RELAY, EPOCH, "/hook", "x");
        let answered = send(&app, ending_after(req, &clock, secs)).await.0;
        assert_eq!(answered, answer, "a body that ends {secs} s after the head");
    }
}
