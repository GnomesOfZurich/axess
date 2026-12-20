//! `tests`: the unit tests of `trace_context.rs`, kept beside it per the
//! 200-line inline-test rule in AGENTS.md.

use super::*;
use axum::http::Request;
use tower::ServiceExt;

mod seeded;

fn parse(value: &str) -> Option<Trace> {
    Trace::from_header(value, &axess_rng::testing::MockRng::new(1))
}

fn test_app() -> TraceContextMiddleware<axum::Router> {
    let app = axum::Router::new().route(
        "/test",
        axum::routing::get(|req: Request<Body>| async move {
            let ctx = req.extensions().get::<Trace>().cloned();
            match ctx {
                Some(c) => axum::Json(serde_json::json!({
                    "trace_id": c.trace_id,
                    "parent_id": c.parent_id,
                    "sampled": c.sampled,
                })),
                None => axum::Json(serde_json::json!({"error": "no trace context"})),
            }
        }),
    );
    TraceContextConfig::new()
        .trust_inbound(true)
        .layer()
        .layer(app)
}

#[tokio::test]
async fn generates_traceparent_when_none_provided() {
    let app = test_app();
    let response = app
        .oneshot(Request::get("/test").body(Body::empty()).unwrap())
        .await
        .unwrap();

    let tp = response
        .headers()
        .get("traceparent")
        .expect("should set traceparent")
        .to_str()
        .unwrap();

    // W3C format: version-trace_id-parent_id-flags
    let parts: Vec<&str> = tp.split('-').collect();
    assert_eq!(parts.len(), 4, "traceparent should have 4 parts: {tp}");
    assert_eq!(parts[0], "00", "version should be 00");
    assert_eq!(parts[1].len(), 32, "trace_id should be 32 hex chars");
    assert_eq!(parts[2].len(), 16, "parent_id should be 16 hex chars");
    assert!(
        parts[3] == "01" || parts[3] == "00",
        "flags should be 00 or 01"
    );
}

#[tokio::test]
async fn propagates_existing_traceparent() {
    let app = test_app();
    let incoming_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

    let response = app
        .oneshot(
            Request::get("/test")
                .header("traceparent", incoming_tp)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    let tp = response
        .headers()
        .get("traceparent")
        .unwrap()
        .to_str()
        .unwrap();

    // Should be a child span; same trace_id, different parent_id.
    let parts: Vec<&str> = tp.split('-').collect();
    assert_eq!(
        parts[1], "4bf92f3577b34da6a3ce929d0e0e4736",
        "trace_id should be preserved"
    );
    assert_ne!(
        parts[2], "00f067aa0ba902b7",
        "parent_id should be different (child span)"
    );
}

#[tokio::test]
async fn invalid_traceparent_generates_new_root() {
    let app = test_app();
    let response = app
        .oneshot(
            Request::get("/test")
                .header("traceparent", "invalid-garbage")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    let tp = response
        .headers()
        .get("traceparent")
        .expect("should still set traceparent")
        .to_str()
        .unwrap();

    let parts: Vec<&str> = tp.split('-').collect();
    assert_eq!(parts.len(), 4);
    assert_eq!(parts[0], "00");
}

#[tokio::test]
async fn trace_context_in_extensions() {
    let app = test_app();
    let response = app
        .oneshot(Request::get("/test").body(Body::empty()).unwrap())
        .await
        .unwrap();

    let body = axum::body::to_bytes(response.into_body(), 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

    assert!(json["trace_id"].is_string());
    assert_eq!(json["trace_id"].as_str().unwrap().len(), 32);
    assert!(json["sampled"].is_boolean());
}

// ── Parsing boundaries and single branches ─────────────────────────

/// `from_header` rejects each individual length mismatch
/// (version, trace_id, parts[2], flags); pins all four `||` →
/// `&&` mutations. Under a `&&` mutant, only headers
/// where ALL fields are wrong are rejected; a single bad field
/// would slip through. Each subtest constructs a header where
/// exactly one field has the wrong length.
#[test]
fn from_header_rejects_each_individual_length_mismatch() {
    // Reference good fields: 2 / 32 / 16 / 2 chars.
    let good_version = "00";
    let good_trace = "4bf92f3577b34da6a3ce929d0e0e4736";
    let good_parent = "00f067aa0ba902b7";
    let good_flags = "01";

    // Bad version: 3 chars instead of 2.
    let bad = format!("000-{good_trace}-{good_parent}-{good_flags}");
    assert!(
        parse(&bad).is_none(),
        "3-char version must reject (kills `||` -> `&&` at line 96:31)"
    );

    // Bad trace_id: 31 chars instead of 32.
    let short_trace = "4bf92f3577b34da6a3ce929d0e0e473"; // 31 chars
    let bad = format!("{good_version}-{short_trace}-{good_parent}-{good_flags}");
    assert!(
        parse(&bad).is_none(),
        "31-char trace_id must reject (kills `||` -> `&&` at line 96:55)"
    );

    // Bad parent_id: 15 chars instead of 16.
    let short_parent = "00f067aa0ba902b"; // 15 chars
    let bad = format!("{good_version}-{good_trace}-{short_parent}-{good_flags}");
    assert!(
        parse(&bad).is_none(),
        "15-char parent_id must reject (kills `||` -> `&&` at line 96:73)"
    );

    // Bad flags: 1 char instead of 2.
    let bad = format!("{good_version}-{good_trace}-{good_parent}-1");
    assert!(
        parse(&bad).is_none(),
        "1-char flags must reject (kills `||` -> `&&` at line 96:79)"
    );

    // Sanity: all-good still accepts.
    let good = format!("{good_version}-{good_trace}-{good_parent}-{good_flags}");
    assert!(parse(&good).is_some(), "well-formed traceparent must parse");
}

/// `from_header` rejects non-hex characters in either
/// `trace_id` or `flags` independently; pins the `||` → `&&`
/// mutation. Under a `&&` mutant, BOTH would have to
/// be non-hex to reject; a header with non-hex trace_id but hex
/// flags would slip through.
#[test]
fn from_header_rejects_non_hex_independently() {
    // Non-hex trace_id (contains 'g'), valid flags.
    let bad = "00-gbf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    assert!(
        parse(bad).is_none(),
        "non-hex trace_id must reject even when flags are hex \
             (kills `||` -> `&&` at line 100:13)"
    );

    // Valid trace_id, non-hex flags. Flags has 2 chars but 'g' is non-hex.
    let bad = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0g";
    assert!(parse(bad).is_none(), "non-hex flags must reject");
}

/// The `sampled` flag is decoded from the lowest bit of
/// the parsed flags byte: `flags_byte & 0x01 == 0x01`. Pins three
/// mutations:
/// - `==` → `!=`: would invert sampled across all flag values.
/// - `&` → `|`: would treat any flags value with bit-0 set or
///   bit-1 set as "sampled"; discriminates on `flags="00"`
///   (original false, mutant `|` true) and `flags="03"` (mutant
///   `|` 3==1 false vs original 1==1 true; but easier to use
///   `flags="00"`).
/// - `&` → `^`: at `flags="01"` mutant computes 1^1=0 ≠ 1 →
///   false; original 1&1=1 == 1 → true. Discriminates.
#[test]
fn from_header_decodes_sampled_bit_correctly() {
    let trace = "4bf92f3577b34da6a3ce929d0e0e4736";
    let parent = "00f067aa0ba902b7";

    // flags=01 → sampled=true. Kills `& → ^` (1^1=0 ≠ 1) and
    // `== → !=` (false instead of true).
    let header = format!("00-{trace}-{parent}-01");
    let ctx = parse(&header).expect("01 must parse");
    assert!(
        ctx.sampled,
        "flags=01 must yield sampled=true (kills `& -> ^` and `== -> !=`)"
    );

    // flags=00 → sampled=false. Kills `& → |` (0|1=1 == 1 → true,
    // mutant says sampled when original says not-sampled) and
    // `== → !=` symmetrically.
    let header = format!("00-{trace}-{parent}-00");
    let ctx = parse(&header).expect("00 must parse");
    assert!(
        !ctx.sampled,
        "flags=00 must yield sampled=false (kills `& -> |`)"
    );
}

/// W3C Trace Context §3.2: version `ff`, an all-zero trace-id or parent-id,
/// and uppercase or non-hex fields are invalid and are not propagated.
#[test]
fn from_header_rejects_invalid_values_not_only_bad_lengths() {
    for bad in [
        "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
        "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
        "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902bZ-01",
        "0g-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    ] {
        assert!(parse(bad).is_none(), "{bad} must be rejected");
    }
    assert!(parse("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").is_some());
}

/// At a trust boundary the inbound `traceparent` is the caller's claim: with
/// `trust_inbound(false)` its trace id and sampled flag are not adopted.
#[tokio::test]
async fn an_untrusted_inbound_traceparent_starts_a_new_trace() {
    let inbound = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let app = axum::Router::new().route(
        "/test",
        axum::routing::get(|req: Request<Body>| async move {
            let ctx = req.extensions().get::<Trace>().cloned().unwrap();
            ctx.trace_id
        }),
    );
    let service = TraceContextConfig::new()
        .trust_inbound(false)
        .layer()
        .layer(app);
    let response = service
        .oneshot(
            Request::get("/test")
                .header("traceparent", inbound)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let echoed = response
        .headers()
        .get("traceparent")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let trace_id = String::from_utf8(body.to_vec()).unwrap();
    assert_ne!(trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
    assert!(
        echoed.contains(&trace_id),
        "the response carries the new trace"
    );
    assert!(
        echoed.ends_with("-01"),
        "a new root is sampled by this service's own choice"
    );
}

/// The default ignores an inbound `traceparent`: the header comes from
/// whoever sent the request, so it starts a new trace; `trust_inbound(true)`
/// is the opt-in for an internal edge behind one that vetted it.
#[tokio::test]
async fn the_default_ignores_the_inbound_traceparent() {
    let inbound = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00";
    let echoed = |config: TraceContextConfig| async move {
        let app = axum::Router::new().route("/test", axum::routing::get(|| async { "ok" }));
        let response = config
            .layer()
            .layer(app)
            .oneshot(
                Request::get("/test")
                    .header("traceparent", inbound)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        response
            .headers()
            .get("traceparent")
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned()
    };
    let default = echoed(TraceContextConfig::new()).await;
    assert!(
        !default.contains("4bf92f3577b34da6a3ce929d0e0e4736"),
        "the caller's trace id is not adopted: {default}"
    );
    assert!(
        default.ends_with("-01"),
        "the caller's sampled flag is not adopted: {default}"
    );
    let trusted = echoed(TraceContextConfig::new().trust_inbound(true)).await;
    assert!(trusted.contains("4bf92f3577b34da6a3ce929d0e0e4736") && trusted.ends_with("-00"));
}

/// The trace-context service passes its inner service's readiness on:
/// pending while the inner service is pending, and the inner service's
/// error when its readiness fails.
#[test]
fn the_trace_context_service_passes_readiness_through() {
    use axess_testing::readiness::{NotReady, Unready, poll_ready_once};
    let config = TraceContextConfig::new().with_rng(axess_rng::testing::MockRng::new(7));

    let inner = Unready::<Response<Body>>::pending();
    let mut service = config.layer().layer(inner.clone());
    assert!(poll_ready_once::<_, Request<Body>>(&mut service).is_pending());
    assert_eq!(inner.polls(), 1, "the inner service was asked");

    let inner = Unready::<Response<Body>>::failing();
    let mut service = config.layer().layer(inner.clone());
    assert_eq!(
        poll_ready_once::<_, Request<Body>>(&mut service),
        Poll::Ready(Err(NotReady::Failed)),
        "the inner service's readiness error is the service's"
    );
    assert_eq!(inner.polls(), 1, "the inner service was asked");
}
