// Fuzz the reader of the `traceparent` header of an edge that trusts its
// callers' trace, end to end: the trace id it takes over goes into the
// audit rows, the response and the calls the application makes.
//
// Invariant, against the grammar of W3C Trace Context written as a regular
// expression: the response always carries one well-formed `traceparent` of
// version 00. After a header that fits the grammar, it has that header's
// trace id and flags and a span id of its own; after any other, or two of
// them, or at an edge that trusts nobody, a trace id the header did not
// name.
#![no_main]

use std::sync::LazyLock;

use axess_core::client_address::TrustedProxies;
use axess_core::middleware::trace_context::{TraceContextConfig, Traceparent};
use axess_core::stack::{AuthStack, Edge, Sessionless, Stacked};
use axum::Router;
use axum::body::Body;
use axum::http::{HeaderValue, Request};
use axum::routing::get;
use libfuzzer_sys::fuzz_target;
use regex::Regex;
use tower::ServiceExt as _;

type Traced = Edge<std::net::SocketAddr, (), TraceContextConfig>;

struct Fixture {
    rt: tokio::runtime::Runtime,
    trusting: Router,
    trusting_nobody: Router,
}

static FIXTURE: LazyLock<Fixture> = LazyLock::new(|| {
    let app = |trust| {
        let edge = || {
            Edge::new(TrustedProxies::default()).trace_context(
                TraceContextConfig::new()
                    .trust_inbound(trust)
                    .with_rng(axess_core::testing::MockRng::new(9)),
            )
        };
        let routes: Router<Stacked<Sessionless, (), Traced>> = Router::new().route(
            "/",
            get(|trace: Traceparent| async move { [("x-seen", trace.to_string())] }),
        );
        AuthStack::new((), edge())
            .edge(routes)
            .serve()
            .into_test_router(([127, 0, 0, 1], 40_000).into())
    };
    Fixture {
        rt: tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime"),
        trusting: app(true),
        trusting_nobody: app(false),
    }
});

static GRAMMAR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new("^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$")
        .expect("the pattern compiles")
});

/// The version, trace id, span id and flags of a valid header.
fn read(header: &str) -> Option<[String; 4]> {
    let fields = GRAMMAR.captures(header)?;
    let [version, trace, span, flags] = [1, 2, 3, 4].map(|at| fields[at].to_owned());
    let zero = |id: &str| id.bytes().all(|b| b == b'0');
    (version != "ff" && !zero(&trace) && !zero(&span)).then_some([version, trace, span, flags])
}

/// The trace an application sees after `inbound`: its header, read.
fn answer(app: &Router, inbound: &[&HeaderValue]) -> [String; 4] {
    let mut request = Request::get("/");
    for value in inbound {
        request = request.header("traceparent", *value);
    }
    let request = request.body(Body::empty()).expect("a valid request");
    let answer = FIXTURE
        .rt
        .block_on(app.clone().oneshot(request))
        .expect("infallible");
    let headers = answer.headers();
    let sent: Vec<_> = headers.get_all("traceparent").iter().collect();
    let [sent] = sent.as_slice() else {
        panic!("one traceparent, not {sent:?}");
    };
    assert_eq!(*sent, &headers["x-seen"], "the handler sees the one sent");
    let fields = read(sent.to_str().expect("it is text")).expect("it is well-formed");
    assert_eq!(fields[0], "00");
    fields
}

fuzz_target!(|data: &[u8]| {
    let Ok(value) = HeaderValue::from_bytes(data) else {
        return;
    };
    let inbound = value.to_str().ok().and_then(|text| read(text.trim()));
    let fixture = &*FIXTURE;
    let [_, trace, span, flags] = answer(&fixture.trusting, &[&value]);
    match &inbound {
        Some([_, inbound_trace, inbound_span, inbound_flags]) => {
            assert_eq!((&trace, &flags), (inbound_trace, inbound_flags));
            assert_ne!(&span, inbound_span);
        }
        None => assert!(!data.windows(32).any(|part| part == trace.as_bytes())),
    }
    let [_, trace, ..] = answer(&fixture.trusting_nobody, &[&value]);
    assert!(!data.windows(32).any(|part| part == trace.as_bytes()));
});
