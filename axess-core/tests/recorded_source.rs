//! The stored client-address source: rows axess 0.20.0 wrote read back as
//! the source they were written with, and every request the edge serves
//! records the source its address came from.
//!
//! The fixtures in `fixtures/ip-source-0.20/` were written once by the
//! program beside them, run against axess 0.20.0; its header holds the
//! manifest and the command.

#![cfg(feature = "testing")]

use axess_core::authn::event::IpSource;
use axess_core::authn::{AuditContext, AuthEvent, RequestAudit};
use axess_core::client_address::{Source, TrustedProxies};
use axess_core::session::SessionKey;
use axess_core::stack::{AuthStack, Edge, EdgeProfile, Served, Sessionless, Stacked, UnixPeer};
use axum::Router;
use axum::body::Body;
use axum::http::Request;
use axum::routing::get;
use http_body_util::BodyExt;
use std::net::{IpAddr, SocketAddr};
use tower::ServiceExt;

/// The four lines 0.20.0 wrote, one per source, in this order.
const LINES: &str = include_str!("fixtures/ip-source-0.20/events.jsonl");

/// Each line's source and address, as the generator wrote them.
const WRITTEN: [(IpSource, &str, Option<&str>); 4] = [
    (IpSource::Unknown, "unknown", None),
    (IpSource::Peer, "peer", Some("203.0.113.9")),
    (IpSource::Forwarded, "forwarded", Some("198.51.100.7")),
    (IpSource::Supplied, "supplied", Some("192.0.2.33")),
];

fn jsonl_events() -> Vec<AuthEvent> {
    LINES
        .lines()
        .map(|line| serde_json::from_str::<AuthEvent>(line).expect("a 0.20 line reads"))
        .collect()
}

/// A 0.20 JSONL archive, read as an adopter's load reads it (one
/// `AuthEvent` per line through its serde form), gives each row the source
/// it was written with, `unknown` among them.
#[test]
fn zero_twenty_jsonl_lines_read_back_as_written() {
    let events = jsonl_events();
    assert_eq!(events.len(), WRITTEN.len());
    for (event, (source, name, ip)) in events.iter().zip(WRITTEN) {
        assert_eq!(event.ip_source, source, "{name}");
        assert_eq!(
            event.ip_address,
            ip.map(|ip| ip.parse::<IpAddr>().unwrap()),
            "{name}"
        );
        assert_eq!(
            event.request_id.as_deref(),
            Some(format!("req-{name}").as_str())
        );
        assert_eq!(event.user_agent.as_deref(), Some("fixture/0.20"));
    }
}

/// The session key is stored under the name 0.20 gave the field,
/// `session_id`: a 0.20 line reads back with its session, absent or named,
/// in `session_key`, and an event writes its key under `session_id` again.
#[test]
fn the_session_key_keeps_its_stored_name() {
    let key: SessionKey = "5a".repeat(32).parse().expect("a key");
    for (line, (_, name, _)) in LINES.lines().zip(WRITTEN) {
        let event: AuthEvent = serde_json::from_str(line).expect("a 0.20 line reads");
        assert_eq!(event.session_key, None, "{name}");

        let named = line.replace("\"session_id\":null", &format!("\"session_id\":\"{key}\""));
        assert_ne!(named, line, "{name}: the line names its session");
        let event: AuthEvent = serde_json::from_str(&named).expect("a 0.20 line reads");
        assert_eq!(event.session_key, Some(key), "{name}");

        let stored = serde_json::to_value(&event).expect("serialises");
        assert_eq!(
            stored["session_id"],
            serde_json::json!(key.to_string()),
            "{name}"
        );
        assert!(stored.get("session_key").is_none(), "{name}");
    }
}

/// `IpSource::from` maps each live source to its namesake.
#[test]
fn each_live_source_is_stored_as_its_namesake() {
    assert_eq!(IpSource::from(Source::Peer), IpSource::Peer);
    assert_eq!(IpSource::from(Source::Forwarded), IpSource::Forwarded);
    assert_eq!(IpSource::from(Source::Supplied), IpSource::Supplied);
}

#[cfg(feature = "rkyv")]
mod archives {
    use super::*;

    fn aligned(bytes: &[u8]) -> rkyv::util::AlignedVec {
        let mut aligned = rkyv::util::AlignedVec::new();
        aligned.extend_from_slice(bytes);
        aligned
    }

    fn event_archive(name: &str) -> &'static [u8] {
        match name {
            "unknown" => include_bytes!("fixtures/ip-source-0.20/event-unknown.rkyv"),
            "peer" => include_bytes!("fixtures/ip-source-0.20/event-peer.rkyv"),
            "forwarded" => include_bytes!("fixtures/ip-source-0.20/event-forwarded.rkyv"),
            "supplied" => include_bytes!("fixtures/ip-source-0.20/event-supplied.rkyv"),
            other => panic!("no fixture for {other}"),
        }
    }

    fn source_archive(name: &str) -> &'static [u8] {
        match name {
            "unknown" => include_bytes!("fixtures/ip-source-0.20/source-unknown.rkyv"),
            "peer" => include_bytes!("fixtures/ip-source-0.20/source-peer.rkyv"),
            "forwarded" => include_bytes!("fixtures/ip-source-0.20/source-forwarded.rkyv"),
            "supplied" => include_bytes!("fixtures/ip-source-0.20/source-supplied.rkyv"),
            other => panic!("no fixture for {other}"),
        }
    }

    /// A 0.20 rkyv archive of each row reads back with every field as the
    /// same row's JSONL line gives it, the source intact.
    #[test]
    fn zero_twenty_rkyv_archives_read_back_with_every_field() {
        for (from_line, (source, name, _)) in jsonl_events().iter().zip(WRITTEN) {
            let read =
                rkyv::from_bytes::<AuthEvent, rkyv::rancor::Error>(&aligned(event_archive(name)))
                    .expect("a 0.20 archive reads");
            assert_eq!(read.ip_source, source, "{name}");
            assert_eq!(
                serde_json::to_value(&read).unwrap(),
                serde_json::to_value(from_line).unwrap(),
                "{name}: every field as written"
            );
        }
    }

    /// Each stored source archives to the bytes 0.20.0 wrote for it: the
    /// variants kept their places.
    #[test]
    fn each_ip_source_archives_as_zero_twenty_did() {
        for (source, name, _) in WRITTEN {
            let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&source).expect("archives");
            assert_eq!(&bytes[..], source_archive(name), "{name}");
            let read =
                rkyv::from_bytes::<IpSource, rkyv::rancor::Error>(&aligned(source_archive(name)))
                    .expect("reads");
            assert_eq!(read, source, "{name}");
        }
    }
}

// ── What a request records ───────────────────────────────────────────────────

/// What the audit context of a served request holds, as "<source> <ip>".
async fn recorded(audit: RequestAudit) -> String {
    let context = audit.record();
    format!(
        "{} {}",
        context.ip_source,
        context
            .ip_address
            .map_or_else(|| "none".to_owned(), |ip| ip.to_string())
    )
}

fn served<E: EdgeProfile>(edge: E) -> Served<E::Peer> {
    let routes: Router<Stacked<Sessionless, (), E>> = Router::new().route("/", get(recorded));
    AuthStack::new((), edge).edge(routes).serve()
}

async fn record(app: Router, forwarded: Option<&str>) -> String {
    let mut req = Request::builder().uri("/");
    if let Some(chain) = forwarded {
        req = req.header("X-Forwarded-For", chain);
    }
    let res = app.oneshot(req.body(Body::empty()).unwrap()).await.unwrap();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(body.to_vec()).unwrap()
}

/// A request through each kind of edge records the source its address came
/// from, never `unknown`.
#[tokio::test]
async fn a_request_through_each_edge_records_its_source() {
    let peer: SocketAddr = "203.0.113.9:40000".parse().unwrap();
    let tcp = served(Edge::new(TrustedProxies::default())).into_test_router(peer);
    assert_eq!(record(tcp, None).await, "peer 203.0.113.9");

    let unix =
        served(Edge::unix(TrustedProxies::private_transport()).unwrap()).into_test_router(UnixPeer);
    assert_eq!(
        record(unix, Some("198.51.100.7")).await,
        "forwarded 198.51.100.7"
    );

    let supplied = served(Edge::supplied::<SocketAddr>(|_, _| {
        Some("192.0.2.33".parse().unwrap())
    }))
    .into_test_router(peer);
    assert_eq!(record(supplied, None).await, "supplied 192.0.2.33");
}

/// A context built without a request attributes no client, and says so.
#[test]
fn a_context_with_no_request_attributes_no_client() {
    let context = AuditContext::default();
    assert_eq!(context.ip_source, IpSource::Unknown);
    assert!(context.ip_address.is_none());
}

/// A line written before the source was recorded has no `ip_source` and reads
/// as `unknown`, the value of a row that says nothing of its address.
#[test]
fn a_line_without_a_source_reads_as_unknown() {
    let line = LINES.lines().next().expect("a line");
    let older = line
        .replace("\"ip_source\":\"unknown\",", "")
        .replace("\"trace_id\":null,", "");
    assert!(!older.contains("ip_source"), "the case");
    let event: AuthEvent = serde_json::from_str(&older).expect("an older line reads");
    assert_eq!(event.ip_source, IpSource::Unknown);
}
