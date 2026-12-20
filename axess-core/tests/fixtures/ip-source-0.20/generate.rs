//! Writes the fixtures beside it with axess 0.20.0, the release whose
//! stored client-address source they pin: one `AuthEvent` per source,
//! written as a JSONL line and as an rkyv archive, and each source alone as
//! an rkyv archive. `tests/recorded_source.rs` reads them back.
//!
//! It is not built with the workspace. It was run once, from an empty
//! directory holding this file as `src/main.rs` and this manifest as
//! `Cargo.toml`:
//!
//! ```toml
//! [package]
//! name = "ip-source-fixtures"
//! version = "0.0.0"
//! edition = "2024"
//! publish = false
//!
//! [workspace]
//!
//! [dependencies]
//! axess-clock = "=0.20.0"
//! axess-core = { version = "=0.20.0", default-features = false, features = ["rkyv", "serde"] }
//! rkyv = { version = "=0.8.18", default-features = false, features = ["alloc", "bytecheck", "uuid-1"] }
//! serde_json = "1"
//! ```
//!
//! with the command:
//!
//! ```text
//! cargo run --offline -- <this directory>
//! ```

use axess_clock::Timestamp;
use axess_core::authn::ids::{TenantId, UserId};
use axess_core::authn::{AuditContext, AuthEventBuilder, AuthEventStatus, AuthEventType};
use axess_core::client_ip::Source;

fn main() {
    let out = std::path::PathBuf::from(std::env::args().nth(1).expect("an output directory"));
    let user = UserId::try_new("0b4f0a52-6d1e-4c8a-9f43-1f3f2b6c7d81").expect("a user id");
    let tenant = TenantId::try_new("7c1d2e3f-4a5b-4c6d-8e7f-90a1b2c3d4e5").expect("a tenant id");
    let at = Timestamp::from_unix_micros(1_764_000_000_000_000).expect("a time");
    let sources = [
        (Source::Unknown, "unknown", None),
        (Source::Peer, "peer", Some("203.0.113.9")),
        (Source::Forwarded, "forwarded", Some("198.51.100.7")),
        (Source::Supplied, "supplied", Some("192.0.2.33")),
    ];
    let mut lines = String::new();
    for (source, name, ip) in sources {
        let context = AuditContext {
            ip_address: ip.map(|ip| ip.parse().expect("an address")),
            ip_source: source,
            user_agent: Some("fixture/0.20".to_owned()),
            request_id: Some(format!("req-{name}")),
            ..AuditContext::default()
        };
        let event = AuthEventBuilder::attributed(
            user.clone(),
            tenant.clone(),
            AuthEventType::Authenticated,
            AuthEventStatus::Success,
        )
        .with_audit_context(&context)
        .build_at(at);
        lines.push_str(&serde_json::to_string(&event).expect("serialises"));
        lines.push('\n');
        let archived = rkyv::to_bytes::<rkyv::rancor::Error>(&event).expect("archives");
        std::fs::write(out.join(format!("event-{name}.rkyv")), &archived[..]).expect("written");
        let archived = rkyv::to_bytes::<rkyv::rancor::Error>(&source).expect("archives");
        std::fs::write(out.join(format!("source-{name}.rkyv")), &archived[..]).expect("written");
    }
    std::fs::write(out.join("events.jsonl"), lines).expect("written");
}
