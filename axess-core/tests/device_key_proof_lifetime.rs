#![cfg(all(feature = "testing", feature = "memory", feature = "device-keys"))]
//! A proof lifetime a browser cannot keep up with is said when the key
//! service is built. Its own test binary: the subscriber must be installed
//! before the warning's callsite is first reached, which other tests in a
//! shared binary would otherwise decide first.

use std::time::Duration;

use axess_core::MemoryDeviceStore;
use axess_core::device_key::{DeviceKeyConfig, DeviceKeyService, KeyBindingPolicy};
use axess_factors::key_proof::browser_draft::SHORTEST_STEADY_LIFETIME;
use axess_testing::mock_tracing::PrintedLines;

/// What building a service on `policy` with this proof lifetime prints.
fn printed(policy: KeyBindingPolicy, proof_ttl: Duration) -> String {
    let lines = PrintedLines::new();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .with_ansi(false)
        .with_writer(lines.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        let config = DeviceKeyConfig::new("https://app.example")
            .with_policy(policy)
            .with_proof_ttl(proof_ttl);
        DeviceKeyService::new(MemoryDeviceStore::new(), config).expect("an accepted lifetime");
    });
    lines.text()
}

/// The lifetime is accepted, since an app that signs its own proofs has no
/// quota; whoever serves browsers is told before their users are.
#[test]
fn a_proof_lifetime_that_spends_a_browsers_quota_is_said_at_the_start() {
    let says = "proof lifetime is shorter than a browser can keep up with";
    let short = SHORTEST_STEADY_LIFETIME - Duration::from_secs(1);
    for policy in [KeyBindingPolicy::Prefer, KeyBindingPolicy::Require] {
        let text = printed(policy, short);
        assert!(text.contains(says), "{policy:?}: {text}");
        assert!(text.contains("proof_ttl_secs=209"), "{text}");
        assert!(text.contains("shortest_steady_secs=210"), "{text}");
        assert_eq!(printed(policy, SHORTEST_STEADY_LIFETIME), "");
    }
    assert_eq!(
        printed(KeyBindingPolicy::Off, short),
        "",
        "no browser refreshes where nothing is held to its key"
    );
}
