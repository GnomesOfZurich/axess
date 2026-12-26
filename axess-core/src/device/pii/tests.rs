//! `tests`: the unit tests of `pii.rs`, kept beside it per the
//! 200-line inline-test rule in AGENTS.md.

use super::*;
use axess_clock::testing::Shift;

fn user(s: &str) -> UserId {
    axess_identity::testing::user(s)
}

fn tenant(s: &str) -> TenantId {
    axess_identity::testing::tenant(s)
}

/// Token wire format is `"pii:<uuid-hyphenated>"` and
/// round-trips through `parse`. This is the documented canonical
/// shape compatible with `gov-core::pii::PiiToken`; changing it is
/// a wire-break.
#[test]
fn token_wire_format_is_pii_colon_uuid() {
    let uuid = Uuid::nil();
    let token = PiiToken::from_uuid(uuid);
    assert_eq!(token.as_str(), "pii:00000000-0000-0000-0000-000000000000");

    let parsed = PiiToken::parse(token.as_str()).expect("round-trip parse");
    assert_eq!(parsed, token);
}

/// `is_well_formed` rejects shapes that wouldn't round-trip
/// through `new`. Stable rejection set so callers can use it as a
/// pre-store validation gate.
#[test]
fn is_well_formed_rejects_malformed() {
    // Missing prefix.
    assert!(!PiiToken::is_well_formed(
        "00000000-0000-0000-0000-000000000000"
    ));
    // Wrong prefix.
    assert!(!PiiToken::is_well_formed(
        "pii_00000000-0000-0000-0000-000000000000"
    ));
    // Non-UUID body.
    assert!(!PiiToken::is_well_formed("pii:not-a-uuid"));
    // Empty.
    assert!(!PiiToken::is_well_formed(""));
    assert!(!PiiToken::is_well_formed("pii:"));
    // Right shape.
    assert!(PiiToken::is_well_formed(
        "pii:00000000-0000-0000-0000-000000000000"
    ));
}

/// `record` → `resolve` round-trips the value plaintext;
/// the returned token is the same token now stored. Pins the
/// Memory backend's basic contract.
#[tokio::test]
async fn record_then_resolve_round_trips_value() {
    let store = MemoryDevicePiiStore::new();
    let now = axess_clock::testing::MockClock::reference_time();
    let token = store
        .record(
            &user("u1"),
            &tenant("t1"),
            DevicePiiCategory::DisplayName,
            "Alice's iPhone".to_string(),
            now,
        )
        .await
        .unwrap();
    assert!(PiiToken::is_well_formed(token.as_str()));
    let value = store.resolve(&token, &tenant("t1")).await.unwrap();
    assert_eq!(value.as_deref(), Some("Alice's iPhone"));
}

/// Structural tenant rail. A mapping recorded under tenant
/// A is invisible to a resolve issued from tenant B, even when
/// the caller has the right token. Same shape as missing.
/// Without this rail, a multi-tenant deployment can leak PII via
/// token-guessing across tenants.
#[tokio::test]
async fn resolve_refuses_cross_tenant_lookup() {
    let store = MemoryDevicePiiStore::new();
    let token = store
        .record(
            &user("u1"),
            &tenant("alpha"),
            DevicePiiCategory::IpAddress,
            "203.0.113.42".to_string(),
            axess_clock::testing::MockClock::reference_time(),
        )
        .await
        .unwrap();

    // Same-tenant resolve hits.
    let same = store.resolve(&token, &tenant("alpha")).await.unwrap();
    assert_eq!(same.as_deref(), Some("203.0.113.42"));

    // Cross-tenant resolve returns None; same as a missing token.
    let cross = store.resolve(&token, &tenant("beta")).await.unwrap();
    assert!(
        cross.is_none(),
        "cross-tenant lookup must be invisible, not leak the value"
    );
}

/// `erase_subject` deletes every mapping for the
/// `(subject, tenant)` pair, leaves other subjects' mappings
/// alone, and returns the count erased. Subsequent `resolve` of
/// an erased token returns `None` (forms the basis of the
/// `RedactedResolver` post-erasure contract).
#[tokio::test]
async fn erase_subject_removes_only_target_subject_mappings() {
    let store = MemoryDevicePiiStore::new();
    let now = axess_clock::testing::MockClock::reference_time();
    let t = tenant("t1");

    // Two mappings for the target user across two categories.
    let alice_dn = store
        .record(
            &user("alice"),
            &t,
            DevicePiiCategory::DisplayName,
            "Alice".into(),
            now,
        )
        .await
        .unwrap();
    let alice_ip = store
        .record(
            &user("alice"),
            &t,
            DevicePiiCategory::IpAddress,
            "203.0.113.1".into(),
            now,
        )
        .await
        .unwrap();
    // One mapping for a different user that must NOT be touched.
    let bob_dn = store
        .record(
            &user("bob"),
            &t,
            DevicePiiCategory::DisplayName,
            "Bob".into(),
            now,
        )
        .await
        .unwrap();

    let erased = store.erase_subject(&user("alice"), &t).await.unwrap();
    assert_eq!(erased, 2, "must erase exactly Alice's 2 rows");

    // Alice's tokens no longer resolve.
    assert!(store.resolve(&alice_dn, &t).await.unwrap().is_none());
    assert!(store.resolve(&alice_ip, &t).await.unwrap().is_none());

    // Bob's mapping survives; erasure is per-subject, not per-tenant.
    assert_eq!(
        store.resolve(&bob_dn, &t).await.unwrap().as_deref(),
        Some("Bob"),
    );
}

/// `erase_subject` is also tenant-scoped. Erasing a
/// `(subject, tenantA)` pair must NOT touch a same-named subject
/// in `tenantB`: different tenants are different data subjects
/// from the controller's perspective.
#[tokio::test]
async fn erase_subject_is_tenant_scoped() {
    let store = MemoryDevicePiiStore::new();
    let alice_alpha = store
        .record(
            &user("alice"),
            &tenant("alpha"),
            DevicePiiCategory::DisplayName,
            "Alice@alpha".into(),
            axess_clock::testing::MockClock::reference_time(),
        )
        .await
        .unwrap();
    let alice_beta = store
        .record(
            &user("alice"),
            &tenant("beta"),
            DevicePiiCategory::DisplayName,
            "Alice@beta".into(),
            axess_clock::testing::MockClock::reference_time(),
        )
        .await
        .unwrap();

    let erased = store
        .erase_subject(&user("alice"), &tenant("alpha"))
        .await
        .unwrap();
    assert_eq!(erased, 1);

    assert!(
        store
            .resolve(&alice_alpha, &tenant("alpha"))
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store
            .resolve(&alice_beta, &tenant("beta"))
            .await
            .unwrap()
            .as_deref(),
        Some("Alice@beta"),
        "erasure in tenant alpha must not touch tenant beta"
    );
}

/// `list_for_subject` drives the Art 20 portability export.
/// Returns every mapping for the `(subject, tenant)` pair, no
/// others. Tenant-scoped (mirrors erase_subject's scoping).
#[tokio::test]
async fn list_for_subject_returns_all_mappings_in_tenant() {
    let store = MemoryDevicePiiStore::new();
    let t = tenant("t1");
    let now = axess_clock::testing::MockClock::reference_time();
    store
        .record(
            &user("alice"),
            &t,
            DevicePiiCategory::DisplayName,
            "Alice".into(),
            now,
        )
        .await
        .unwrap();
    store
        .record(
            &user("alice"),
            &t,
            DevicePiiCategory::UserAgentString,
            "Mozilla/5.0".into(),
            now,
        )
        .await
        .unwrap();
    store
        .record(
            &user("bob"),
            &t,
            DevicePiiCategory::DisplayName,
            "Bob".into(),
            now,
        )
        .await
        .unwrap();

    let alice_rows = store.list_for_subject(&user("alice"), &t).await.unwrap();
    assert_eq!(
        alice_rows.len(),
        2,
        "portability export must include all of Alice's mappings"
    );
    assert!(
        alice_rows.iter().all(|m| m.subject_id == user("alice")),
        "list_for_subject must not leak other subjects' rows"
    );
}

/// The export of a subject in one tenant never holds what another tenant
/// recorded under the same subject id.
#[tokio::test]
async fn list_for_subject_is_tenant_scoped() {
    let store = MemoryDevicePiiStore::new();
    let now = axess_clock::testing::MockClock::reference_time();
    for (at, value) in [("alpha", "Alice@alpha"), ("beta", "Alice@beta")] {
        store
            .record(
                &user("alice"),
                &tenant(at),
                DevicePiiCategory::DisplayName,
                value.into(),
                now,
            )
            .await
            .unwrap();
    }

    for (at, value) in [("alpha", "Alice@alpha"), ("beta", "Alice@beta")] {
        let rows = store
            .list_for_subject(&user("alice"), &tenant(at))
            .await
            .unwrap();
        let listed: Vec<_> = rows
            .iter()
            .map(|m| (m.tenant_id, m.value.as_str()))
            .collect();
        assert_eq!(listed, [(tenant(at), value)], "the export of {at}");
    }
}

/// The auto-impl of `DevicePiiResolver` for
/// `DevicePiiStore` collapses missing mappings to the canonical
/// `[redacted]` placeholder. Same shape regardless of whether the
/// row was erased, never existed, or is cross-tenant.
#[tokio::test]
async fn resolver_returns_redacted_for_missing_token() {
    let store = MemoryDevicePiiStore::new();
    let bogus = PiiToken::new();
    let resolved = store
        .resolve_or_redacted(&bogus, &tenant("t1"))
        .await
        .unwrap();
    assert_eq!(resolved, REDACTED_PLACEHOLDER);
}

/// The auto-impl of `DevicePiiResolver` returns the real
/// value when present. Pins that the redacted-on-missing
/// behaviour is conditional, not unconditional.
#[tokio::test]
async fn resolver_returns_real_value_when_present() {
    let store = MemoryDevicePiiStore::new();
    let token = store
        .record(
            &user("u1"),
            &tenant("t1"),
            DevicePiiCategory::DisplayName,
            "Alice".into(),
            axess_clock::testing::MockClock::reference_time(),
        )
        .await
        .unwrap();
    let resolved = store
        .resolve_or_redacted(&token, &tenant("t1"))
        .await
        .unwrap();
    assert_eq!(resolved, "Alice");
}

/// `RedactedResolver` always returns the placeholder,
/// regardless of whether the token would resolve in some other
/// store. Pins the post-erasure / fail-safe contract.
#[tokio::test]
async fn redacted_resolver_unconditionally_returns_placeholder() {
    let resolver = RedactedResolver;
    let token = PiiToken::new();
    let resolved = resolver
        .resolve_or_redacted(&token, &tenant("t1"))
        .await
        .unwrap();
    assert_eq!(resolved, REDACTED_PLACEHOLDER);
}

/// `DevicePiiCategory::as_str` wire strings are stable.
/// Pinned for the same reason `AuthEventType` strings are pinned:
/// SQL backends and SOC dashboards key off these exact strings.
#[test]
fn category_wire_strings_are_stable() {
    for (variant, expected) in [
        (DevicePiiCategory::DisplayName, "display_name"),
        (DevicePiiCategory::UserAgentString, "user_agent_string"),
        (DevicePiiCategory::AcceptLanguage, "accept_language"),
        (DevicePiiCategory::IpAddress, "ip_address"),
        (DevicePiiCategory::ScreenMetrics, "screen_metrics"),
        (DevicePiiCategory::Other, "other"),
    ] {
        assert_eq!(variant.as_str(), expected);
    }
}

#[test]
fn pii_token_display_matches_as_str() {
    let token = PiiToken::new();
    assert_eq!(format!("{token}"), token.as_str());
}

#[tokio::test]
async fn memory_store_len_and_is_empty_track_inserts() {
    let store = MemoryDevicePiiStore::new();
    assert_eq!(store.len(), 0);
    assert!(store.is_empty());

    let token = PiiToken::new();
    let mapping = DevicePiiMapping {
        token: token.clone(),
        subject_id: axess_identity::testing::user("u-pii"),
        tenant_id: axess_identity::testing::tenant("t-pii"),
        category: DevicePiiCategory::IpAddress,
        value: "1.2.3.4".to_string(),
        created_at: axess_clock::testing::MockClock::reference_time(),
    };
    crate::locked::lock(&store.mappings).insert(token, mapping);
    assert_eq!(store.len(), 1);
    assert!(!store.is_empty());
}

/// Braced, URN, hyphenless and uppercase spellings of a valid UUID are the
/// same UUID but a different string, so they would key a second mapping.
#[test]
fn parse_refuses_non_canonical_uuid_spellings() {
    let u = "6f9619ff-8b86-d011-b42d-00c04fc964ff";
    assert!(PiiToken::parse(&format!("pii:{u}")).is_some());
    for bad in [
        format!("pii:{}", u.to_uppercase()),
        format!("pii:{}", u.replace('-', "")),
        format!("pii:{{{u}}}"),
        format!("pii:urn:uuid:{u}"),
    ] {
        assert!(PiiToken::parse(&bad).is_none(), "{bad} must be refused");
        assert!(!PiiToken::is_well_formed(&bad));
    }
}

/// Tokens come from the injected RNG: the same seed mints the same token
/// sequence, and the token is the v4 UUID built from the RNG's first 16
/// bytes.
#[tokio::test]
async fn tokens_follow_the_injected_rng() {
    use axess_rng::SecureRng;
    use axess_rng::testing::MockRng;
    let mint = |seed| MemoryDevicePiiStore::new().with_rng(std::sync::Arc::new(MockRng::new(seed)));
    let record = |store: MemoryDevicePiiStore| async move {
        store
            .record(
                &user("u"),
                &tenant("t"),
                DevicePiiCategory::DisplayName,
                "v".into(),
                axess_clock::testing::MockClock::reference_time(),
            )
            .await
            .unwrap()
    };
    let (a, b, c) = (
        record(mint(5)).await,
        record(mint(5)).await,
        record(mint(6)).await,
    );
    assert_eq!(a, b);
    assert_ne!(a, c);

    let mut bytes = [0u8; 16];
    MockRng::new(5).fill_bytes(&mut bytes);
    let expected = uuid::Builder::from_random_bytes(bytes).into_uuid();
    assert_eq!(a, PiiToken::from_uuid(expected));
    assert!(PiiToken::is_well_formed(a.as_str()));
}

/// The portability export lists mappings oldest first, whatever order the
/// map iterates in.
#[tokio::test]
async fn list_for_subject_is_ordered_by_creation_time() {
    use axess_clock::{SignedDuration, Timestamp};
    let store = MemoryDevicePiiStore::new();
    let base = Timestamp::from_utc(2026, 1, 1, 0, 0, 0).unwrap();
    // Recorded newest first so insertion order is the reverse of age.
    for i in (0..40i64).rev() {
        store
            .record(
                &user("u"),
                &tenant("t"),
                DevicePiiCategory::DisplayName,
                format!("v{i}"),
                base.plus(SignedDuration::minutes(i32::try_from(i).unwrap())),
            )
            .await
            .unwrap();
    }
    let rows = store
        .list_for_subject(&user("u"), &tenant("t"))
        .await
        .unwrap();
    let values: Vec<String> = rows.into_iter().map(|m| m.value).collect();
    let expected: Vec<String> = (0..40).map(|i| format!("v{i}")).collect();
    assert_eq!(values, expected);
}

/// `Debug` shows what a mapping is about, never the plaintext value.
#[test]
fn mapping_debug_does_not_carry_the_value() {
    let mapping = DevicePiiMapping {
        token: PiiToken::new(),
        subject_id: user("u1"),
        tenant_id: tenant("t1"),
        category: DevicePiiCategory::IpAddress,
        value: "203.0.113.77".to_string(),
        created_at: axess_clock::testing::MockClock::reference_time(),
    };
    assert!(!format!("{mapping:?}").contains("203.0.113.77"));
    assert!(!format!("{mapping:#?}").contains("203.0.113.77"));
}

/// A token read from the wire passes the same check as `parse`, so a stored
/// or posted value in another spelling never becomes a second key for one
/// mapping. The serialised form is the bare wire string.
#[test]
fn deserialising_a_token_checks_its_shape() {
    let token = PiiToken::new();
    let wire = serde_json::to_string(&token).expect("serialise");
    assert_eq!(wire, format!("\"{}\"", token.as_str()));
    assert_eq!(
        serde_json::from_str::<PiiToken>(&wire).expect("round trip"),
        token
    );
    let upper = format!(
        "\"{}\"",
        token.as_str().to_uppercase().replacen("PII", "pii", 1)
    );
    for bad in ["\"not-a-token\"", "\"pii:\"", upper.as_str()] {
        assert!(
            serde_json::from_str::<PiiToken>(bad).is_err(),
            "{bad} was accepted"
        );
    }
}

/// A random number generator that hands out the same bytes for its first
/// `repeats` draws and different ones after them.
struct Repeating {
    draws: std::sync::atomic::AtomicU8,
    repeats: u8,
}

impl Repeating {
    fn new(repeats: u8) -> Arc<Self> {
        Arc::new(Self {
            draws: std::sync::atomic::AtomicU8::new(0),
            repeats,
        })
    }
}

impl SecureRng for Repeating {
    fn fill_bytes(&self, dest: &mut [u8]) {
        let draw = self
            .draws
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            .saturating_add(1);
        dest.fill(if draw <= self.repeats { 0x11 } else { draw });
    }
}

/// A token the generator repeats is drawn again: the earlier mapping keeps
/// its value, and each token resolves to the value it was recorded with.
#[tokio::test]
async fn a_repeated_token_does_not_overwrite_a_mapping() {
    let store = MemoryDevicePiiStore::new().with_rng(Repeating::new(2));
    let now = axess_clock::testing::MockClock::reference_time();
    let (u, t) = (user("u1"), tenant("t1"));
    let first = store
        .record(
            &u,
            &t,
            DevicePiiCategory::IpAddress,
            "203.0.113.1".into(),
            now,
        )
        .await
        .unwrap();
    let second = store
        .record(
            &u,
            &t,
            DevicePiiCategory::IpAddress,
            "203.0.113.2".into(),
            now,
        )
        .await
        .unwrap();

    assert_ne!(first, second, "a repeated token is drawn again");
    assert_eq!(store.len(), 2);
    assert_eq!(
        store.resolve(&first, &t).await.unwrap().as_deref(),
        Some("203.0.113.1")
    );
    assert_eq!(
        store.resolve(&second, &t).await.unwrap().as_deref(),
        Some("203.0.113.2")
    );
}

/// A generator that keeps repeating one token is not random: the store
/// stops and says so, rather than overwrite a mapping or record nothing.
#[tokio::test]
#[should_panic(expected = "random number generator")]
async fn a_generator_that_keeps_repeating_a_token_is_refused() {
    let store = MemoryDevicePiiStore::new().with_rng(Repeating::new(u8::MAX));
    let now = axess_clock::testing::MockClock::reference_time();
    let (u, t) = (user("u1"), tenant("t1"));
    for value in ["203.0.113.1", "203.0.113.2"] {
        store
            .record(&u, &t, DevicePiiCategory::IpAddress, value.into(), now)
            .await
            .unwrap();
    }
}

/// One token's erase removes that mapping and no other: the subject's other
/// mappings stay, and a token of another tenant is not erased by a call
/// that names this one.
#[tokio::test]
async fn erasing_one_token_leaves_the_subjects_other_mappings() {
    let store = MemoryDevicePiiStore::new();
    let now = axess_clock::testing::MockClock::reference_time();
    let (u, t, other) = (user("u1"), tenant("t1"), tenant("t2"));
    let ip = store
        .record(
            &u,
            &t,
            DevicePiiCategory::IpAddress,
            "203.0.113.5".into(),
            now,
        )
        .await
        .unwrap();
    let name = store
        .record(&u, &t, DevicePiiCategory::DisplayName, "laptop".into(), now)
        .await
        .unwrap();

    assert!(
        !store.erase_token(&ip, &other).await.unwrap(),
        "another tenant's call"
    );
    assert!(store.erase_token(&ip, &t).await.unwrap(), "erased");
    assert!(!store.erase_token(&ip, &t).await.unwrap(), "already gone");

    assert_eq!(store.resolve(&ip, &t).await.unwrap(), None);
    assert_eq!(
        store.resolve(&name, &t).await.unwrap().as_deref(),
        Some("laptop")
    );
    assert_eq!(store.list_for_subject(&u, &t).await.unwrap().len(), 1);
}

/// The sweep removes the mappings of its tenant whose category has a window
/// they are past, and only those: a mapping within its window, one whose
/// category has no window, and another tenant's mapping stay. It answers
/// how many it removed.
#[tokio::test]
async fn the_sweep_removes_mappings_past_their_categorys_window() {
    use std::collections::HashMap;
    use std::time::Duration;
    let store = MemoryDevicePiiStore::new();
    let start = axess_clock::testing::MockClock::reference_time();
    let (u, t, other) = (user("u1"), tenant("t1"), tenant("t2"));
    let record = |category, value: &str, tenant: TenantId| {
        let (store, u, value) = (&store, u, value.to_string());
        async move {
            store
                .record(&u, &tenant, category, value, start)
                .await
                .unwrap()
        }
    };
    let old_ip = record(DevicePiiCategory::IpAddress, "203.0.113.6", t).await;
    let name = record(DevicePiiCategory::DisplayName, "phone", t).await;
    let other_ip = record(DevicePiiCategory::IpAddress, "203.0.113.7", other).await;
    let fresh_ip = store
        .record(
            &u,
            &t,
            DevicePiiCategory::IpAddress,
            "203.0.113.8".into(),
            start.plus(axess_clock::SignedDuration::hours(20)),
        )
        .await
        .unwrap();
    let windows = HashMap::from([(DevicePiiCategory::IpAddress, Duration::from_secs(86_400))]);

    let at_the_window = start.plus(axess_clock::SignedDuration::hours(24));
    assert_eq!(store.sweep(&t, &windows, at_the_window).await.unwrap(), 0);
    let past = start.plus(axess_clock::SignedDuration::hours(25));
    assert_eq!(store.sweep(&t, &windows, past).await.unwrap(), 1);

    assert_eq!(
        store.resolve(&old_ip, &t).await.unwrap(),
        None,
        "past its window"
    );
    assert!(
        store.resolve(&fresh_ip, &t).await.unwrap().is_some(),
        "within it"
    );
    assert!(
        store.resolve(&name, &t).await.unwrap().is_some(),
        "no window"
    );
    assert!(
        store.resolve(&other_ip, &other).await.unwrap().is_some(),
        "another tenant's"
    );
}
