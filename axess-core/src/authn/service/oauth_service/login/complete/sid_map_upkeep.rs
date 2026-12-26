//! What `complete_oauth_login` does to the `sid` map and to the sessions
//! behind it when the map ages out or fills.

use super::claim_lock::leave_finished;
use crate::authn::service::AuthnService;
use crate::session::{MemorySessionRegistry, store::SessionRegistry};
use crate::testing::{
    mock_authn::{MockFactorStore, MockIdentityStore},
    tenant_record_at, test_session, user_record_at,
};
use axess_clock::testing::MockClock;
use axess_factors::oauth::OAuthClaims;

fn claims(sid: &str) -> OAuthClaims {
    OAuthClaims {
        provider: "test".into(),
        subject: "external-sub".into(),
        email: None,
        email_verified: None,
        name: None,
        groups: vec![],
        roles: vec![],
        access_token: None,
        refresh_token: None,
        oidc_sid: Some(sid.to_string()),
        id_token_hint: None,
        additional_claims: serde_json::Value::Null,
        nonce: None,
        dpop_key: None,
    }
}

struct Harness {
    svc: AuthnService<MockIdentityStore, MockFactorStore>,
    registry: MemorySessionRegistry,
    clock: MockClock,
    user: crate::authn::types::User,
}

fn harness(capacity: usize) -> Harness {
    harness_with(capacity, crate::metrics::MetricSinks::noop())
}

fn harness_with(capacity: usize, sinks: crate::metrics::MetricSinks) -> Harness {
    let user = user_record_at(
        "u1",
        "t1",
        axess_clock::testing::MockClock::reference_time(),
    );
    let identity = MockIdentityStore::new()
        .with_tenant(tenant_record_at(
            "t1",
            axess_clock::testing::MockClock::reference_time(),
        ))
        .with_user(user.clone());
    let clock = MockClock::at_reference();
    let registry = MemorySessionRegistry::new().with_clock(std::sync::Arc::new(clock.clone()));
    let svc = AuthnService::builder(identity, MockFactorStore::new())
        .with_registry(registry.clone())
        .with_clock(clock.clone())
        .with_sid_map_capacity(capacity)
        .with_metrics(sinks)
        .build();
    Harness {
        svc,
        registry,
        clock,
        user,
    }
}

impl Harness {
    async fn login(&self, sid: &str) {
        let req = self
            .svc
            .with_audit_context(crate::authn::RequestAudit::for_test(
                crate::authn::event::AuditContext::default(),
            ));
        let session = test_session();
        let c = claims(sid);
        leave_finished(&self.svc, &session, "test", &c.subject, None, None).await;
        req.complete_oauth_login(&self.user, &c, &session)
            .await
            .expect("login");
    }

    async fn live_sessions(&self) -> usize {
        self.registry
            .active_sessions(&self.user.id)
            .await
            .unwrap()
            .len()
    }
}

/// Filling the map drops the oldest mappings and nothing else: every
/// session stays valid, so a full map never logs a user out.
#[tokio::test]
async fn capacity_eviction_drops_the_mapping_and_keeps_the_session() {
    let h = harness(3);
    for n in 0..3 {
        h.login(&format!("sid-{n}")).await;
        h.clock.advance_secs(1);
    }
    assert_eq!(h.svc.sid_map().len(), 3);

    h.login("sid-3").await;

    // Eviction takes a batch (up to 128) of the oldest mappings, which here
    // is all three, so only the new login's mapping remains.
    let map = h.svc.sid_map();
    // No provider is registered, so the issuer in the key is the provider name.
    let key = |sid: &str| ("test".to_string(), sid.to_string());
    assert_eq!(map.len(), 1);
    assert!(map.contains_key(&key("sid-3")));
    assert!(!map.contains_key(&key("sid-0")));
    assert_eq!(
        h.live_sessions().await,
        4,
        "no session was ended to make room in the map"
    );
}

/// A capacity eviction is counted by the number of mappings it dropped; the
/// prune of routine housekeeping is not.
#[tokio::test]
async fn capacity_eviction_is_counted_and_the_prune_is_not() {
    let recorder = std::sync::Arc::new(crate::testing::RecordingMetrics::default());
    let h = harness_with(
        3,
        crate::metrics::MetricSinks::noop().with_session(recorder.clone()),
    );
    for n in 0..3 {
        h.login(&format!("sid-{n}")).await;
        h.clock.advance_secs(1);
    }
    assert_eq!(
        recorder.count("sid_map_evicted"),
        0,
        "the map is not full yet"
    );

    h.login("sid-3").await;
    assert_eq!(
        recorder.count("sid_map_evicted"),
        3,
        "the batch dropped all three oldest mappings"
    );

    h.clock.advance_secs(40 * 3600);
    h.login("sid-4").await;
    assert_eq!(
        recorder.count("sid_map_evicted"),
        3,
        "an aged-out mapping is pruned, not evicted at capacity"
    );
}

/// A session lives as long as it is used, up to its age cap, which is
/// longer than the day after which a login checks a mapping. The check ends
/// no session in use and leaves it in the reach of a logout for its `sid`;
/// the mapping of a session that ended counts no more, and names it still.
#[tokio::test]
async fn a_session_in_use_keeps_its_mapping_however_old() {
    let h = harness(10_000);
    h.login("idle").await;
    let idle = h.registry.active_sessions(&h.user.id).await.unwrap()[0];
    h.login("used").await;
    let used = h.registry.active_sessions(&h.user.id).await.unwrap()[1];
    // Three days, used every eight hours, with a login a day.
    for day in 0..3 {
        for _ in 0..3 {
            h.clock.advance_secs(8 * 3600);
            assert!(
                h.registry.is_valid(&h.user.id, &used).await.unwrap(),
                "day {day}: the session in use was ended"
            );
        }
        h.clock.advance_secs(1);
        h.login(&format!("other-{day}")).await;
    }

    let held = h.registry.active_sessions(&h.user.id).await.unwrap();
    assert!(held.contains(&used), "the session in use was ended");
    let map = h.svc.sid_map();
    let key = |sid: &str| ("test".to_string(), sid.to_string());
    assert!(
        map.contains_key(&key("used")),
        "a logout for its `sid` finds it"
    );
    assert!(!held.contains(&idle), "the unused session lapsed");
    assert!(map.contains_key(&key("idle")), "its mapping names it still");
    let subject = claims("idle").subject;
    let reached = map.subject_sessions("test", &subject);
    assert!(!reached.iter().any(|(_, session)| *session == idle));
}

/// A login sets the aged mappings whose sessions are gone apart, at most 128
/// of them and 64 more with their subject records; the rest wait for the
/// next login.
#[tokio::test]
async fn the_prune_is_bounded_per_login() {
    let h = harness(10_000);
    for n in 0..200 {
        h.login(&format!("old-{n}")).await;
    }
    assert_eq!(h.live_sessions().await, 200);
    h.clock.advance_secs(40 * 3600);

    h.login("fresh").await;

    assert_eq!(
        h.svc.sid_map().unended(),
        200 - 128 - 64 + 1,
        "8 old ones and the new login count"
    );
    assert_eq!(h.live_sessions().await, 1, "the unused sessions lapsed");

    h.login("fresh-2").await;
    assert_eq!(
        h.svc.sid_map().unended(),
        2,
        "the backlog drained on the next login"
    );
    assert_eq!(h.svc.sid_map().len(), 202, "each `sid` stays on record");
}

#[tokio::test]
async fn the_service_hands_out_the_map_it_fills() {
    let h = harness(10);
    let handle = h.svc.sid_map();
    assert!(handle.is_empty());
    h.login("sid-a").await;
    assert_eq!(handle.len(), 1, "a handle taken earlier sees the login");
}

/// Without a session registry nothing can be ended by a logout, so a login
/// records no `sid` mapping and no subject entry: neither would ever be
/// forgotten.
#[tokio::test]
async fn a_service_without_a_registry_records_nothing() {
    let user = user_record_at(
        "u1",
        "t1",
        axess_clock::testing::MockClock::reference_time(),
    );
    let identity = MockIdentityStore::new()
        .with_tenant(tenant_record_at(
            "t1",
            axess_clock::testing::MockClock::reference_time(),
        ))
        .with_user(user.clone());
    let svc = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(MockClock::at_reference())
        .build();
    for n in 0..5 {
        let session = test_session();
        let c = claims(&format!("sid-{n}"));
        leave_finished(&svc, &session, "test", &c.subject, None, None).await;
        svc.with_audit_context(crate::authn::RequestAudit::for_test(
            crate::authn::event::AuditContext::default(),
        ))
        .complete_oauth_login(&user, &c, &session)
        .await
        .expect("login");
    }
    assert!(svc.sid_map().is_empty());
    assert_eq!(svc.sid_map().subject_len(), 0);
}

/// The longest `sid` the map records, in bytes.
const LONGEST_RECORDED_SID: usize = 256;

/// A `sid` one byte over the cap is not recorded. The login stands, its
/// session is live and its subject entry is kept, so a logout by `sub`
/// still finds it.
#[tokio::test]
async fn a_sid_over_the_cap_is_not_recorded() {
    let h = harness(10);
    let over = "s".repeat(LONGEST_RECORDED_SID + 1);

    h.login(&over).await;

    let map = h.svc.sid_map();
    assert!(map.is_empty(), "no mapping is kept for an oversized `sid`");
    assert_eq!(map.subject_len(), 1, "the subject entry is kept");
    assert_eq!(h.live_sessions().await, 1);
}

/// A `sid` exactly as long as the cap is recorded: the cap is the longest
/// `sid` kept, not the first one dropped.
#[tokio::test]
async fn a_sid_exactly_at_the_cap_is_recorded() {
    let h = harness(10);
    let longest = "s".repeat(LONGEST_RECORDED_SID);

    h.login(&longest).await;

    let map = h.svc.sid_map();
    assert_eq!(map.len(), 1);
    assert!(map.contains_key(&("test".to_string(), longest)));
    assert_eq!(h.live_sessions().await, 1);
}

/// The subject record of a login says which `sid` it carried, also after the
/// mapping was evicted, or that it carried none that is recorded.
#[tokio::test]
async fn a_subject_record_keeps_the_sid_of_its_login() {
    let h = harness(1);
    let over = "s".repeat(LONGEST_RECORDED_SID + 1);
    for sid in ["s-1", "s-2", &over] {
        h.login(sid).await;
    }

    let map = h.svc.sid_map();
    assert!(!map.contains_key(&("test".to_string(), "s-1".to_string())));
    let records = map.subject_records_in("test", "external-sub", None);
    let mut sids: Vec<_> = records.iter().map(|held| held.sid.as_deref()).collect();
    sids.sort_unstable();
    assert_eq!(sids, [None, Some("s-1"), Some("s-2")]);
}
