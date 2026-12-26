//! A `sid` store that cannot count its mappings: the login logs and counts
//! the failure and skips the capacity eviction rather than evict live
//! mappings on a transient error.

use super::claim_lock::leave_finished;
use crate::authn::ids::{TenantId, UserId};
use crate::authn::service::AuthnService;
use crate::federation::sid_map::{
    DisplacedSid, RestoreOutcome, SidEntry, SidKey, SidLookup, SidMap, SubjectSession,
};
use crate::federation::sid_store::{SidFuture, SidStore, SidStoreError};
use crate::session::id::SessionKey;
use crate::session::{MemorySessionRegistry, store::SessionRegistry};
use crate::testing::{
    RecordingMetrics,
    mock_authn::{MockFactorStore, MockIdentityStore},
    tenant_record_at, test_session, user_record_at,
};
use axess_clock::Timestamp;
use axess_clock::testing::MockClock;
use axess_factors::oauth::OAuthClaims;
use axess_testing::mock_tracing::TracingCapture;
use std::sync::Arc;

/// The in-process map, except that it cannot count.
struct Uncountable(SidMap);

impl SidStore for Uncountable {
    fn insert_displacing<'a>(
        &'a self,
        key: SidKey,
        subject: &'a str,
        tenant: Option<TenantId>,
        user: UserId,
        session: SessionKey,
        inserted_at: Timestamp,
    ) -> SidFuture<'a, Option<DisplacedSid>> {
        SidStore::insert_displacing(&self.0, key, subject, tenant, user, session, inserted_at)
    }

    fn restore_if_vacant(
        &self,
        key: SidKey,
        displaced: DisplacedSid,
    ) -> SidFuture<'_, RestoreOutcome> {
        SidStore::restore_if_vacant(&self.0, key, displaced)
    }

    fn owed_ends_before(
        &self,
        cutoff: Timestamp,
        max: usize,
    ) -> SidFuture<'_, Vec<(String, UserId, SessionKey)>> {
        SidStore::owed_ends_before(&self.0, cutoff, max)
    }

    fn settle_owed_end<'a>(&'a self, session: &'a SessionKey) -> SidFuture<'a, bool> {
        SidStore::settle_owed_end(&self.0, session)
    }

    fn get<'a>(
        &'a self,
        key: &'a SidKey,
        scope: Option<&'a TenantId>,
    ) -> SidFuture<'a, Option<SidEntry>> {
        SidStore::get(&self.0, key, scope)
    }

    fn remove_if_session<'a>(
        &'a self,
        key: &'a SidKey,
        session: &'a SessionKey,
    ) -> SidFuture<'a, Option<SidEntry>> {
        SidStore::remove_if_session(&self.0, key, session)
    }

    fn register_subject_session<'a>(
        &'a self,
        issuer: &'a str,
        subject: &'a str,
        sid: Option<&'a str>,
        tenant: Option<TenantId>,
        user: UserId,
        session: SessionKey,
    ) -> SidFuture<'a, ()> {
        SidStore::register_subject_session(&self.0, issuer, subject, sid, tenant, user, session)
    }

    fn forget_subject_session<'a>(
        &'a self,
        issuer: &'a str,
        user: &'a UserId,
        session: &'a SessionKey,
    ) -> SidFuture<'a, bool> {
        SidStore::forget_subject_session(&self.0, issuer, user, session)
    }

    fn subject_sessions<'a>(
        &'a self,
        issuer: &'a str,
        subject: &'a str,
        scope: Option<&'a TenantId>,
    ) -> SidFuture<'a, Vec<SubjectSession>> {
        SidStore::subject_sessions(&self.0, issuer, subject, scope)
    }

    fn sweep_subject_candidates(
        &self,
        max: usize,
    ) -> SidFuture<'_, Vec<(String, UserId, SessionKey)>> {
        SidStore::sweep_subject_candidates(&self.0, max)
    }

    fn remove_session<'a>(&'a self, session: &'a SessionKey) -> SidFuture<'a, usize> {
        SidStore::remove_session(&self.0, session)
    }

    fn mappings_before(
        &self,
        cutoff: Timestamp,
        max: usize,
    ) -> SidFuture<'_, Vec<(SidKey, SidEntry)>> {
        SidStore::mappings_before(&self.0, cutoff, max)
    }

    fn renew_mapping<'a>(
        &'a self,
        key: &'a SidKey,
        session: &'a SessionKey,
        at: Timestamp,
    ) -> SidFuture<'a, bool> {
        SidStore::renew_mapping(&self.0, key, session, at)
    }

    fn evict_oldest(&self, max: usize) -> SidFuture<'_, Vec<(SidKey, SidEntry)>> {
        SidStore::evict_oldest(&self.0, max)
    }

    fn mapping_count(&self) -> SidFuture<'_, usize> {
        Box::pin(async { Err(SidStoreError("the count is unavailable".to_string())) })
    }

    fn look_up<'a>(
        &'a self,
        key: &'a SidKey,
        scope: Option<&'a TenantId>,
    ) -> SidFuture<'a, SidLookup> {
        SidStore::look_up(&self.0, key, scope)
    }

    fn note_logout<'a>(
        &'a self,
        issuer: &'a str,
        sid: Option<&'a str>,
        subject: Option<&'a str>,
        scope: Option<&'a TenantId>,
        at: Timestamp,
    ) -> SidFuture<'a, ()> {
        SidStore::note_logout(&self.0, issuer, sid, subject, scope, at)
    }

    fn logout_noted_after<'a>(
        &'a self,
        issuer: &'a str,
        sid: Option<&'a str>,
        subject: &'a str,
        tenant: Option<&'a TenantId>,
        after: Timestamp,
    ) -> SidFuture<'a, bool> {
        SidStore::logout_noted_after(&self.0, issuer, sid, subject, tenant, after)
    }
}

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

#[tokio::test]
async fn a_failed_mapping_count_is_logged_and_counted_and_evicts_nothing() {
    let capture = TracingCapture::install();
    let recorder = Arc::new(RecordingMetrics::default());
    let user = user_record_at("u1", "t1", MockClock::reference_time());
    let identity = MockIdentityStore::new()
        .with_tenant(tenant_record_at("t1", MockClock::reference_time()))
        .with_user(user.clone());
    let registry = MemorySessionRegistry::new();
    let map = SidMap::new();
    let svc = AuthnService::builder(identity, MockFactorStore::new())
        .with_registry(registry.clone())
        .with_clock(MockClock::at_reference())
        .with_sid_map_capacity(1)
        .with_sid_store(Arc::new(Uncountable(map.clone())))
        .with_metrics(crate::metrics::MetricSinks::noop().with_session(recorder.clone()))
        .build();
    let req = svc.with_audit_context(crate::authn::RequestAudit::for_test(
        crate::authn::event::AuditContext::default(),
    ));
    for sid in ["sid-1", "sid-2", "sid-3"] {
        let session = test_session();
        let c = claims(sid);
        leave_finished(&svc, &session, "test", &c.subject, None, None).await;
        req.complete_oauth_login(&user, &c, &session)
            .await
            .expect("login");
    }

    assert_eq!(map.len(), 3, "a failed count evicted mappings");
    assert_eq!(recorder.count("sid_map_evicted"), 0);
    assert_eq!(
        registry.active_sessions(&user.id).await.unwrap().len(),
        3,
        "every session stays valid"
    );
    assert_eq!(
        recorder.count("sid_map_count_failed"),
        3,
        "each failed count is counted"
    );
    let warnings = capture
        .events()
        .into_iter()
        .filter(|event| {
            event.level == tracing::Level::WARN && event.message.contains("could not count")
        })
        .count();
    assert_eq!(warnings, 3, "each failed count is logged");
}
