//! A sid store that cannot take the note of a logout: the token is answered
//! retryable, and its resend ends nothing the first did not name.

use super::shared_tests::{ISS, handler, login, post, token};
use super::*;
use crate::federation::sid_map::{DisplacedSid, RestoreOutcome, SidLookup, SubjectSession};
use crate::federation::sid_store::{SidFuture, SidStoreError};
use crate::session::id::{SessionId, SessionKey};
use crate::session::store::{MemorySessionRegistry, SessionRegistry};
use crate::testing::mock_random::MockRng;
use std::sync::atomic::{AtomicBool, Ordering};

/// An in-process map whose first note fails.
struct NoteFailsOnce {
    inner: SidMap,
    failed: AtomicBool,
}

impl SidStore for NoteFailsOnce {
    fn insert_displacing<'a>(
        &'a self,
        key: SidKey,
        subject: &'a str,
        tenant: Option<TenantId>,
        user: UserId,
        session: SessionKey,
        inserted_at: axess_clock::Timestamp,
    ) -> SidFuture<'a, Option<DisplacedSid>> {
        SidStore::insert_displacing(
            &self.inner,
            key,
            subject,
            tenant,
            user,
            session,
            inserted_at,
        )
    }

    fn restore_if_vacant(
        &self,
        key: SidKey,
        displaced: DisplacedSid,
    ) -> SidFuture<'_, RestoreOutcome> {
        SidStore::restore_if_vacant(&self.inner, key, displaced)
    }

    fn owed_ends_before(
        &self,
        cutoff: axess_clock::Timestamp,
        max: usize,
    ) -> SidFuture<'_, Vec<(String, UserId, SessionKey)>> {
        SidStore::owed_ends_before(&self.inner, cutoff, max)
    }

    fn settle_owed_end<'a>(&'a self, session: &'a SessionKey) -> SidFuture<'a, bool> {
        SidStore::settle_owed_end(&self.inner, session)
    }

    fn get<'a>(
        &'a self,
        key: &'a SidKey,
        scope: Option<&'a TenantId>,
    ) -> SidFuture<'a, Option<SidEntry>> {
        SidStore::get(&self.inner, key, scope)
    }

    fn remove_if_session<'a>(
        &'a self,
        key: &'a SidKey,
        session: &'a SessionKey,
    ) -> SidFuture<'a, Option<SidEntry>> {
        SidStore::remove_if_session(&self.inner, key, session)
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
        SidStore::register_subject_session(&self.inner, issuer, subject, sid, tenant, user, session)
    }

    fn forget_subject_session<'a>(
        &'a self,
        issuer: &'a str,
        user: &'a UserId,
        session: &'a SessionKey,
    ) -> SidFuture<'a, bool> {
        SidStore::forget_subject_session(&self.inner, issuer, user, session)
    }

    fn subject_sessions<'a>(
        &'a self,
        issuer: &'a str,
        subject: &'a str,
        scope: Option<&'a TenantId>,
    ) -> SidFuture<'a, Vec<SubjectSession>> {
        SidStore::subject_sessions(&self.inner, issuer, subject, scope)
    }

    fn sweep_subject_candidates(
        &self,
        max: usize,
    ) -> SidFuture<'_, Vec<(String, UserId, SessionKey)>> {
        SidStore::sweep_subject_candidates(&self.inner, max)
    }

    fn remove_session<'a>(&'a self, session: &'a SessionKey) -> SidFuture<'a, usize> {
        SidStore::remove_session(&self.inner, session)
    }

    fn mappings_before(
        &self,
        cutoff: axess_clock::Timestamp,
        max: usize,
    ) -> SidFuture<'_, Vec<(SidKey, SidEntry)>> {
        SidStore::mappings_before(&self.inner, cutoff, max)
    }

    fn renew_mapping<'a>(
        &'a self,
        key: &'a SidKey,
        session: &'a SessionKey,
        at: axess_clock::Timestamp,
    ) -> SidFuture<'a, bool> {
        SidStore::renew_mapping(&self.inner, key, session, at)
    }

    fn evict_oldest(&self, max: usize) -> SidFuture<'_, Vec<(SidKey, SidEntry)>> {
        SidStore::evict_oldest(&self.inner, max)
    }

    fn mapping_count(&self) -> SidFuture<'_, usize> {
        SidStore::mapping_count(&self.inner)
    }

    fn look_up<'a>(
        &'a self,
        key: &'a SidKey,
        scope: Option<&'a TenantId>,
    ) -> SidFuture<'a, SidLookup> {
        SidStore::look_up(&self.inner, key, scope)
    }

    fn note_logout<'a>(
        &'a self,
        issuer: &'a str,
        sid: Option<&'a str>,
        subject: Option<&'a str>,
        scope: Option<&'a TenantId>,
        at: axess_clock::Timestamp,
    ) -> SidFuture<'a, ()> {
        if !self.failed.swap(true, Ordering::SeqCst) {
            return Box::pin(async { Err(SidStoreError("down".into())) });
        }
        SidStore::note_logout(&self.inner, issuer, sid, subject, scope, at)
    }

    fn logout_noted_after<'a>(
        &'a self,
        issuer: &'a str,
        sid: Option<&'a str>,
        subject: &'a str,
        tenant: Option<&'a TenantId>,
        after: axess_clock::Timestamp,
    ) -> SidFuture<'a, bool> {
        SidStore::logout_noted_after(&self.inner, issuer, sid, subject, tenant, after)
    }
}

/// The token is noted for logins under way beside ending its session. A
/// store that cannot take the note answers a retryable 503 with the session
/// ended; the resend is still about that session alone.
#[tokio::test]
async fn a_resend_after_a_failed_note_ends_no_other_session() {
    let registry = MemorySessionRegistry::new();
    let store = Arc::new(NoteFailsOnce {
        inner: SidMap::new(),
        failed: AtomicBool::new(false),
    });
    let shared: Arc<dyn SidStore> = store;
    let (user, x) = login(&registry, &shared, "sid-x").await;
    let y = SessionKey::of(&SessionId::new(&MockRng::new(32)));
    registry
        .register(&user, &y, crate::Admission::immediate())
        .await
        .unwrap();
    shared
        .register_subject_session(ISS, "idp-sub", None, None, user, y)
        .await
        .unwrap();

    let h = handler(&registry, shared);
    let t = token(serde_json::json!({ "sub": "idp-sub", "sid": "sid-x", "jti": "j1" }));
    assert_eq!(
        post(&h, t.clone()).await,
        Err(StatusCode::SERVICE_UNAVAILABLE)
    );
    assert!(!registry.is_valid(&user, &x).await.unwrap(), "X ended");
    assert_eq!(post(&h, t).await, Ok(StatusCode::OK));
    assert!(registry.is_valid(&user, &y).await.unwrap(), "Y survives");
}
