// A `SidStore` implements `look_up`, `note_logout` and `logout_noted_after`
// itself. This one wraps another store and passes on every method but those:
// were they provided, it would answer for the store it wraps with what that
// store never said, so the compiler must refuse it.
use axess_core::Timestamp;
use axess_core::authn::ids::{TenantId, UserId};
use axess_core::federation::sid_map::{
    DisplacedSid, RestoreOutcome, SidEntry, SidKey, SubjectSession,
};
use axess_core::federation::sid_store::{SidFuture, SidStore};
use axess_core::session::id::SessionKey;

struct Wrapped<S>(S);

impl<S: SidStore> SidStore for Wrapped<S> {
    fn insert_displacing<'a>(
        &'a self,
        key: SidKey,
        subject: &'a str,
        tenant: Option<TenantId>,
        user: UserId,
        session: SessionKey,
        inserted_at: Timestamp,
    ) -> SidFuture<'a, Option<DisplacedSid>> {
        self.0
            .insert_displacing(key, subject, tenant, user, session, inserted_at)
    }
    fn restore_if_vacant(
        &self,
        key: SidKey,
        displaced: DisplacedSid,
    ) -> SidFuture<'_, RestoreOutcome> {
        self.0.restore_if_vacant(key, displaced)
    }
    fn owed_ends_before(
        &self,
        cutoff: Timestamp,
        max: usize,
    ) -> SidFuture<'_, Vec<(String, UserId, SessionKey)>> {
        self.0.owed_ends_before(cutoff, max)
    }
    fn settle_owed_end<'a>(&'a self, session: &'a SessionKey) -> SidFuture<'a, bool> {
        self.0.settle_owed_end(session)
    }
    fn get<'a>(
        &'a self,
        key: &'a SidKey,
        scope: Option<&'a TenantId>,
    ) -> SidFuture<'a, Option<SidEntry>> {
        self.0.get(key, scope)
    }
    fn remove_if_session<'a>(
        &'a self,
        key: &'a SidKey,
        session: &'a SessionKey,
    ) -> SidFuture<'a, Option<SidEntry>> {
        self.0.remove_if_session(key, session)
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
        self.0
            .register_subject_session(issuer, subject, sid, tenant, user, session)
    }
    fn forget_subject_session<'a>(
        &'a self,
        issuer: &'a str,
        user: &'a UserId,
        session: &'a SessionKey,
    ) -> SidFuture<'a, bool> {
        self.0.forget_subject_session(issuer, user, session)
    }
    fn subject_sessions<'a>(
        &'a self,
        issuer: &'a str,
        subject: &'a str,
        scope: Option<&'a TenantId>,
    ) -> SidFuture<'a, Vec<SubjectSession>> {
        self.0.subject_sessions(issuer, subject, scope)
    }
    fn sweep_subject_candidates(
        &self,
        max: usize,
    ) -> SidFuture<'_, Vec<(String, UserId, SessionKey)>> {
        self.0.sweep_subject_candidates(max)
    }
    fn remove_session<'a>(&'a self, session: &'a SessionKey) -> SidFuture<'a, usize> {
        self.0.remove_session(session)
    }
    fn mappings_before(
        &self,
        cutoff: Timestamp,
        max: usize,
    ) -> SidFuture<'_, Vec<(SidKey, SidEntry)>> {
        self.0.mappings_before(cutoff, max)
    }
    fn renew_mapping<'a>(
        &'a self,
        key: &'a SidKey,
        session: &'a SessionKey,
        at: Timestamp,
    ) -> SidFuture<'a, bool> {
        self.0.renew_mapping(key, session, at)
    }
    fn evict_oldest(&self, max: usize) -> SidFuture<'_, Vec<(SidKey, SidEntry)>> {
        self.0.evict_oldest(max)
    }
    fn mapping_count(&self) -> SidFuture<'_, usize> {
        self.0.mapping_count()
    }
}

fn main() {}
