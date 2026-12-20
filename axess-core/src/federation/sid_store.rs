//! [`SidStore`]: where the OIDC `sid` map lives, so back-channel logout can
//! work across instances.
//!
//! [`SidMap`] is the in-process implementation and stays the default: one
//! process, one map. A deployment with several instances behind a load
//! balancer needs the instance that receives the IdP's logout token to find
//! the session another instance established, and the in-process map cannot:
//! the token is answered `200` (the OIDC-conformant answer for a session the
//! endpoint does not know) and the session stays valid. The Valkey
//! implementation, `ValkeySidStore` (behind the `valkey` feature), keeps the
//! same records where every instance reads them.
//!
//! Wire it on both sides: `AuthnServiceBuilder::with_sid_store` for the
//! login path that writes, and `with_sid_store` on each logout handler for
//! the paths that read (pass
//! [`AuthnService::sid_store`](crate::authn::service::AuthnService::sid_store)).
//! A handler left with the `authn.sid_map()` its constructor took reads the
//! in-process map and nothing else.
//!
//! # What a shared store does not do
//!
//! The in-process map ages out and caps its entries from the login path
//! (`with_sid_map_capacity`, a 24 hour prune). A shared store ages its keys
//! out with a time to live instead, so [`mapping_count`](SidStore::mapping_count), the sweep and
//! the evictions answer empty: the capacity setting does not apply to it.
//!
//! # Owed ends
//!
//! A login that displaces another session's mapping owes that session an end,
//! which it does on a task of its own once the login stands. A process that
//! dies first takes the task with it. So the store records the displaced
//! session as owed in the same step that displaces it
//! ([`insert_displacing`](SidStore::insert_displacing)), and drops the record
//! once the end is done ([`settle_owed_end`](SidStore::settle_owed_end)) or
//! the mapping is put back ([`restore_if_vacant`](SidStore::restore_if_vacant)).
//! Every login reads the records older than a live login takes to settle
//! ([`owed_ends_before`](SidStore::owed_ends_before)) and ends those
//! sessions, so a store that outlives the process carries the end through a
//! crash and a restart. The in-process map keeps them as well, and loses
//! them with the process.
//!
//! # Errors
//!
//! Every method can fail with [`SidStoreError`] when the backing store does.
//! A login whose subject record or `sid` mapping cannot be written is
//! refused and its session ended, as a login the session registry cannot
//! register is: no session exists that a logout from the provider cannot
//! reach, and an outage of the store is an outage of federated sign-in. A
//! logout that cannot read answers a retryable `503`, so the IdP sends the
//! token again. The prune and the capacity eviction act on other logins'
//! records and stay best effort: a failure there leaves records that expire.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use axess_clock::Timestamp;

use super::sid_map::{DisplacedSid, RestoreOutcome, SidEntry, SidKey, SidMap};
use crate::authn::ids::{TenantId, UserId};
use crate::session::id::SessionKey;

/// A [`SidStore`] call in flight.
pub type SidFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, SidStoreError>> + Send + 'a>>;

/// The backing store of a [`SidStore`] failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("sid store: {0}")]
pub struct SidStoreError(pub String);

/// The `sid` map and subject registry, behind a trait so a deployment can
/// share them between instances. See the [module docs](self); the methods
/// mean what the same-named methods of [`SidMap`] mean.
///
/// A session is named by its [`SessionKey`], as the session store and the
/// session registry name it: no record a store keeps holds a value a cookie
/// could carry.
///
/// `scope` on a read is the tenant whose provider verified the logout
/// token: a mapping or session is returned only if it was recorded for that
/// tenant. `None` (a global provider) matches every mapping. A mapping
/// recorded for a global provider (`None`) is never matched by a tenant
/// scope.
pub trait SidStore: Send + Sync + 'static {
    /// Map `key` to `session`, returning the mapping it displaced. A
    /// displaced mapping of another session is recorded, in the same step, as
    /// owed an end since `inserted_at` (see the [module docs](self)).
    fn insert_displacing<'a>(
        &'a self,
        key: SidKey,
        subject: &'a str,
        tenant: Option<TenantId>,
        user: UserId,
        session: SessionKey,
        inserted_at: Timestamp,
    ) -> SidFuture<'a, Option<DisplacedSid>>;

    /// Put a displaced mapping back if its key is still vacant and its
    /// session is still in the subject registry, and answer which of the
    /// three [`RestoreOutcome`]s it found. A mapping put back is no longer
    /// owed an end, in the same step.
    fn restore_if_vacant(
        &self,
        key: SidKey,
        displaced: DisplacedSid,
    ) -> SidFuture<'_, RestoreOutcome>;

    /// Up to `max` sessions owed an end since before `cutoff`, oldest first,
    /// each as `(issuer, user, session)`: the issuer its mapping was under
    /// and the user to end it for. Nothing is removed.
    fn owed_ends_before(
        &self,
        cutoff: Timestamp,
        max: usize,
    ) -> SidFuture<'_, Vec<(String, UserId, SessionKey)>>;

    /// The end owed `session` is done: drop its record. Whether there was
    /// one.
    fn settle_owed_end<'a>(&'a self, session: &'a SessionKey) -> SidFuture<'a, bool>;

    /// The mapping for `key`, if it was recorded for `scope`.
    fn get<'a>(
        &'a self,
        key: &'a SidKey,
        scope: Option<&'a TenantId>,
    ) -> SidFuture<'a, Option<SidEntry>>;

    /// Remove the mapping for `key`, and its session from the subject
    /// registry, only if it still maps to `session`.
    fn remove_if_session<'a>(
        &'a self,
        key: &'a SidKey,
        session: &'a SessionKey,
    ) -> SidFuture<'a, Option<SidEntry>>;

    /// Record that `session` was established for `user`, who logged in under
    /// `issuer` as the IdP subject `subject`, in `tenant`.
    fn register_subject_session<'a>(
        &'a self,
        issuer: &'a str,
        subject: &'a str,
        tenant: Option<TenantId>,
        user: UserId,
        session: SessionKey,
    ) -> SidFuture<'a, ()>;

    /// Drop one session from the subject registry; whether it was there.
    fn forget_subject_session<'a>(
        &'a self,
        issuer: &'a str,
        user: &'a UserId,
        session: &'a SessionKey,
    ) -> SidFuture<'a, bool>;

    /// Every session of `subject` under `issuer` that was recorded for
    /// `scope`, each with its local user. Nothing is removed.
    fn subject_sessions<'a>(
        &'a self,
        issuer: &'a str,
        subject: &'a str,
        scope: Option<&'a TenantId>,
    ) -> SidFuture<'a, Vec<(UserId, SessionKey)>>;

    /// Up to `max` subject records to check for liveness.
    fn sweep_subject_candidates(
        &self,
        max: usize,
    ) -> SidFuture<'_, Vec<(String, UserId, SessionKey)>>;

    /// Remove every mapping of `session`, and its subject record; returns
    /// how many `sid` mappings went.
    fn remove_session<'a>(&'a self, session: &'a SessionKey) -> SidFuture<'a, usize>;

    /// Remove up to `max` mappings inserted before `cutoff`, oldest first.
    fn evict_inserted_before(
        &self,
        cutoff: Timestamp,
        max: usize,
    ) -> SidFuture<'_, Vec<(SidKey, SidEntry)>>;

    /// Remove up to `max` of the oldest mappings.
    fn evict_oldest(&self, max: usize) -> SidFuture<'_, Vec<(SidKey, SidEntry)>>;

    /// The number of mappings, for the capacity check. A store that ages its
    /// keys out by time answers `0`.
    fn mapping_count(&self) -> SidFuture<'_, usize>;
}

impl SidStore for SidMap {
    fn insert_displacing<'a>(
        &'a self,
        key: SidKey,
        subject: &'a str,
        tenant: Option<TenantId>,
        user: UserId,
        session: SessionKey,
        inserted_at: Timestamp,
    ) -> SidFuture<'a, Option<DisplacedSid>> {
        Box::pin(async move {
            Ok(SidMap::insert_owing(
                self,
                key,
                subject,
                tenant,
                user,
                session,
                inserted_at,
            ))
        })
    }

    fn restore_if_vacant(
        &self,
        key: SidKey,
        displaced: DisplacedSid,
    ) -> SidFuture<'_, RestoreOutcome> {
        Box::pin(async move { Ok(SidMap::restore_if_vacant(self, key, displaced)) })
    }

    fn owed_ends_before(
        &self,
        cutoff: Timestamp,
        max: usize,
    ) -> SidFuture<'_, Vec<(String, UserId, SessionKey)>> {
        Box::pin(async move { Ok(SidMap::owed_ends_before(self, cutoff, max)) })
    }

    fn settle_owed_end<'a>(&'a self, session: &'a SessionKey) -> SidFuture<'a, bool> {
        Box::pin(async move { Ok(SidMap::settle_owed_end(self, session)) })
    }

    fn get<'a>(
        &'a self,
        key: &'a SidKey,
        scope: Option<&'a TenantId>,
    ) -> SidFuture<'a, Option<SidEntry>> {
        Box::pin(async move { Ok(SidMap::get_in(self, key, scope)) })
    }

    fn remove_if_session<'a>(
        &'a self,
        key: &'a SidKey,
        session: &'a SessionKey,
    ) -> SidFuture<'a, Option<SidEntry>> {
        Box::pin(async move { Ok(SidMap::remove_if(self, key, |entry| entry.1 == *session)) })
    }

    fn register_subject_session<'a>(
        &'a self,
        issuer: &'a str,
        subject: &'a str,
        tenant: Option<TenantId>,
        user: UserId,
        session: SessionKey,
    ) -> SidFuture<'a, ()> {
        Box::pin(async move {
            SidMap::register_subject_session(self, issuer, subject, tenant, user, session);
            Ok(())
        })
    }

    fn forget_subject_session<'a>(
        &'a self,
        issuer: &'a str,
        user: &'a UserId,
        session: &'a SessionKey,
    ) -> SidFuture<'a, bool> {
        Box::pin(async move { Ok(SidMap::forget_subject_session(self, issuer, user, session)) })
    }

    fn subject_sessions<'a>(
        &'a self,
        issuer: &'a str,
        subject: &'a str,
        scope: Option<&'a TenantId>,
    ) -> SidFuture<'a, Vec<(UserId, SessionKey)>> {
        Box::pin(async move { Ok(SidMap::subject_sessions_in(self, issuer, subject, scope)) })
    }

    fn sweep_subject_candidates(
        &self,
        max: usize,
    ) -> SidFuture<'_, Vec<(String, UserId, SessionKey)>> {
        Box::pin(async move { Ok(SidMap::sweep_subject_candidates(self, max)) })
    }

    fn remove_session<'a>(&'a self, session: &'a SessionKey) -> SidFuture<'a, usize> {
        Box::pin(async move { Ok(SidMap::remove_session(self, session)) })
    }

    fn evict_inserted_before(
        &self,
        cutoff: Timestamp,
        max: usize,
    ) -> SidFuture<'_, Vec<(SidKey, SidEntry)>> {
        Box::pin(async move { Ok(SidMap::evict_inserted_before(self, cutoff, max)) })
    }

    fn evict_oldest(&self, max: usize) -> SidFuture<'_, Vec<(SidKey, SidEntry)>> {
        Box::pin(async move { Ok(SidMap::evict_oldest(self, max)) })
    }

    fn mapping_count(&self) -> SidFuture<'_, usize> {
        Box::pin(async move { Ok(SidMap::len(self)) })
    }
}

impl From<SidMap> for Arc<dyn SidStore> {
    fn from(map: SidMap) -> Self {
        Arc::new(map)
    }
}
