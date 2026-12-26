//! Step 3 of the OAuth/OIDC login ceremony: `complete_oauth_login`.
//!
//! Verifies the claim-binding lock minted by `finish_oauth_login`,
//! enforces the expected-tenant rail, flips the session to
//! Authenticated, registers it in the session registry, and installs
//! the OIDC `sid` → local-session mapping for back-channel logout.

use crate::authn::service::pending_entries::PendingEntries;
use crate::authn::service::{AuthnService, RequestAuthnService};
use crate::authn::{
    error::AuthnError,
    event::{AuthEventBuilder, AuthEventType, AuthFailureReason},
    factor::{FactorKind, FederatedProvider},
    store::{FactorStore, IdentityStore},
};
use crate::session::extractor::AuthSession;

pub(super) mod claim_lock;
mod concurrent;
mod logged_out;
mod pending_ends;
mod refusal;
mod register;

use claim_lock::Finished;
use logged_out::{MAX_OIDC_SID_BYTES, recorded_sid};
use pending_ends::Displaced;
use refusal::{Refusal, enforce_oauth_ceremony_tenant};

#[cfg(test)]
mod audit_failure;
#[cfg(test)]
mod cancellation;
#[cfg(test)]
mod concurrency;
#[cfg(test)]
mod count_failure;
#[cfg(test)]
mod crash_recovery;
#[cfg(test)]
mod displaced_restore;
#[cfg(test)]
mod issuer_choice;
#[cfg(test)]
mod login_tenant;
#[cfg(test)]
mod owed_drain;
#[cfg(test)]
mod panicked_calls;
#[cfg(test)]
mod session_limit_tests;
#[cfg(test)]
mod sid_map_upkeep;
#[cfg(test)]
mod subject_registry;
#[cfg(test)]
mod unrecorded;
#[cfg(test)]
mod waiting;

/// Keep which tenant's provider this session logged in through, for the
/// by-session helpers; the ceremony's own tenant binding is gone. The record
/// is set whether or not it fits: custom data over the cap is cleared at the
/// write, and this record stays.
async fn record_login_tenant(
    session: &AuthSession,
    claims: &axess_factors::oauth::OAuthClaims,
    tenant: &crate::authn::ids::TenantId,
) {
    let record = crate::session::data::login_tenant_record(claims.provider.as_ref(), tenant);
    session.set_login_tenant(record).await;
}

/// The issuer a login's `sid` mapping and subject record are kept under: the
/// one a logout token for them is matched to its provider by.
///
/// That is the issuer of the provider that handled the callback: the provider
/// of the name may have been replaced or removed since. Without one it is the
/// `iss` of the ID token, and without that the provider's name.
fn login_issuer(claims: &axess_factors::oauth::OAuthClaims, finished: &Finished) -> String {
    let vouched = || claims.additional_claims.get("iss")?.as_str();
    let issuer = finished.issuer.as_deref().or_else(vouched);
    issuer.unwrap_or(&claims.provider).to_owned()
}

impl<I, F> AuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// Maintain the `(issuer, oidc_sid)` → local-session
    /// mapping that powers OIDC back-channel logout by `sid`.
    ///
    /// **Skipped entirely** when no session registry is configured (nothing
    /// could be ended, and the entries would never be forgotten). The `sid`
    /// mapping alone is skipped when `claims.oidc_sid` is missing (non-OIDC
    /// OAuth flow) or exceeds the length cap (compromised IdP
    /// returning an inflated `sid` claim; without the cap each OAuth
    /// login would amortize that length into permanent map memory).
    /// The subject registry is filled in either case, so back-channel logout
    /// by `sub` still works.
    ///
    /// Returns what the pruning and the swap took out of the map, as
    /// [`PendingEnds`](pending_ends::PendingEnds): the caller settles it once
    /// the audit row is written (`commit` when the login stands, `refuse`
    /// when it does not, which puts the displaced mapping back), and a caller
    /// that is dropped first still gets the sessions ended.
    ///
    /// Strategy when an entry would be inserted:
    /// 1. **Prune**: [`prune_aged_mappings`](Self::prune_aged_mappings) sets
    ///    apart the mappings whose session has ended: they count no more.
    /// 2. **Capacity evict**: if at/over `self.inner.sid_map_capacity`
    ///    (default `DEFAULT_SID_MAP_CAPACITY = 10 000`; override via
    ///    [`AuthnServiceBuilder::with_sid_map_capacity`]) after the prune,
    ///    drop the `EVICT_BATCH` oldest mappings from the same queue. Only
    ///    the mapping goes: the user's session stays valid, and a logout
    ///    from the IdP for that `sid` finds nothing under its key. The
    ///    subject registry entry goes only if the session is already gone,
    ///    so a logout token that carries a `sub` as well still ends it.
    /// 3. **Atomic swap**: the insert returns any displaced mapping under
    ///    the same lock. The displaced session is returned to be ended.
    ///    Doing the swap atomically (not
    ///    `remove()` then `insert()`) closes the window where a
    ///    concurrent OAuth completion for the same
    ///    `(issuer, oidc_sid)` could be silently overwritten.
    async fn maintain_oidc_sid_map(
        &self,
        user: &crate::authn::types::User,
        claims: &axess_factors::oauth::OAuthClaims,
        sid: &crate::session::id::SessionKey,
        now: axess_clock::Timestamp,
        tenant_provider: bool,
        issuer: &str,
    ) -> Result<pending_ends::PendingEnds, pending_ends::Unrecorded> {
        use crate::federation::sid_map::SidKey;

        // Holds what the steps below owe an end to from the moment they
        // take it out of the map, so that dropping this future at any
        // await loses none of it.
        let store = self.inner.sid_store();
        // A tenant provider's login is the tenant's; a global provider's is `None`.
        let tenant = tenant_provider.then_some(user.tenant_id);
        let mut pending = self.pending_ends(&store);

        // Without a session registry no session is registered anywhere a
        // logout could end it, so a mapping or a subject entry would only
        // accumulate: neither is recorded.
        if self.inner.registry.is_none() {
            return Ok(pending);
        }

        // Capacity cap is per-service configurable via
        // `AuthnServiceBuilder::with_sid_map_capacity` (default
        // `DEFAULT_SID_MAP_CAPACITY = 10_000`). High-throughput OAuth
        // deployments raise it so legitimate concurrent OIDC sessions
        // do not trip the batch-eviction path and lose back-channel
        // logout precision on the evicted mappings.
        let max_sid_map_entries = self.inner.sid_map_capacity;

        // Every login enters the subject registry, with or without a `sid`,
        // so a logout by `sub` alone can always find the session. A login
        // whose record is not written is refused: no logout could reach it.
        if let Err(e) = store
            .register_subject_session(
                issuer,
                &claims.subject,
                recorded_sid(claims),
                tenant,
                user.id,
                *sid,
            )
            .await
        {
            tracing::error!(
                error = %e,
                "sid store: the login's subject record was not written; refusing the login"
            );
            return Err(pending_ends::Unrecorded(Box::new(pending)));
        }
        self.sweep_subject_registry().await;
        pending.take_over_left_behind(now).await;

        let Some(oidc_sid) = claims.oidc_sid.as_ref().filter(|s| {
            if s.len() > MAX_OIDC_SID_BYTES {
                tracing::warn!(
                    provider = %super::super::logged_provider_name(&claims.provider),
                    oidc_sid_len = s.len(),
                    "oidc_sid exceeds {MAX_OIDC_SID_BYTES} bytes; skipping sid_map entry \
                     (back-channel logout by `sid` will not work for this session; `sub` still works)"
                );
                false
            } else {
                true
            }
        }) else {
            return Ok(pending);
        };

        let key: SidKey = (issuer.to_owned(), oidc_sid.clone());

        self.prune_aged_mappings(&store, now, &mut pending).await;
        self.evict_for_capacity(&store, max_sid_map_entries).await;

        // Atomic swap with displaced-mapping invalidation. A login whose
        // mapping is not written is refused, with what the prune took.
        let displaced = match store
            .insert_displacing(key.clone(), &claims.subject, tenant, user.id, *sid, now)
            .await
        {
            Ok(displaced) => displaced,
            Err(e) => {
                tracing::error!(
                    error = %e,
                    "sid store: the login's `sid` mapping was not written; refusing the login"
                );
                return Err(pending_ends::Unrecorded(Box::new(pending)));
            }
        };
        if let Some(displaced) = displaced {
            tracing::warn!(
                iss = %crate::authn::service::log_text::logged_request_text(issuer),
                oidc_sid = %crate::authn::service::log_text::logged_request_text(oidc_sid),
                old_user = %displaced.user,
                "SidMap atomic swap displaced existing mapping; invalidating old session"
            );
            pending.displace(key, displaced);
        }
        Ok(pending)
    }

    /// Set the mappings older than `CHECKED_EVERY` whose session has ended
    /// apart from those of live sessions, and owe their sessions an end, in
    /// case the session registry lost one that lives. They stay on record as
    /// long as a session may live
    /// ([`DEFAULT_SID_TTL`](crate::federation::sid_map::DEFAULT_SID_TTL)): a
    /// late logout token for the `sid` is not one about the subject. A mapping whose session the registry holds, under this key
    /// or the one it rotated to, is stamped with `now` and stays: a session
    /// lives as long as it is used, up to its age cap, and a logout for its
    /// `sid` must find it until then. So does one the registry could not
    /// answer for.
    ///
    /// At most `BATCH` per call, so one login never waits on an unbounded run
    /// of registry calls; a backlog drains over the logins that follow. The
    /// mappings come off the front of a time-ordered set, so the cost is the
    /// number checked, not the size of the map.
    async fn prune_aged_mappings(
        &self,
        store: &std::sync::Arc<dyn crate::federation::sid_store::SidStore>,
        now: axess_clock::Timestamp,
        pending: &mut pending_ends::PendingEnds,
    ) {
        const CHECKED_EVERY: axess_clock::SignedDuration = axess_clock::SignedDuration::hours(24);
        const BATCH: usize = 128;
        let Some(registry) = &self.inner.registry else {
            return;
        };
        // A reading within the period of the earliest one has no mapping
        // older than it.
        let cutoff = now
            .checked_sub(CHECKED_EVERY)
            .unwrap_or(axess_clock::Timestamp::MIN);
        let aged = match store.mappings_before(cutoff, BATCH).await {
            Ok(aged) => aged,
            Err(e) => {
                tracing::warn!(error = %e, "sid store: the aged mappings were not read");
                return;
            }
        };
        let answers = concurrent::bounded(aged, |(_, (user, session, _))| {
            let registry = std::sync::Arc::clone(registry);
            async move { registry.current_key(&user, &session).await }
        })
        .await;
        for ((key, (user, session, _)), current) in answers {
            let kept = if matches!(current, Some(Ok(None))) {
                pending.age_out((key.0.clone(), user, session));
                store
                    .forget_subject_session(&key.0, &user, &session)
                    .await
                    .map(|_| ())
            } else {
                store.renew_mapping(&key, &session, now).await.map(|_| ())
            };
            if let Err(e) = kept {
                tracing::warn!(error = %e, "sid store: an aged mapping was not settled");
            }
        }
    }

    /// A holder of what one login owes, on `store`, counted by the service.
    fn pending_ends(
        &self,
        store: &std::sync::Arc<dyn crate::federation::sid_store::SidStore>,
    ) -> pending_ends::PendingEnds {
        pending_ends::PendingEnds::new(
            self.inner.registry.clone(),
            std::sync::Arc::clone(store),
            self.inner.owed_ends.clone(),
        )
    }

    /// Capacity-based batch eviction, when the store is at `max_entries`.
    /// Drops the mapping only; the user's session is still valid. The subject
    /// registry keeps a live session reachable by `sub`; only a session the
    /// registry holds under no key is forgotten there, never one it could
    /// not answer for. The questions of the batch run concurrently.
    ///
    /// A store that cannot count its mappings is logged and counted
    /// ([`sid_map_count_failed`](crate::metrics::SessionMetrics::sid_map_count_failed)),
    /// and nothing is evicted: an eviction on a transient error would drop
    /// the `sid` reach of a batch of live sessions, and a store that cannot
    /// count most likely cannot write the mapping that follows either, which
    /// refuses the login.
    async fn evict_for_capacity(
        &self,
        store: &std::sync::Arc<dyn crate::federation::sid_store::SidStore>,
        max_entries: usize,
    ) {
        const EVICT_BATCH: usize = 128;
        let count = match store.mapping_count().await {
            Ok(count) => count,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "sid store: could not count the mappings; the capacity eviction is skipped"
                );
                self.inner.metrics.session.sid_map_count_failed();
                return;
            }
        };
        if count < max_entries {
            return;
        }
        let evicted = store.evict_oldest(EVICT_BATCH).await.unwrap_or_else(|e| {
            tracing::warn!(error = %e, "sid store: the capacity eviction failed");
            Vec::new()
        });
        self.inner
            .metrics
            .session
            .sid_map_evicted(evicted.len() as u64);
        for (evict_key, (evict_user, _, _)) in &evicted {
            tracing::warn!(
                evicted_iss = %crate::authn::service::log_text::logged_request_text(&evict_key.0),
                evicted_oidc_sid = %crate::authn::service::log_text::logged_request_text(&evict_key.1),
                user_id = %evict_user,
                "sid_map capacity reached; dropped oldest mapping (its session stays valid \
                 and a logout by `sub` still reaches it)"
            );
        }
        let candidates = evicted
            .into_iter()
            .map(|(key, (user, session, _))| (key.0, user, session))
            .collect();
        self.forget_gone_subject_sessions(candidates).await;
    }

    /// Ask the registry, concurrently, which key each `(issuer, user,
    /// session)` is under now, and forget in the subject registry those it
    /// holds under no key. The record holds the key the login registered: a
    /// session that rotated since lives under another key, which the
    /// registry answers, and stays. A session the registry could not answer
    /// for stays too, and so does one whose question panicked.
    async fn forget_gone_subject_sessions(&self, candidates: Vec<RegisteredSession>) {
        let Some(reg) = &self.inner.registry else {
            return;
        };
        let answers = concurrent::bounded(candidates, |(_, user, session)| {
            let reg = std::sync::Arc::clone(reg);
            async move { reg.current_key(&user, &session).await }
        })
        .await;
        for ((issuer, user, session), current) in answers {
            if matches!(current, Some(Ok(None)))
                && let Err(e) = self
                    .inner
                    .sid_store()
                    .forget_subject_session(&issuer, &user, &session)
                    .await
            {
                tracing::warn!(error = %e, "sid store: a gone session was not forgotten");
            }
        }
    }

    /// Check a bounded batch of the subject registry against the session
    /// registry and forget the sessions that are gone, so sessions that ended
    /// by expiry or logout do not accumulate. Live sessions stay, whatever
    /// key they rotated to, and so do sessions the registry could not answer
    /// for. Without a registry nothing can be judged and nothing is
    /// forgotten.
    async fn sweep_subject_registry(&self) {
        const SWEEP_BATCH: usize = 64;
        if self.inner.registry.is_none() {
            return;
        }
        let candidates = self
            .inner
            .sid_store()
            .sweep_subject_candidates(SWEEP_BATCH)
            .await
            .unwrap_or_default();
        self.forget_gone_subject_sessions(candidates).await;
    }
}

/// `(issuer, local user, session)`: one entry of the subject registry.
type RegisteredSession = (
    String,
    crate::authn::ids::UserId,
    crate::session::id::SessionKey,
);

impl<I, F> RequestAuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// Complete an OAuth login by linking claims to a local user and
    /// establishing an authenticated session.
    ///
    /// OAuth uses a three-step flow (unlike the two-step core and FIDO2 flows):
    /// 1. `begin_oauth_login`: redirect the user to the IdP
    /// 2. `finish_oauth_login`: handle the callback, get `OAuthClaims`
    /// 3. `complete_oauth_login`: the application resolves the local `User`
    ///    from the claims (find or create), then calls this to establish the
    ///    session. This step is separate because user resolution is
    ///    application-specific logic that the library cannot perform.
    ///
    /// # Errors
    ///
    /// [`AuthnError::NoFlow`] when the claims are not the ones the callback
    /// on this session brought, when the login could not be recorded for a
    /// logout from the provider, when such a logout has arrived since the
    /// callback, when the registry cannot register the session or, under a
    /// session limit, list the user's, and when the callback is more than 59 minutes ago: a logout
    /// since is on record for an hour, less a minute for the difference of two
    /// clocks. Send the user to the provider again.
    ///
    /// [`AuthnError::ExternalService`] when the session store did not answer as
    /// the login was claimed. The session is not cleared, and what the callback
    /// left in it is taken by then: send the user to the provider again.
    ///
    /// Every refusal leaves one failed row that says why. It names the person
    /// `user` is, but for a refusal by their tenant (its status, or its policy
    /// for addresses). A store that failed to answer about the tenant is an
    /// error and leaves none. A row that cannot be written is the answer in
    /// place of the refusal.
    ///
    /// A handler that drops this future, by a timeout of its own, signs
    /// nobody in: until the login's audit row is written, the response leaves
    /// a guest.
    #[tracing::instrument(skip(self, user, claims, session))]
    pub async fn complete_oauth_login(
        &self,
        user: &crate::authn::types::User,
        claims: &axess_factors::oauth::OAuthClaims,
        session: &AuthSession,
    ) -> Result<(), AuthnError<I::Error>> {
        session.require_checked().await?;
        let presented = session.session_key().await;
        // What the callback left, verified before anything of the session
        // changes, so a caller that bypassed the callback completes nothing.
        let (refusal, kind) = match self.take_finished_login(user, claims, session).await {
            Ok(finished) => {
                let kind = finished.kind.clone();
                let mut owed = None;
                let done = self.complete_finished(user, claims, finished, session, &mut owed);
                let done = done.await;
                if let Some(mut owed) = owed {
                    owed.settle();
                }
                match done {
                    Ok(()) => return Ok(()),
                    Err(refusal) => (refusal, kind),
                }
            }
            Err(refused) => (
                Refusal::because("claims_mismatch", refused),
                FederatedProvider::Custom(claims.provider.as_ref().into()),
            ),
        };
        Err(self.record_refusal(refusal, user, kind, presented).await)
    }

    /// [`complete_oauth_login`](Self::complete_oauth_login) of the login the
    /// callback `finished`, whose refusal the caller records; the caller
    /// settles `owed` too, which ends what the login registered and changed
    /// should it go away.
    async fn complete_finished(
        &self,
        user: &crate::authn::types::User,
        claims: &axess_factors::oauth::OAuthClaims,
        finished: Finished,
        session: &AuthSession,
        owed: &mut Option<Box<PendingEntries>>,
    ) -> Result<(), Refusal<I::Error>> {
        self.refuse_outwaited(claims, &finished)
            .map_err(|refused| Refusal::because(AuthFailureReason::CeremonyExpired, refused))?;
        // The kind of the ceremony's provider, which the session's assurance
        // and the audit row record: the one the callback read with the
        // provider.
        let (binding, kind) = (finished.binding, finished.kind.clone());
        let provider_tenant = binding.filter(|b| b.provider_from_tenant).map(|b| b.tenant);
        let tenant_provider = provider_tenant.is_some();
        let issuer = login_issuer(claims, &finished);
        enforce_oauth_ceremony_tenant(user, claims, binding)?;

        self.require_tenant_admits(user, claims).await?;
        self.claim_login(session, &user.id)
            .await
            .map_err(|refused| Refusal::because("session_not_claimed", refused))?;
        let now = self.inner.clock.now();
        session
            .set_authenticated_keeping(
                user.id,
                user.tenant_id,
                now,
                Some(crate::authn::assurance::FactorAssurance::for_kind(
                    crate::authn::factor::FactorKind::Federated(kind.clone()),
                    now,
                )),
                &self.inner.preserved_custom_keys,
            )
            .await;
        if let Some(tenant) = provider_tenant {
            record_login_tenant(session, claims, &tenant).await;
        }
        // The registry, the sid store and the audit row name the session by
        // its key.
        let key = session.session_key().await;
        *owed = self.owe_login(session, &user.id).await;

        // Post-flip session-binding work: register-or-clear MUST come
        // first because the session is already Authenticated. A later
        // refusal (the sid store's records, the audit row) ends the
        // registered session and clears it, so no refused login leaves an
        // Authenticated session behind.
        self.register_oauth_session_or_clear(user, claims, session, &key)
            .await?;

        // reset_failed_attempts must NOT propagate as Err(Store).
        // The session is already authenticated and registered; failing
        // the request now would leave behind a tracked authenticated
        // session with no way to deliver the response cookie.
        // Log + continue.
        if let Err(e) = self.inner.identity.reset_failed_attempts(&user.id).await {
            tracing::warn!(
                user_id = %user.id,
                error = %e,
                "failed to reset failed-attempt counter post-OAuth; \
                 proceeding (counter will reset on next successful login)"
            );
        }

        // Maintain the (issuer, oidc_sid) → local
        // session mapping that powers OIDC back-channel logout by
        // `sid`. Self-contained; see helper for the prune /
        // capacity-evict / atomic-swap-with-displaced-invalidation
        // sequence.
        let since = pending_ends::LogoutSince {
            subject: claims.subject.clone(),
            tenant: provider_tenant,
            callback: finished.at,
        };
        let pending = match self
            .maintain_oidc_sid_map(user, claims, &key, now, tenant_provider, &issuer)
            .await
        {
            Ok(pending) => pending.asking(since),
            Err(pending_ends::Unrecorded(pending)) => {
                self.unwind_refused_login(
                    user,
                    session,
                    (&issuer, &key),
                    pending.asking(since),
                    Displaced::Restored,
                )
                .await;
                return Err(Refusal::because(
                    "sid_store_unavailable",
                    AuthnError::NoFlow,
                ));
            }
        };

        let logged_out = self
            .logged_out_since_callback(claims, provider_tenant.as_ref(), &finished, &issuer)
            .await;
        if let Some(displaced) = logged_out {
            let reason = match displaced {
                Displaced::Ended => "logged_out_since_callback",
                Displaced::Restored => "sid_store_unavailable",
            };
            self.unwind_refused_login(user, session, (&issuer, &key), pending, displaced)
                .await;
            return Err(Refusal::because(reason, AuthnError::NoFlow));
        }

        session.sign_in_recording(key).await;
        let emitted = self
            .emit_audit_at(
                AuthEventBuilder::success(AuthEventType::Authenticated)
                    .attributed_to(&user.id, &user.tenant_id)
                    .with_factor(FactorKind::Federated(kind))
                    .with_session(key),
                now,
            )
            .await;
        if let Err(e) = emitted {
            self.unwind_refused_login(user, session, (&issuer, &key), pending, Displaced::Restored)
                .await;
            return Err(e.into());
        }
        // Past its last refusal, the login is held to the session limit where
        // no layer does so at the finish, the sessions it ends below left out
        // of the count; one that has lost to newer logins is refused like one
        // the registry did not take.
        let leaving = pending.sessions_of(&user.id);
        if !self
            .stands_under_limit(&key, session, &leaving, owed.as_deref_mut())
            .await
        {
            self.unwind_refused_login(user, session, (&issuer, &key), pending, Displaced::Restored)
                .await;
            return Err(Refusal::because(
                AuthFailureReason::SessionNotRegistered,
                AuthnError::NoFlow,
            ));
        }

        // The login stands, so the sessions it displaced or aged out of the
        // map end now; a refused login would have ended nobody's.
        session.sign_in_recorded(key).await;
        pending.commit_with(session).await;
        self.note_last_login(&user.id).await;

        Ok(())
    }

    /// Refuse a login the user's tenant does not admit, after the row its
    /// admission wrote.
    async fn require_tenant_admits(
        &self,
        user: &crate::authn::types::User,
        claims: &axess_factors::oauth::OAuthClaims,
    ) -> Result<(), Refusal<I::Error>> {
        // The tenant's own gates, as `begin_login` runs them: its status and
        // its IP policy. Without them a user of a suspended tenant would
        // still log in through an IdP.
        if let std::ops::ControlFlow::Break(_) = self
            .admit_tenant_by_id(&user.identifier, &user.tenant_id)
            .await?
        {
            tracing::warn!(
                user_id = %user.id,
                tenant_id = %user.tenant_id,
                provider = %super::super::logged_provider_name(&claims.provider),
                "OAuth completion refused; the tenant does not admit logins"
            );
            // The admission left its own row.
            return Err(AuthnError::CrossTenant.into());
        }
        Ok(())
    }

    /// Undo a login refused after its session was registered, so nothing of
    /// it stays reachable: the sid store's records of it go, the sessions
    /// that aged out end, the one it displaced meets what `displaced` says
    /// (its mapping goes back, so that its user stays reachable by a logout
    /// for that `sid`, or it ends), and the registry entry and the session
    /// state go.
    ///
    /// After a logout the login's `sid` mapping stays, as that of a session a
    /// logout for its `sid` ended does: the token sent again names a session
    /// that is gone, where a `sid` that maps to nothing falls back to the
    /// subject and would end that person's other sessions.
    async fn unwind_refused_login(
        &self,
        user: &crate::authn::types::User,
        session: &AuthSession,
        (issuer, key): (&str, &crate::session::id::SessionKey),
        pending: pending_ends::PendingEnds,
        displaced: Displaced,
    ) {
        let store = self.inner.sid_store();
        let removed = match displaced {
            Displaced::Restored => store.remove_session(key).await.map(drop),
            Displaced::Ended => store
                .forget_subject_session(issuer, &user.id, key)
                .await
                .map(drop),
        };
        if let Err(e) = removed {
            tracing::warn!(error = %e, "sid store: the refused login's records were not removed");
        }
        match displaced {
            Displaced::Restored => pending.refuse().await,
            Displaced::Ended => pending.commit().await,
        }
        self.refuse_login(&user.id, session).await;
    }
}
