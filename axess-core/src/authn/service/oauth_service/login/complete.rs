//! Step 3 of the OAuth/OIDC login ceremony: `complete_oauth_login`.
//!
//! Verifies the claim-binding lock minted by `finish_oauth_login`,
//! enforces the expected-tenant rail, flips the session to
//! Authenticated, registers it in the session registry, and installs
//! the OIDC `sid` → local-session mapping for back-channel logout.

use super::helpers::compute_claim_lock;
use crate::authn::service::{AuthnService, RequestAuthnService};
use crate::authn::{
    error::AuthnError,
    event::{AuthEventBuilder, AuthEventType},
    factor::FactorKind,
    store::{FactorStore, IdentityStore},
};
use crate::session::extractor::AuthSession;
use crate::session::store::SessionRegistryHandle;
use crate::session::store::note_revocation;
use subtle::ConstantTimeEq;

mod concurrent;
mod pending_ends;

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
mod owed_drain;
#[cfg(test)]
mod panicked_calls;
#[cfg(test)]
mod sid_map_upkeep;
#[cfg(test)]
mod subject_registry;
#[cfg(test)]
mod unrecorded;

/// Enforce the tenant rail when the ceremony is bound to a tenant.
///
/// Closes the gap where a buggy claims→user resolver returns a
/// user from a different tenant (common when the same external
/// email exists in two tenants and the resolver searches by
/// email alone). No check applies when the ceremony is unbound (the
/// tenant-agnostic begin path); a binding that does not read is
/// refused rather than taken for none.
fn enforce_oauth_ceremony_tenant<E: std::error::Error + Send + Sync + 'static>(
    user: &crate::authn::types::User,
    claims: &axess_factors::oauth::OAuthClaims,
    binding: Result<Option<super::state::CeremonyTenant>, super::state::UnreadableBinding>,
) -> Result<(), AuthnError<E>> {
    let expected = match binding {
        Ok(None) => return Ok(()),
        Ok(Some(binding)) => binding.tenant,
        Err(super::state::UnreadableBinding) => {
            tracing::warn!(
                user_id = %user.id,
                provider = %super::super::logged_provider_name(&claims.provider),
                "OAuth completion refused; the ceremony's tenant binding does not read"
            );
            return Err(AuthnError::CrossTenant);
        }
    };
    if user.tenant_id != expected {
        tracing::warn!(
            user_id = %user.id,
            user_tenant = %user.tenant_id,
            expected_tenant = %expected,
            provider = %super::super::logged_provider_name(&claims.provider),
            "OAuth completion refused; resolved user is in a different tenant than the ceremony is bound to"
        );
        return Err(AuthnError::CrossTenant);
    }
    Ok(())
}

impl<I, F> AuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// Verify the single-use claim-binding lock minted by
    /// `finish_oauth_login`.
    ///
    /// Atomically takes the stashed lock value from the session
    /// (single-use semantics: a replay of `complete_oauth_login` with
    /// the same session can't satisfy the check twice) and constant-
    /// time compares against the value recomputed from the claims and
    /// current session id. A caller that bypassed `finish_oauth_login`
    /// (calling `complete` directly with attacker-supplied `User` /
    /// `OAuthClaims`) cannot satisfy this check because the session
    /// won't carry a matching lock.
    async fn verify_oauth_claim_lock(
        &self,
        user: &crate::authn::types::User,
        claims: &axess_factors::oauth::OAuthClaims,
        session: &AuthSession,
    ) -> Result<(), AuthnError<I::Error>> {
        use axess_factors::oauth::types::keys as oauth_keys;
        let stashed_lock = session
            .take_custom(oauth_keys::CLAIM_LOCK)
            .await
            .and_then(|v| v.as_str().map(str::to_owned));
        let expected_lock =
            compute_claim_lock(claims.provider.as_ref(), &claims.subject, session).await;
        match stashed_lock {
            Some(s) if bool::from(s.as_bytes().ct_eq(expected_lock.as_bytes())) => Ok(()),
            _ => {
                tracing::warn!(
                    user_id = %user.id,
                    provider = %super::super::logged_provider_name(&claims.provider),
                    "complete_oauth_login claim_lock missing or mismatched; \
                     refusing (caller likely bypassed finish_oauth_login)"
                );
                Err(AuthnError::NoFlow)
            }
        }
    }

    /// Register the now-Authenticated session in
    /// the session registry, or clear the session and refuse.
    ///
    /// The register call MUST come before any other store call: the
    /// session has already been flipped to Authenticated; if we
    /// error out before register runs, `invalidate_user` would have
    /// no way to evict this session and it would be authenticated
    /// but un-trackable. Mirrors the ordering used by the
    /// core factor flow's `complete_factor_step`.
    ///
    /// On register failure the session is cleared so the
    /// user does not walk away with an Authenticated cookie that
    /// the registry never saw; the cookie would otherwise survive
    /// a `logout` (or `invalidate_user`) because the registry has
    /// no record of the session id.
    async fn register_oauth_session_or_clear(
        &self,
        user: &crate::authn::types::User,
        claims: &axess_factors::oauth::OAuthClaims,
        session: &AuthSession,
        sid: &crate::session::id::SessionKey,
    ) -> Result<(), AuthnError<I::Error>> {
        let Some(reg) = &self.inner.registry else {
            // No registry: nothing was registered, so nothing to revoke, but the
            // account-status gate still applies. Without it a suspended or
            // disabled user completes an OAuth login whenever no registry is
            // configured.
            return self.refuse_unless_active(user, claims, session, None).await;
        };

        // The login's checks ran up to the moment it was authenticated; a
        // registry that ended the user's sessions since refuses it.
        let admission = match session.snapshot().await {
            Some(signed_in) => self.admitted_since(signed_in.authn_time),
            None => crate::session::store::Admission::immediate(),
        };
        if !reg.register(&user.id, sid, admission).await {
            tracing::error!(
                user_id = %user.id,
                tenant_id = %user.tenant_id,
                provider = %super::super::logged_provider_name(&claims.provider),
                "complete_oauth_login register failed; clearing session and refusing"
            );
            session.clear().await;
            return Err(AuthnError::NoFlow);
        }
        self.note_registration(reg.as_ref(), session, &user.id, *sid)
            .await;

        // Re-read account status AFTER registering so a concurrent
        // `suspend_user` that fired `invalidate_user` between the
        // application's claims-resolver and this point can't survive
        // as an Authenticated OAuth session. Without this check, an
        // invalidate that ran when no session was registered yet
        // would be effectively undone by a subsequent register.
        self.refuse_unless_active(user, claims, session, Some((reg.as_ref(), sid)))
            .await
    }

    /// The account-status gate of an OAuth completion: read the status,
    /// `effective_at(now)` so a timed suspension whose `until` has passed
    /// ends (the reading every login-time status decision uses), and refuse
    /// when it does not allow login. A refusal clears the session and, when
    /// `registered` names the just-registered session, takes it out of the
    /// registry first. A store error fails closed the same way.
    async fn refuse_unless_active(
        &self,
        user: &crate::authn::types::User,
        claims: &axess_factors::oauth::OAuthClaims,
        session: &AuthSession,
        registered: Option<(&dyn SessionRegistryHandle, &crate::session::id::SessionKey)>,
    ) -> Result<(), AuthnError<I::Error>> {
        let status = self
            .inner
            .identity
            .account_status(&user.id)
            .await
            .map(|status| status.effective_at(self.inner.clock.now()));
        let revoke = async {
            if let Some((reg, sid)) = registered {
                note_revocation(
                    reg.invalidate_session(&user.id, sid).await,
                    "refusing an OAuth login",
                );
            }
            session.clear().await;
        };
        match status {
            Ok(status) if !status.allows_login() => {
                tracing::warn!(
                    user_id = %user.id,
                    tenant_id = %user.tenant_id,
                    provider = %super::super::logged_provider_name(&claims.provider),
                    status = ?status,
                    "OAuth completion: account status does not allow login; refusing"
                );
                revoke.await;
                self.inner.metrics.auth_flow.account_locked();
                Err(if status.is_suspended() {
                    AuthnError::Locked {
                        until: crate::authn::service::factor_pipeline::shown_suspension_end(
                            &status,
                        ),
                    }
                } else {
                    AuthnError::NotActive(status)
                })
            }
            Ok(_) => Ok(()),
            Err(e) => {
                tracing::warn!(
                    user_id = %user.id,
                    error = %e,
                    "OAuth status check failed; failing closed"
                );
                revoke.await;
                Err(AuthnError::Store(e))
            }
        }
    }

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
    /// 1. **TTL prune**: drop entries older than `SID_MAP_TTL` (24h) and
    ///    return their sessions to be ended, at most `PRUNE_BATCH` per call so one login
    ///    never waits on an unbounded run of registry calls; a backlog
    ///    drains over the logins that follow. The entries come off the
    ///    front of an insertion-ordered queue, so the cost is the number
    ///    pruned, not the size of the map.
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

        // Cap oidc_sid length. A compromised IdP can return
        // an arbitrarily long `sid` claim; without a cap, every OAuth
        // login under that IdP would inflate sid_map memory by the
        // chosen length. 256 bytes matches the rate-limit
        // `MAX_KEY_LEN` cap and is well above any realistic OIDC
        // session id (typically <64 chars).
        const MAX_OIDC_SID_BYTES: usize = 256;
        // Capacity cap is per-service configurable via
        // `AuthnServiceBuilder::with_sid_map_capacity` (default
        // `DEFAULT_SID_MAP_CAPACITY = 10_000`). High-throughput OAuth
        // deployments raise it so legitimate concurrent OIDC sessions
        // do not trip the batch-eviction path and lose back-channel
        // logout precision on the evicted mappings.
        let max_sid_map_entries = self.inner.sid_map_capacity;
        const SID_MAP_TTL: axess_clock::SignedDuration = axess_clock::SignedDuration::hours(24);
        const PRUNE_BATCH: usize = 128;

        let issuer = self.login_issuer(claims, tenant_provider);

        // Every login enters the subject registry, with or without a `sid`,
        // so a logout by `sub` alone can always find the session. A login
        // whose record is not written is refused: no logout could reach it.
        if let Err(e) = store
            .register_subject_session(&issuer, &claims.subject, tenant, user.id, *sid)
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

        let key: SidKey = (issuer.clone(), oidc_sid.clone());

        // Phase 1: TTL prune, bounded per call.
        // A reading within the TTL of the earliest one has no mapping
        // older than it.
        let cutoff = now
            .checked_sub(SID_MAP_TTL)
            .unwrap_or(axess_clock::Timestamp::MIN);
        let aged = store
            .evict_inserted_before(cutoff, PRUNE_BATCH)
            .await
            .unwrap_or_else(|e| {
                tracing::warn!(error = %e, "sid store: the TTL prune failed");
                Vec::new()
            });
        for (evict_key, (evict_user, evict_sid, _)) in aged {
            tracing::debug!(
                evicted_iss = %crate::authn::service::log_text::logged_request_text(&evict_key.0),
                evicted_oidc_sid = %crate::authn::service::log_text::logged_request_text(&evict_key.1),
                "sid_map: evicted stale entry (TTL expired)"
            );
            pending.age_out((evict_key.0, evict_user, evict_sid));
        }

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
                iss = %crate::authn::service::log_text::logged_request_text(&issuer),
                oidc_sid = %crate::authn::service::log_text::logged_request_text(oidc_sid),
                old_user = %displaced.user,
                "SidMap atomic swap displaced existing mapping; invalidating old session"
            );
            pending.displace(key, displaced);
        }
        Ok(pending)
    }

    /// The issuer a login's `sid` mapping and subject record are kept under,
    /// as a logout token for them names it.
    ///
    /// A global provider's is the issuer it is configured with. A tenant's
    /// provider is not in the global registry, nor is a global one that a
    /// reload took out or renamed after its callback: their login takes the
    /// `iss` of the ID token, which the provider's verifier held to that
    /// provider's issuer at the callback. Only claims with no `iss` at all
    /// fall back to the provider's name.
    fn login_issuer(
        &self,
        claims: &axess_factors::oauth::OAuthClaims,
        tenant_provider: bool,
    ) -> String {
        let configured = (!tenant_provider)
            .then(|| {
                self.inner
                    .oauth_providers
                    .load()
                    .get(claims.provider.as_ref())
                    .and_then(|p| p.issuer().map(|s| s.to_string()))
            })
            .flatten();
        configured
            .or_else(|| {
                claims
                    .additional_claims
                    .get("iss")
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
            })
            .unwrap_or_else(|| claims.provider.to_string())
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
    async fn forget_gone_subject_sessions(&self, candidates: Vec<SubjectSession>) {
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
type SubjectSession = (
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
    #[tracing::instrument(skip(self, user, claims, session))]
    pub async fn complete_oauth_login(
        &self,
        user: &crate::authn::types::User,
        claims: &axess_factors::oauth::OAuthClaims,
        session: &AuthSession,
    ) -> Result<(), AuthnError<I::Error>> {
        // Pre-flip checks: claim-lock binding + tenant rail.
        // Both refuse before mutating session state so a
        // bypass attempt never produces a partially-completed login.
        self.verify_oauth_claim_lock(user, claims, session).await?;
        // The binding is single-use: gone whether the check passes or not.
        let binding = super::state::take_ceremony_tenant(session).await;
        // The kind of the ceremony's provider, which the session's assurance
        // and the audit row record: the one the callback read with the
        // provider. Like the binding, it serves this completion only.
        let kind = match &binding {
            Ok(bound) => {
                self.ceremony_provider_kind(session, *bound, &claims.provider)
                    .await
            }
            Err(_) => crate::authn::factor::FederatedProvider::Custom(claims.provider.to_string()),
        };
        super::state::forget_ceremony_kind(session).await;
        let provider_tenant = binding
            .ok()
            .flatten()
            .filter(|b| b.provider_from_tenant)
            .map(|b| b.tenant);
        let tenant_provider = provider_tenant.is_some();
        enforce_oauth_ceremony_tenant(user, claims, binding)?;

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
            return Err(AuthnError::CrossTenant);
        }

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
        // The ceremony's tenant binding is gone; keep which tenant's provider
        // this session logged in through, for the by-session helpers.
        if let Some(tenant) = provider_tenant {
            session
                .set_custom(
                    axess_factors::oauth::keys::LOGIN_TENANT,
                    serde_json::json!({
                        "provider": claims.provider.as_ref(),
                        "tenant": tenant.to_string(),
                    }),
                )
                .await;
        }
        // The registry, the sid store and the audit row name the session by
        // its key.
        let key = session.session_key().await;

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
        // `sid`. Self-contained; see helper for the TTL-prune /
        // capacity-evict / atomic-swap-with-displaced-invalidation
        // sequence.
        let pending = match self
            .maintain_oidc_sid_map(user, claims, &key, now, tenant_provider)
            .await
        {
            Ok(pending) => pending,
            Err(pending_ends::Unrecorded(pending)) => {
                self.unwind_refused_login(user, session, &key, *pending)
                    .await;
                return Err(AuthnError::NoFlow);
            }
        };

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
            self.unwind_refused_login(user, session, &key, pending)
                .await;
            return Err(e);
        }

        // The login stands, so the sessions it displaced or aged out of the
        // map end now; a refused login would have ended nobody's.
        pending.commit().await;

        Ok(())
    }

    /// Undo a login refused after its session was registered, so nothing of
    /// it stays reachable: the sid store's records of it go (its subject
    /// record and its `sid` mappings), the mapping it displaced goes back
    /// (that session's user must stay reachable by a logout for that `sid`)
    /// and only the sessions that aged out end, and the registry entry and
    /// the session state go.
    async fn unwind_refused_login(
        &self,
        user: &crate::authn::types::User,
        session: &AuthSession,
        key: &crate::session::id::SessionKey,
        pending: pending_ends::PendingEnds,
    ) {
        if let Err(e) = self.inner.sid_store().remove_session(key).await {
            tracing::warn!(error = %e, "sid store: the refused login's records were not removed");
        }
        pending.refuse().await;
        self.end_session_after_audit_failure(&user.id, session)
            .await;
    }
}
