//! Shared ceremony-state helpers used across the OAuth login submodules.
//!
//! `is_oauth_expired`, `record_oauth_failure`, `record_oauth_failure_and_clear`,
//! `clear_oauth_state`, the ceremony's keys and its tenant binding are needed
//! by multiple ceremony steps (begin clears an earlier ceremony, finish
//! records failures and checks expiry, complete checks the tenant). They live
//! here so the per-step modules can stay focused on their own happy path.

use super::super::scoped::Scope;
use crate::authn::service::{AuthnService, RequestAuthnService};
use crate::authn::{
    event::{AuthEventBuilder, AuthEventType, AuthFailureReason},
    factor::{FactorKind, FederatedProvider},
    store::{FactorStore, IdentityStore},
};
use crate::session::extractor::AuthSession;
use axess_factors::oauth::{OAuthError, keys as oauth_keys};

impl<I, F> RequestAuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// Record an OAuth failure audit row AND clear the in-flight
    /// ceremony state.
    ///
    /// Every failure branch in `finish_oauth_login` after the state
    /// comparison must do both (a callback with another state is anyone's
    /// request and only records, leaving the ceremony in place):
    /// the audit row gives the SOC the signal that the ceremony was
    /// cut short, and `clear_oauth_state` releases the session-side
    /// PKCE verifier, CSRF state, nonce and the rest, so that no later
    /// callback completes the ceremony that failed. One helper does both, so
    /// a site that fails partway through cannot omit the clear.
    pub(super) async fn record_oauth_failure_and_clear(
        &self,
        reason: AuthFailureReason,
        provider_name: &str,
        session: &AuthSession,
    ) -> Result<(), OAuthError> {
        // Clear the ceremony state even when the audit write fails: the
        // state is unusable either way, and leaving it behind would let a
        // replay of the same callback find a live ceremony.
        let recorded = self
            .record_oauth_failure(reason, provider_name, session)
            .await;
        self.clear_oauth_state(session).await;
        recorded
    }

    /// The kind a row of the ceremony bound by `binding` records for
    /// `provider_name`: once the callback has resolved the provider, the
    /// kind it read with it and recorded in `session`
    /// ([`record_ceremony_kind`]); before that, the tenant's provider's when
    /// the binding says the provider comes from the tenant, the global
    /// registration's otherwise.
    pub(super) async fn ceremony_provider_kind(
        &self,
        session: &AuthSession,
        binding: Option<CeremonyTenant>,
        provider_name: &str,
    ) -> FederatedProvider {
        match recorded_ceremony_kind(session).await {
            Some(kind) => kind,
            None => self.bound_provider_kind(binding, provider_name).await,
        }
    }

    /// The kind of the provider `provider_name` of a ceremony bound by
    /// `binding`, as it is configured now.
    pub(super) async fn bound_provider_kind(
        &self,
        binding: Option<CeremonyTenant>,
        provider_name: &str,
    ) -> FederatedProvider {
        let scope = match binding {
            Some(binding) => Scope::ceremony(binding, provider_name),
            None => Scope::global(),
        };
        self.scoped_provider_kind(&scope, provider_name).await
    }

    /// Record an OAuth failure audit event.
    pub(super) async fn record_oauth_failure(
        &self,
        reason: AuthFailureReason,
        provider_name: &str,
        session: &AuthSession,
    ) -> Result<(), OAuthError> {
        // Use whatever attribution the session carries; a pre-auth failure
        // legitimately has `None` for both ids, and the event_type +
        // error field carry the diagnostic information.
        let user_id = session.pending_user_id().await;
        let tenant_id = session.pending_tenant_id().await;
        // The ceremony's provider decides the kind: a binding that does not
        // read names no provider, and the row records the name as it is.
        let state = session.get_custom(oauth_keys::CSRF_STATE).await;
        let binding = match state.as_ref().and_then(serde_json::Value::as_str) {
            Some(state) => ceremony_tenant(state, session).await,
            None => Err(UnreadableBinding),
        };
        let kind = match binding {
            Ok(binding) => {
                self.ceremony_provider_kind(session, binding, provider_name)
                    .await
            }
            Err(UnreadableBinding) => FederatedProvider::Custom(provider_name.into()),
        };

        self.emit_audit(
            AuthEventBuilder::failure(AuthEventType::LoginAttempt)
                .maybe_attributed_to(user_id.as_ref(), tenant_id.as_ref())
                .with_factor(FactorKind::Federated(kind))
                .with_error(reason),
        )
        .await
        .map_err(|e| OAuthError::AuditStore(e.to_string()))
    }
}

impl<I, F> AuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// Check if the OAuth ceremony has exceeded `configured`, the timeout
    /// of the provider the ceremony runs against.
    ///
    /// Caps the effective ceremony timeout at the RFC 6749 §4.1.2
    /// RECOMMENDED authorization-code lifetime of **10 minutes** (600s).
    /// An operator who set `ceremony_timeout = 30 min` to accommodate slow
    /// MFA otherwise gets an *authorization-code lifetime* of 30 min as a
    /// side effect, well beyond the spec recommendation. Capping here
    /// keeps the ceremony bounded by the spec; if the call site needs a
    /// longer end-to-end window, it should use `prompt=none` re-auth or
    /// a refresh token instead of widening the auth-code window.
    pub(super) async fn is_oauth_expired(
        &self,
        session: &AuthSession,
        provider_name: &str,
        configured: std::time::Duration,
    ) -> bool {
        use axess_factors::oauth::types::keys as oauth_keys;
        const RFC_6749_AUTH_CODE_MAX: std::time::Duration = std::time::Duration::from_secs(600);

        // Fail closed: if the start timestamp is missing or unparseable,
        // treat the ceremony as expired. This prevents accepting ceremonies
        // that were never properly initiated.
        let Some(started) = session.get_custom(oauth_keys::STARTED).await else {
            return true;
        };
        let Some(ts) = started.as_str() else {
            return true;
        };
        let Ok(started_at) = axess_clock::Timestamp::parse_rfc3339(ts) else {
            return true;
        };
        let timeout = configured.min(RFC_6749_AUTH_CODE_MAX);
        if configured > RFC_6749_AUTH_CODE_MAX {
            tracing::warn!(
                provider = %super::super::logged_provider_name(provider_name),
                configured_secs = configured.as_secs(),
                cap_secs = RFC_6749_AUTH_CODE_MAX.as_secs(),
                "provider ceremony_timeout exceeds RFC 6749 §4.1.2 RECOMMENDED 600s; capped"
            );
        }
        let elapsed = self.inner.clock.now().since(started_at);
        // A start in the future (a negative elapsed time) is no start the
        // ceremony can have had: expired.
        std::time::Duration::try_from(elapsed).map_or(true, |elapsed| elapsed > timeout)
    }

    /// Clear all OAuth ceremony state from the session.
    ///
    /// Removes the keys outright rather than overwriting them with `null` so
    /// the session's `custom` bag does not accumulate dead entries with
    /// every flow; repeated logins under the size cap would otherwise
    /// eventually trip the `max_custom_bytes` guard and wipe the entire bag.
    ///
    /// Every removal, the tenant binding included, runs inside one
    /// [`AuthSession::mutate_custom`] closure (a single write-lock
    /// acquisition): a concurrent `begin_oauth_login` (or any caller of
    /// `set_custom`) cannot re-insert one of these keys mid-clear and leave
    /// the session with partial ceremony state that downstream calls would
    /// treat as an active flow.
    pub(super) async fn clear_oauth_state(&self, session: &AuthSession) {
        remove_ceremony_keys(session, self.inner.clock.now()).await;
    }
}

/// The keys of an in-flight ceremony, in one place: what
/// `stash_oauth_ceremony` writes (and the PAR marker) is what is cleared.
const CEREMONY_KEYS: &[&str] = &[
    oauth_keys::PKCE_VERIFIER,
    oauth_keys::CSRF_STATE,
    oauth_keys::NONCE,
    oauth_keys::PROVIDER,
    oauth_keys::PROVIDER_ISSUER,
    oauth_keys::STARTED,
    oauth_keys::DPOP_KEY,
    oauth_keys::PAR_INFLIGHT,
    oauth_keys::CEREMONY_TENANT,
    oauth_keys::CEREMONY_KIND,
];

/// The member of a PAR marker that names the `state` of the ceremony the
/// marker was pushed for: a FAPI begin writes it with its ceremony.
pub(super) const PAR_MARKER_STATE: &str = "state";

/// Remove the ceremony the session holds, for a callback that ends it. The
/// PAR marker goes with the ceremony it was pushed for
/// ([`marker_is_the_ceremonys`]), or once its window has ended at `now`; a
/// live marker of another ceremony (one a begin without the FAPI profile
/// kept) stays, and the next FAPI begin meets it.
async fn remove_ceremony_keys(session: &AuthSession, now: axess_clock::Timestamp) {
    session
        .prune_custom(|obj| {
            let keep_marker = par_marker_is_live(obj.get(oauth_keys::PAR_INFLIGHT), now)
                && !marker_is_the_ceremonys(obj);
            remove_keys(obj, keep_marker);
        })
        .await;
}

/// Remove an earlier ceremony from the custom data, for a begin that writes
/// a new one: the keys [`clear_oauth_state`](AuthnService::clear_oauth_state)
/// removes, and the claim lock of a callback that was finished and not
/// completed, whose claims would otherwise complete under the tenant binding
/// of the new ceremony. A PAR marker still live at `now`
/// ([`par_marker_is_live`]) stays. Every begin keeps such a marker, a begin of a
/// provider without the FAPI profile included: the request it stands for is
/// still in its single-use window, and the next FAPI begin must meet it.
/// The callback of the ceremony such a begin started keeps it too
/// ([`remove_ceremony_keys`]).
pub(super) fn clear_for_begin(
    obj: &mut serde_json::Map<String, serde_json::Value>,
    now: axess_clock::Timestamp,
) {
    remove_keys(
        obj,
        par_marker_is_live(obj.get(oauth_keys::PAR_INFLIGHT), now),
    );
    obj.remove(oauth_keys::CLAIM_LOCK);
}

/// Remove [`CEREMONY_KEYS`], the PAR marker only when not `keep_marker`.
fn remove_keys(obj: &mut serde_json::Map<String, serde_json::Value>, keep_marker: bool) {
    for key in CEREMONY_KEYS {
        if !(keep_marker && *key == oauth_keys::PAR_INFLIGHT) {
            obj.remove(*key);
        }
    }
}

/// Whether the session's PAR marker was pushed for the ceremony the session
/// holds: the marker names that ceremony's `state` ([`PAR_MARKER_STATE`]).
/// A marker that names no state, a reservation the begin has not yet
/// written with its ceremony, is no ceremony's.
fn marker_is_the_ceremonys(obj: &serde_json::Map<String, serde_json::Value>) -> bool {
    let named = obj
        .get(oauth_keys::PAR_INFLIGHT)
        .and_then(|marker| marker.get(PAR_MARKER_STATE));
    named.is_some() && named == obj.get(oauth_keys::CSRF_STATE)
}

/// Whether `marker`, what a session holds under `PAR_INFLIGHT`, names a
/// pushed request still in its single-use window at `now`. A marker that
/// does not read is not live.
pub(super) fn par_marker_is_live(
    marker: Option<&serde_json::Value>,
    now: axess_clock::Timestamp,
) -> bool {
    marker
        .and_then(|marker| marker.get("expires_at"))
        .and_then(serde_json::Value::as_str)
        .and_then(|at| axess_clock::Timestamp::parse_rfc3339(at).ok())
        .is_some_and(|expires_at| {
            axess_clock::Until::At(now) < axess_clock::Until::from_timestamp(expires_at)
        })
}

/// A tenant binding that is missing, does not read or is another
/// ceremony's. Refused, never taken for a login of no tenant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct UnreadableBinding;

/// The tenant a ceremony is bound to: `complete_oauth_login` refuses a
/// resolved user of another tenant, and, when `provider_from_tenant`, the
/// callback resolves the provider from this tenant's configuration instead
/// of the global registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::authn::service::oauth_service) struct CeremonyTenant {
    pub(in crate::authn::service::oauth_service) tenant: crate::authn::ids::TenantId,
    pub(in crate::authn::service::oauth_service) provider_from_tenant: bool,
}

/// What a ceremony is begun for, as the session holds it, with the ceremony's
/// `csrf_state`: `{"tenant": <id or null>, "provider_from_tenant": bool,
/// "state": <text>}`.
///
/// Every begin writes it, one for no tenant with `null`, and it names the
/// ceremony it belongs to. Requests that share a session merge their writes
/// key by key, so a value can be gone, or be another ceremony's, while the
/// rest of the ceremony is there; either is refused by [`ceremony_tenant`].
pub(super) fn begun_for(binding: Option<CeremonyTenant>, csrf_state: &str) -> serde_json::Value {
    let mut value = binding_value(binding);
    value["state"] = csrf_state.into();
    value
}

/// `binding` as a JSON object: `{"tenant": <id or null>,
/// "provider_from_tenant": bool}`.
pub(super) fn binding_value(binding: Option<CeremonyTenant>) -> serde_json::Value {
    serde_json::json!({
        "tenant": binding.map(|bound| bound.tenant.to_string()),
        "provider_from_tenant": binding.is_some_and(|bound| bound.provider_from_tenant),
    })
}

/// Read what [`binding_value`] wrote: `None` for a login of no tenant, which
/// is stated. A value that leaves either member out is unreadable.
pub(super) fn read_binding(
    value: &serde_json::Value,
) -> Result<Option<CeremonyTenant>, UnreadableBinding> {
    let provider_from_tenant = value
        .get("provider_from_tenant")
        .and_then(serde_json::Value::as_bool)
        .ok_or(UnreadableBinding)?;
    match value.get("tenant").ok_or(UnreadableBinding)? {
        serde_json::Value::Null if !provider_from_tenant => Ok(None),
        serde_json::Value::String(tenant) => Ok(Some(CeremonyTenant {
            tenant: tenant.parse().map_err(|_| UnreadableBinding)?,
            provider_from_tenant,
        })),
        _ => Err(UnreadableBinding),
    }
}

/// The tenant the ceremony with `csrf_state` was begun for, `None` for one
/// begun for none; `Err` when the session does not say, or says it of a
/// ceremony with another `state`.
pub(super) async fn ceremony_tenant(
    csrf_state: &str,
    session: &AuthSession,
) -> Result<Option<CeremonyTenant>, UnreadableBinding> {
    let begun_for = session
        .get_custom(oauth_keys::CEREMONY_TENANT)
        .await
        .ok_or(UnreadableBinding)?;
    if begun_for.get("state").and_then(serde_json::Value::as_str) != Some(csrf_state) {
        return Err(UnreadableBinding);
    }
    read_binding(&begun_for)
}

/// Record `kind` in `session` as the kind of the ceremony's provider, read
/// with the provider when the callback resolved it: the failure rows of the
/// ceremony that follow name it, whatever the provider's configuration says
/// by then. `false` when the session's custom data cannot hold it.
pub(super) async fn record_ceremony_kind(session: &AuthSession, kind: &FederatedProvider) -> bool {
    match serde_json::to_value(kind) {
        Ok(value) => session.set_custom(oauth_keys::CEREMONY_KIND, value).await,
        Err(_) => false,
    }
}

/// The kind the callback recorded ([`record_ceremony_kind`]), if it has.
async fn recorded_ceremony_kind(session: &AuthSession) -> Option<FederatedProvider> {
    session
        .get_custom(oauth_keys::CEREMONY_KIND)
        .await
        .and_then(|value| serde_json::from_value(value).ok())
}

#[cfg(test)]
mod kind_tests;
