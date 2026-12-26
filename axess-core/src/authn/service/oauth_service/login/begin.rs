//! Step 1 of the OAuth/OIDC login ceremony: `begin_oauth_login`.
//!
//! Generates PKCE / state / nonce, stashes them in the session, and
//! returns the IdP authorization URL. Also exposes the tenant-bound
//! variant that pins the ceremony to a specific tenant for the
//! `complete_oauth_login` cross-tenant rail.

use super::state::{
    CeremonyTenant, PAR_MARKER_STATE, begun_for, clear_for_begin, par_marker_is_live,
};
use crate::authn::service::AuthnService;
use crate::authn::store::{FactorStore, IdentityStore};
use crate::session::extractor::AuthSession;
use axess_factors::oauth::{OAuthError, keys as oauth_keys};

/// What a begin stashes in the session; see
/// [`AuthnService::stash_oauth_ceremony`].
struct StashedBegin<'a> {
    pkce_verifier: String,
    csrf_state: &'a str,
    nonce: String,
    provider_name: &'a str,
    provider_issuer: Option<&'a str>,
    dpop_key: Option<&'a axess_factors::oauth::DpopKey>,
    tenant: Option<CeremonyTenant>,
    /// The PAR marker a FAPI begin reserved, written again with the
    /// ceremony and naming its `state` ([`par_marker_of_ceremony`]).
    par_marker: Option<serde_json::Value>,
}

/// A FAPI begin's reservation of the PAR marker: the marker it wrote, and
/// the one it replaced, whose window had ended, for
/// [`release_par_marker`] to put back.
struct Reservation {
    marker: serde_json::Value,
    replaced: Option<serde_json::Value>,
}

impl<I, F> AuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// Begin an OAuth/OIDC login flow.
    ///
    /// Generates an authorization URL with PKCE, state (CSRF), and nonce.
    /// Returns `(authorization_url, csrf_state_token)`.
    ///
    /// The ceremony's secrets (the PKCE verifier and, for a provider that
    /// binds tokens, the DPoP key's seed) are kept in the session's custom
    /// data, not sealed field by field: they are as private as the session
    /// store, which seals the whole row only when it was built with a
    /// `SessionCrypto` key. Use an encrypted store.
    ///
    /// Under the FAPI profile the authorization request is pushed (PAR,
    /// RFC 9126), and a single-use marker is reserved in the session before
    /// the push, in the write that checks it: while an earlier begin's
    /// marker is live (the provider's `ceremony_timeout`, at most 600 s) a
    /// FAPI begin is refused with [`OAuthError::ParInFlight`]. A begin that
    /// goes no further (its push fails, or its ceremony does not fit)
    /// releases the reservation and leaves the session as it was, the
    /// ceremony of an earlier begin included. The marker names the
    /// ceremony's `state`, and only that ceremony's callback removes it
    /// before its window ends.
    ///
    /// The ceremony (and under the profile the marker) is written in one
    /// write held to the session's custom-data cap: a begin whose ceremony
    /// does not fit is refused with [`OAuthError::CeremonyTooLarge`],
    /// instead of sending the user to the IdP with a ceremony the session's
    /// write would clear. The begin marks the session's write as one that must be made
    /// ([`AuthSession::must_persist`]): a session layer that cannot store
    /// the session answers 500 in place of the handler's redirect.
    ///
    /// A begin of a provider without the profile keeps a live marker. The
    /// marker holds within the session one request carries: two requests
    /// that carry the same cookie at once each hold their own copy of the
    /// session, and the IdP enforces the single use of each `request_uri`
    /// across requests.
    #[tracing::instrument(
        skip(self, provider_name, options, session),
        fields(provider_name = %super::super::logged_provider_name(provider_name))
    )]
    pub async fn begin_oauth_login(
        &self,
        provider_name: &str,
        options: &axess_factors::oauth::OAuthLoginOptions,
        session: &AuthSession,
    ) -> Result<(url::Url, String), OAuthError> {
        session.require_checked().await?;
        let provider = self.global_provider(provider_name)?;
        self.begin_with_provider(&provider, provider_name, options, None, session)
            .await
    }

    /// The globally registered provider `provider_name`.
    fn global_provider(
        &self,
        provider_name: &str,
    ) -> Result<std::sync::Arc<dyn axess_factors::oauth::OAuthProvider>, OAuthError> {
        self.inner
            .oauth_providers
            .load()
            .get(provider_name)
            .cloned()
            .ok_or_else(|| super::super::unknown_provider(provider_name))
    }

    /// The ceremony start shared by every begin: everything after the
    /// provider is known. `tenant` is the binding the ceremony carries, if
    /// any.
    pub(super) async fn begin_with_provider(
        &self,
        provider: &std::sync::Arc<dyn axess_factors::oauth::OAuthProvider>,
        provider_name: &str,
        options: &axess_factors::oauth::OAuthLoginOptions,
        tenant: Option<CeremonyTenant>,
        session: &AuthSession,
    ) -> Result<(url::Url, String), OAuthError> {
        // The authorization request is pushed (PAR) exactly when the FAPI
        // profile is on; a provider's PAR endpoint is not used outside it.
        let used_par = provider.fapi_config().is_some();
        let reservation = if used_par {
            Some(
                self.reserve_par_marker(session, provider.ceremony_timeout(), provider_name)
                    .await?,
            )
        } else {
            None
        };
        // A provider that binds tokens to a DPoP key (by default one whose
        // IdP advertises DPoP, and FAPI with DPoP) gets the login's key
        // here. Under PAR the pushed request names it (`dpop_jkt`) and the
        // code comes back bound to it; either way the key is stashed with
        // the ceremony for the token request to present. The key is on the
        // curve of the algorithm the provider signs its proofs with.
        let dpop_key = provider.binds_to_dpop().then(|| {
            axess_factors::oauth::DpopKey::generate_for(provider.dpop_algorithm(), &*self.inner.rng)
        });
        let built = if used_par {
            let signer = dpop_key
                .as_ref()
                .map(|key| axess_factors::oauth::DpopSigner {
                    key,
                    rng: &*self.inner.rng,
                });
            provider
                .build_auth_url_par(options, &*self.inner.rng, signer)
                .await
        } else {
            provider.build_auth_url(options, &*self.inner.rng)
        };
        let axess_factors::oauth::AuthUrlResult {
            url: auth_url,
            csrf_state,
            nonce,
            pkce_verifier,
        } = match built {
            Ok(built) => built,
            Err(e) => {
                if let Some(marker) = &reservation {
                    release_par_marker(session, marker).await;
                }
                return Err(e);
            }
        };

        let stashed = self
            .stash_oauth_ceremony(
                session,
                StashedBegin {
                    pkce_verifier,
                    csrf_state: &csrf_state,
                    nonce,
                    provider_name,
                    provider_issuer: provider.issuer(),
                    dpop_key: dpop_key.as_ref(),
                    tenant,
                    par_marker: reservation
                        .as_ref()
                        .map(|reserved| par_marker_of_ceremony(&reserved.marker, &csrf_state)),
                },
            )
            .await;
        if !stashed {
            if let Some(marker) = &reservation {
                release_par_marker(session, marker).await;
            }
            return Err(ceremony_too_large(provider_name));
        }
        // The redirect is only good with the ceremony stored: a session the
        // layer cannot store answers 500 in its place, before the user meets
        // `NoFlow` at the callback.
        session.must_persist().await;

        Ok((auth_url, csrf_state))
    }

    /// Begin an OAuth/OIDC login flow bound to a specific tenant.
    ///
    /// Same as [`begin_oauth_login`](Self::begin_oauth_login), against the
    /// global registration, but the ceremony is bound to `expected_tenant`:
    /// on callback,
    /// [`complete_oauth_login`](crate::authn::service::RequestAuthnService::complete_oauth_login)
    /// refuses to authenticate the session if the resolved
    /// `User.tenant_id` does not match. To use the tenant's own provider as
    /// well, see
    /// [`begin_oauth_login_with_tenant_provider`](Self::begin_oauth_login_with_tenant_provider),
    /// which takes the same arguments in the same order.
    ///
    /// Use this whenever the OAuth login URL is reached via a tenant-scoped
    /// route (subdomain, path-prefix, or query param); the application
    /// already knows which tenant the user is logging into, and the rail
    /// prevents a buggy claims→user resolver from silently authenticating
    /// the session into the wrong tenant when the same external email
    /// exists in two tenants.
    pub async fn begin_oauth_login_in_tenant(
        &self,
        provider_name: &str,
        options: &axess_factors::oauth::OAuthLoginOptions,
        expected_tenant: &crate::authn::ids::TenantId,
        session: &AuthSession,
    ) -> Result<(url::Url, String), OAuthError> {
        session.require_checked().await?;
        let provider = self.global_provider(provider_name)?;
        let tenant = CeremonyTenant {
            tenant: *expected_tenant,
            provider_from_tenant: false,
        };
        self.begin_with_provider(&provider, provider_name, options, Some(tenant), session)
            .await
    }

    /// Stash the in-flight OAuth ceremony on the session, in one write held
    /// to the session's custom-data cap; `false`, with the session as it
    /// was, when the ceremony does not fit. Custom data past the cap, stored
    /// under a higher one, is cleared first.
    ///
    /// Writes every key of an in-flight ceremony (`PKCE_VERIFIER`,
    /// `CSRF_STATE`, `NONCE`, `PROVIDER`, `STARTED`, `CEREMONY_TENANT`, and,
    /// when there is one, `PROVIDER_ISSUER` and `DPOP_KEY`) inside one
    /// [`AuthSession::mutate_custom`], after removing an earlier
    /// ceremony's keys ([`clear_for_begin`]), so a ceremony is in the
    /// session whole or not at all and "exactly these keys constitute an
    /// in-flight OAuth ceremony" is a property of this helper. A ceremony
    /// that passed the cap would be cleared with the rest of the bag when
    /// the session is written, and the callback would meet `NoFlow`. The
    /// set must stay in lockstep with the key list `clear_oauth_state`
    /// removes. A FAPI begin's PAR marker, reserved before the push
    /// ([`reserve_par_marker`](Self::reserve_par_marker)), is written again
    /// in the same write, naming the ceremony's `state`, so the marker and
    /// the ceremony it stands for are in the session together and the
    /// callback of another ceremony leaves the marker in place.
    ///
    /// `provider_issuer` is the provider's issuer, stored exactly as
    /// configured: `finish_oauth_login` compares it byte for byte with the
    /// issuer of the provider the callback resolves
    /// (`verify_provider_issuer_matches`), and any other spelling is a
    /// provider mismatch. It is `None` for a provider that names no issuer,
    /// and such a ceremony never finishes: the same check refuses every
    /// callback whose ceremony holds no issuer, recorded as a missing issuer
    /// and answered with `OAuthError::NoFlow`, whatever the provider
    /// advertises by then.
    async fn stash_oauth_ceremony(&self, session: &AuthSession, begun: StashedBegin<'_>) -> bool {
        use serde_json::Value;
        let now = self.inner.clock.now();
        let started = now.to_rfc3339_numeric_offset();
        session.clear_custom_past_cap().await;
        session
            .mutate_custom(move |obj| {
                clear_for_begin(obj, now);
                obj.insert(
                    oauth_keys::PKCE_VERIFIER.into(),
                    Value::String(begun.pkce_verifier),
                );
                obj.insert(
                    oauth_keys::CSRF_STATE.into(),
                    Value::String(begun.csrf_state.to_string()),
                );
                obj.insert(oauth_keys::NONCE.into(), Value::String(begun.nonce));
                obj.insert(
                    oauth_keys::PROVIDER.into(),
                    Value::String(begun.provider_name.to_string()),
                );
                obj.insert(oauth_keys::STARTED.into(), Value::String(started));
                if let Some(issuer) = begun.provider_issuer {
                    obj.insert(
                        oauth_keys::PROVIDER_ISSUER.into(),
                        Value::String(issuer.to_string()),
                    );
                }
                if let Some(key) = begun.dpop_key {
                    obj.insert(
                        oauth_keys::DPOP_KEY.into(),
                        Value::String(super::helpers::encode_dpop_key(key)),
                    );
                }
                obj.insert(
                    oauth_keys::CEREMONY_TENANT.into(),
                    begun_for(begun.tenant, begun.csrf_state),
                );
                if let Some(marker) = begun.par_marker {
                    obj.insert(oauth_keys::PAR_INFLIGHT.into(), marker);
                }
            })
            .await
            .is_some()
    }

    /// Reserve the single-use PAR marker for a FAPI begin about to push its
    /// request: one write of the session refuses the begin while an earlier
    /// begin's marker is live, and otherwise sets the marker, before
    /// anything is sent to the IdP. An earlier ceremony stays in place: the
    /// stash removes it in the write that adds the new one
    /// ([`stash_oauth_ceremony`](Self::stash_oauth_ceremony)), so a begin
    /// whose push fails leaves it for its callback, unless the custom data is
    /// past the cap, which clears all of it. The reservation is held
    /// to the session's limits as the stash is: a session with no room for
    /// the marker has none for the ceremony, and nothing is sent to the IdP.
    /// Returns the reservation, for
    /// [`release_par_marker`] to undo when the begin goes no further.
    ///
    /// The reservation holds within the session this request carries: two
    /// begins of one request, or begins of requests that follow one
    /// another. Two requests that carry the same cookie at once each hold
    /// their own copy of the session, and the write-back merges the copies,
    /// so both may push; the IdP enforces the single use of each
    /// `request_uri` across requests, and this marker is defence in depth.
    async fn reserve_par_marker(
        &self,
        session: &AuthSession,
        ceremony_timeout: std::time::Duration,
        provider_name: &str,
    ) -> Result<Reservation, OAuthError> {
        let now = self.inner.clock.now();
        let marker = par_marker(now, ceremony_timeout);
        let held = session.get_custom(oauth_keys::PAR_INFLIGHT).await;
        let reserved = if par_marker_is_live(held.as_ref(), now) {
            Some(None)
        } else {
            session.clear_custom_past_cap().await;
            session
                .mutate_custom(|obj| {
                    if par_marker_is_live(obj.get(oauth_keys::PAR_INFLIGHT), now) {
                        return None;
                    }
                    Some(obj.insert(oauth_keys::PAR_INFLIGHT.into(), marker.clone()))
                })
                .await
        };
        let Some(reserved) = reserved else {
            return Err(ceremony_too_large(provider_name));
        };
        let Some(replaced) = reserved else {
            tracing::warn!(
                provider = %super::super::logged_provider_name(provider_name),
                "refusing a PAR begin while an earlier pushed request of this session is in \
                 its single-use window; a begin is admitted again once the window ends"
            );
            return Err(OAuthError::ParInFlight);
        };
        Ok(Reservation { marker, replaced })
    }
}

/// The refusal of a begin whose ceremony the session has no room for.
fn ceremony_too_large(provider_name: &str) -> OAuthError {
    tracing::warn!(
        provider = %super::super::logged_provider_name(provider_name),
        "the OAuth ceremony does not fit in the session's custom data; the begin is refused"
    );
    OAuthError::CeremonyTooLarge
}

/// The PAR single-use marker of a begin at `now`:
/// `{"expires_at": "<RFC 3339>"}`.
///
/// The marker lives for the shorter of `ceremony_timeout` and 600 s.
/// A pushed request typically expires in about 90 s (RFC 9126), but the
/// authorization server decides; the cap keeps a misconfigured
/// `ceremony_timeout` (`6h`, say) from blocking the session's FAPI
/// begins for hours after a stale flow.
fn par_marker(
    now: axess_clock::Timestamp,
    ceremony_timeout: std::time::Duration,
) -> serde_json::Value {
    let lifetime = ceremony_timeout.min(std::time::Duration::from_secs(600));
    let expires_at = axess_clock::Until::after(now, lifetime);
    serde_json::json!({
        "expires_at": expires_at.to_timestamp().to_rfc3339_numeric_offset(),
    })
}

/// The marker a FAPI begin writes with its ceremony: the window `reserved`
/// holds, and the ceremony's `csrf_state` under [`PAR_MARKER_STATE`], so
/// that only that ceremony's callback removes the marker before the window
/// ends.
fn par_marker_of_ceremony(reserved: &serde_json::Value, csrf_state: &str) -> serde_json::Value {
    let mut marker = reserved.clone();
    if let Some(map) = marker.as_object_mut() {
        map.insert(
            PAR_MARKER_STATE.into(),
            serde_json::Value::String(csrf_state.to_owned()),
        );
    }
    marker
}

/// Undo `reservation`, that of a begin that goes no further, while the
/// session still holds its marker: the marker it replaced is put back, or
/// the marker is removed.
async fn release_par_marker(session: &AuthSession, reservation: &Reservation) {
    session
        .prune_custom(|obj| {
            if obj.get(oauth_keys::PAR_INFLIGHT) != Some(&reservation.marker) {
                return;
            }
            match &reservation.replaced {
                Some(earlier) => {
                    obj.insert(oauth_keys::PAR_INFLIGHT.into(), earlier.clone());
                }
                None => {
                    obj.remove(oauth_keys::PAR_INFLIGHT);
                }
            }
        })
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authn::{AuditContext, RequestAudit};
    use crate::testing::mock_authn::{MockFactorStore, MockIdentityStore};

    /// A live marker refuses a begin, and goes with no data past a lowered cap.
    #[tokio::test]
    async fn a_live_marker_refuses_a_begin_past_a_lowered_cap() {
        let service = AuthnService::builder(MockIdentityStore::new(), MockFactorStore::new())
            .with_clock(crate::testing::fixtures::test_clock())
            .build()
            .with_audit_context(RequestAudit::for_test(AuditContext::default()));
        let timeout = std::time::Duration::from_secs(600);
        for n in [10, 4_000] {
            let session = crate::testing::test_session();
            let first = service.reserve_par_marker(&session, timeout, "p").await;
            assert!(first.is_ok());
            {
                let mut guard = session.handle().0.write().await;
                guard.data.custom["cart"] = serde_json::json!("c".repeat(n));
                guard.custom_limits = crate::session::data::CustomLimits::cap(2_000);
            }
            let again = service.reserve_par_marker(&session, timeout, "p").await;
            assert!(matches!(again, Err(OAuthError::ParInFlight)), "{n}");
        }
    }
}
