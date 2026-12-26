//! Step 2 of the OAuth/OIDC login ceremony: `finish_oauth_login`.
//!
//! Handles the callback: validates state + PKCE + provider issuer,
//! exchanges the code for OIDC claims, and mints the claim-binding
//! lock that `complete_oauth_login` will verify.

use super::complete::claim_lock::Finished;
use super::helpers::{compute_claim_lock, is_valid_pkce_verifier};
use super::route::OAuthCallbackRoute;
use super::state::CeremonyTenant;
use super::tenant::CeremonyProvider;
use crate::authn::service::RequestAuthnService;
use crate::authn::{
    event::{AuthEventBuilder, AuthEventType, AuthFailureReason},
    factor::FactorKind,
    store::{FactorStore, IdentityStore},
};
use crate::session::extractor::AuthSession;
use subtle::ConstantTimeEq;

/// How the callback's `code`, `state` and `iss` arrived.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ResponseForm {
    /// As query or form parameters of the callback.
    Plain,
    /// Out of a verified JWT Secured Authorization Response (JARM); a
    /// provider that requires JARM refuses them any other way.
    Jarm,
}

/// The authorization response the callback carried.
#[derive(Clone, Copy)]
pub(super) struct AuthorizationResponse<'a> {
    /// The authorization code.
    pub(super) code: &'a str,
    /// The `state` the response echoes.
    pub(super) state: &'a str,
    /// The `iss` parameter (RFC 9207), or `None` when the response had
    /// none. It is always compared.
    pub(super) iss: Option<&'a str>,
    /// How the three arrived.
    pub(super) form: ResponseForm,
}

/// RFC 9207 §2.4: a present `iss` equals the provider's issuer by simple
/// string comparison (constant time here, as it is compared with a value an
/// attacker influences); an absent one is acceptable only when the provider
/// does not advertise that it sends one.
fn iss_parameter_acceptable(
    response_iss: Option<&str>,
    provider_issuer: Option<&str>,
    required: bool,
) -> bool {
    match (response_iss, provider_issuer) {
        (Some(got), Some(want)) => bool::from(got.as_bytes().ct_eq(want.as_bytes())),
        // A provider without an issuer has nothing to compare with.
        (Some(_), None) => false,
        (None, _) => !required,
    }
}

/// What `begin_oauth_login` stashed in the session and the code exchange
/// presents: the PKCE verifier, the nonce, and the DPoP key the pushed
/// authorization request named, when the ceremony stashed one.
struct StashedCeremony {
    verifier: String,
    nonce: String,
    dpop_key: Option<axess_factors::oauth::DpopKey>,
}

impl<I, F> RequestAuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// Complete an OAuth/OIDC login flow at the callback route `route`.
    ///
    /// The callback's `state` is compared with the ceremony's first, before
    /// anything else the callback carries is looked at. A callback with
    /// another state is refused as
    /// [`OAuthError::CsrfMismatch`](axess_factors::oauth::OAuthError::CsrfMismatch)
    /// with a `csrf_mismatch` audit row, on any callback route, and the
    /// ceremony stays in the session for the real callback: anyone can send
    /// a browser to the callback (a planted link, a top-level navigation the
    /// session cookie goes along with), and such a request must not end the
    /// login its user is still finishing at the identity provider. Every
    /// refusal after that ends the ceremony, as the callback it refuses
    /// carries the ceremony's own state.
    ///
    /// `route` is the redirect URI the callback arrived on, named by the
    /// registration it belongs to ([`OAuthCallbackRoute`]): the global
    /// registration's provider (the `{provider}` of a `/callback/{provider}`
    /// route), or a tenant's own (the `{tenant}` and `{provider}` of a
    /// `/callback/{tenant}/{provider}` route). It must be the route of the
    /// registration the login began with, the same provider name and the
    /// same tenant or none: an answer that comes back on another provider's
    /// redirect URI is a mix-up (the user was sent to one authorization
    /// server by another) and is refused as
    /// [`OAuthError::CsrfMismatch`](axess_factors::oauth::OAuthError::CsrfMismatch)
    /// before any code is exchanged, with a `provider_mismatch` audit row,
    /// and the ceremony is cleared. That covers a callback on another
    /// tenant's route for a provider of the same name, a callback on the
    /// global route for a login begun with a tenant's provider, and the
    /// reverse. RFC 9207 names one redirect URI per provider, checked
    /// against the provider the login began with, as the defence for an
    /// authorization server that sends no `iss`; this is that check.
    /// Register one redirect URI per provider at each IdP, and one per
    /// tenant for a provider a tenant brings, for it to hold.
    ///
    /// `iss` is the `iss` query (or form) parameter of the callback, or
    /// `None` when the response had none. A present `iss` must equal the
    /// issuer of the provider the flow began with, exactly; a different one
    /// is refused as a CSRF mismatch too. A missing `iss` is refused when the
    /// provider's metadata advertises
    /// `authorization_response_iss_parameter_supported`, and accepted when it
    /// does not.
    ///
    /// On success the ceremony is cleared, the login attempt is recorded,
    /// and only then is a claim lock bound to the provider, the subject and
    /// this session left for
    /// [`complete_oauth_login`](Self::complete_oauth_login): a finish whose
    /// audit row cannot be written fails with
    /// [`OAuthError::AuditStore`](axess_factors::oauth::OAuthError::AuditStore)
    /// and leaves no lock.
    #[tracing::instrument(
        skip(self, route, code, state, iss, session),
        fields(
            callback_provider = %super::super::logged_provider_name(route.provider()),
            callback_tenant = ?route.tenant(),
        )
    )]
    pub async fn finish_oauth_login(
        &self,
        route: OAuthCallbackRoute<'_>,
        code: &str,
        state: &str,
        iss: Option<&str>,
        session: &AuthSession,
    ) -> Result<axess_factors::oauth::OAuthClaims, axess_factors::oauth::OAuthError> {
        self.finish_oauth_login_checked(
            route,
            AuthorizationResponse {
                code,
                state,
                iss,
                form: ResponseForm::Plain,
            },
            None,
            session,
        )
        .await
    }

    /// The shared body of the finish forms. `route` is the route the
    /// callback arrived on; it must be the ceremony's. `response` is the
    /// authorization response and how it arrived. `resolved` is the
    /// ceremony's provider when the caller already resolved it (the JARM
    /// form, to verify the response with it); otherwise it is resolved here,
    /// once.
    pub(super) async fn finish_oauth_login_checked(
        &self,
        route: OAuthCallbackRoute<'_>,
        response: AuthorizationResponse<'_>,
        resolved: Option<CeremonyProvider>,
        session: &AuthSession,
    ) -> Result<axess_factors::oauth::OAuthClaims, axess_factors::oauth::OAuthError> {
        use crate::validation::MAX_OAUTH_PARAM_BYTES;
        use axess_factors::oauth::OAuthError;

        session.require_checked().await?;
        let AuthorizationResponse {
            code,
            state,
            iss,
            form,
        } = response;
        // Reject oversized callback parameters before processing.
        if code.len() > MAX_OAUTH_PARAM_BYTES
            || state.len() > MAX_OAUTH_PARAM_BYTES
            || iss.is_some_and(|iss| iss.len() > MAX_OAUTH_PARAM_BYTES)
            || route.provider().len() > MAX_OAUTH_PARAM_BYTES
        {
            return Err(OAuthError::InvalidParameter);
        }

        // Read before the exchange: a logout from the provider from here on
        // is about the login this callback brings.
        let received_at = self.inner.clock.now();
        let (stored_csrf, stored_nonce, stored_verifier, provider_name) =
            read_stashed_ceremony(session).await?;
        // The state first: until it matches, the callback is a request anyone
        // can have the browser send, and nothing it carries may end the
        // ceremony. A mix-up carries the ceremony's own state, so the route
        // check that follows still refuses it, and ends the ceremony.
        self.refuse_another_state(state, &stored_csrf, &provider_name, session)
            .await?;
        // The tenant that login was begun for, read once: a login begun on
        // the session from here on is another one, and changes nothing here.
        let binding = self
            .ceremony_binding(&stored_csrf, &provider_name, session)
            .await?;
        self.refuse_another_registrations_callback(route, &provider_name, binding, session)
            .await?;
        // The provider the ceremony began with, resolved once: the expiry
        // check reads its timeout, the exchange runs against it.
        let CeremonyProvider { provider, kind } = match resolved {
            Some(resolved) => resolved,
            None => {
                self.finish_provider(binding, &provider_name, session)
                    .await?
            }
        };
        self.refuse_invalid_pkce_verifier(&stored_verifier, &provider_name, session)
            .await?;
        let stashed_dpop_key = self.stashed_dpop_key(&provider_name, session).await?;

        if self
            .is_oauth_expired(session, &provider_name, provider.ceremony_timeout())
            .await
        {
            self.record_oauth_failure_and_clear(
                AuthFailureReason::CeremonyExpired,
                &provider_name,
                session,
            )
            .await?;
            return Err(OAuthError::Expired);
        }

        // Cycle session ID immediately after successful CSRF/nonce validation
        // to prevent session fixation during the OAuth callback window.
        self.name_registry(session).await;
        session.regenerate().await;

        // Anti-confused-deputy rail: the issuer the begin-side stashed
        // must match the issuer of the provider whose callback we're
        // handling. See helper for the full argument.
        self.verify_provider_issuer_matches(&provider, &provider_name, session)
            .await?;

        self.check_authorization_response_form(&provider, &provider_name, iss, form, session)
            .await?;

        let mut claims = self
            .exchange_code_for_login(
                &provider,
                &provider_name,
                code,
                StashedCeremony {
                    verifier: stored_verifier,
                    nonce: stored_nonce.clone(),
                    dpop_key: stashed_dpop_key,
                },
                session,
            )
            .await?;
        // The provider verified the ID token's nonce against this one, so
        // they are equal; a provider that does not fill the field still
        // returns the login's nonce for the caller to store.
        claims.nonce.get_or_insert(stored_nonce);

        let finished = Finished {
            at: received_at,
            issuer: provider.issuer().map(str::to_owned),
            binding,
            kind,
        };
        self.seal_finished_login(&provider_name, &claims, finished, session)
            .await?;

        Ok(claims)
    }

    /// The tenant the ceremony with `csrf_state` was begun for. A session that
    /// does not say is refused, recorded and the ceremony cleared: it is never
    /// taken for a login of no tenant.
    pub(super) async fn ceremony_binding(
        &self,
        csrf_state: &str,
        provider_name: &str,
        session: &AuthSession,
    ) -> Result<Option<CeremonyTenant>, axess_factors::oauth::OAuthError> {
        match super::state::ceremony_tenant(csrf_state, session).await {
            Ok(binding) => Ok(binding),
            Err(super::state::UnreadableBinding) => {
                tracing::warn!(
                    provider = %super::super::logged_provider_name(provider_name),
                    "the ceremony's tenant binding does not read at the callback"
                );
                self.record_oauth_failure_and_clear(
                    AuthFailureReason::CeremonyTenantUnknown,
                    provider_name,
                    session,
                )
                .await?;
                Err(axess_factors::oauth::OAuthError::NoFlow)
            }
        }
    }

    /// The provider the ceremony named, resolved for its tenant binding when
    /// it has one. A provider that does not resolve (removed since the
    /// begin, its tenant's store unreachable, its discovery failed) is
    /// recorded and the ceremony cleared, like every other failure of the
    /// callback.
    pub(super) async fn finish_provider(
        &self,
        binding: Option<CeremonyTenant>,
        provider_name: &str,
        session: &AuthSession,
    ) -> Result<CeremonyProvider, axess_factors::oauth::OAuthError> {
        match self
            .ceremony_provider(binding, provider_name, session)
            .await
        {
            Ok(resolved) => Ok(resolved),
            Err(e) => {
                tracing::warn!(
                    provider = %super::super::logged_provider_name(provider_name),
                    error = %e,
                    "the ceremony's provider does not resolve at the callback"
                );
                self.record_oauth_failure_and_clear(
                    AuthFailureReason::ProviderUnavailable,
                    provider_name,
                    session,
                )
                .await?;
                Err(e)
            }
        }
    }

    /// Refuse a callback whose `state` is not the ceremony's, recording the
    /// failure as a CSRF mismatch and leaving the ceremony in place. Until
    /// the state matches, the callback is a request anyone can have the
    /// browser send (a planted link, a top-level navigation the session
    /// cookie goes along with), and ending the ceremony on it would cancel
    /// the login its user is still finishing at the identity provider. The
    /// state is compared in constant time.
    async fn refuse_another_state(
        &self,
        state: &str,
        stored_csrf: &str,
        provider_name: &str,
        session: &AuthSession,
    ) -> Result<(), axess_factors::oauth::OAuthError> {
        if bool::from(state.as_bytes().ct_eq(stored_csrf.as_bytes())) {
            return Ok(());
        }
        tracing::warn!(
            provider = %super::super::logged_provider_name(provider_name),
            "the callback's state is not this ceremony's; refusing and keeping the ceremony"
        );
        self.record_oauth_failure(AuthFailureReason::CsrfMismatch, provider_name, session)
            .await?;
        Err(axess_factors::oauth::OAuthError::CsrfMismatch)
    }

    /// Refuse a callback that arrived on another registration's redirect URI
    /// than the one the ceremony began with: another provider name, another
    /// tenant's provider of the same name, the global route for a tenant's
    /// provider, or a tenant's route for the global one. This is the mix-up
    /// RFC 9207 names, where one authorization server sends the browser on
    /// to another and the honest server's code would be exchanged at the
    /// first. Refused before the code is exchanged, recorded as a provider
    /// mismatch, and the ceremony cleared.
    async fn refuse_another_registrations_callback(
        &self,
        route: OAuthCallbackRoute<'_>,
        provider_name: &str,
        binding: Option<CeremonyTenant>,
        session: &AuthSession,
    ) -> Result<(), axess_factors::oauth::OAuthError> {
        use axess_factors::oauth::OAuthError;

        if route.is_route_of(provider_name, binding) {
            return Ok(());
        }
        // The callback's name is the request's text: written escaped and
        // cut, as the span of the entry point carries it, so it cannot
        // forge a log line or fill one. The tenant is a parsed id.
        let callback_provider = super::super::logged_provider_name(route.provider());
        tracing::warn!(
            provider = %super::super::logged_provider_name(provider_name),
            callback_provider = %callback_provider,
            callback_tenant = ?route.tenant(),
            "the callback arrived at another registration's redirect URI than the login \
             began with; refusing the mix-up before the code is exchanged"
        );
        self.record_oauth_failure_and_clear(
            AuthFailureReason::ProviderMismatch,
            provider_name,
            session,
        )
        .await?;
        Err(OAuthError::CsrfMismatch)
    }

    /// Refuse a stashed PKCE verifier outside RFC 7636, recording the
    /// failure and clearing the ceremony.
    async fn refuse_invalid_pkce_verifier(
        &self,
        stored_verifier: &str,
        provider_name: &str,
        session: &AuthSession,
    ) -> Result<(), axess_factors::oauth::OAuthError> {
        use axess_factors::oauth::OAuthError;

        // Validate the stashed PKCE code_verifier locally before
        // we waste the AS round-trip. RFC 7636 §4.1 fixes the alphabet
        // (`unreserved` = ALPHA / DIGIT / "-" / "." / "_" / "~") and
        // length (43..=128). A verifier outside the spec means session
        // tampering or a bug in `begin_oauth_login`; either way the AS
        // would reject the exchange anyway.
        if !is_valid_pkce_verifier(stored_verifier) {
            tracing::warn!(
                provider = %super::super::logged_provider_name(provider_name),
                verifier_len = stored_verifier.len(),
                "stashed PKCE code_verifier failed RFC 7636 §4.1 validation"
            );
            self.record_oauth_failure_and_clear(
                AuthFailureReason::PkceVerifierInvalid,
                provider_name,
                session,
            )
            .await?;
            return Err(OAuthError::InvalidParameter);
        }
        Ok(())
    }

    /// The DPoP key the ceremony stashed, if it stashed one.
    async fn stashed_dpop_key(
        &self,
        provider_name: &str,
        session: &AuthSession,
    ) -> Result<Option<axess_factors::oauth::DpopKey>, axess_factors::oauth::OAuthError> {
        use axess_factors::oauth::{OAuthError, StoredDpopKeyError, keys as oauth_keys};

        // The DPoP key the pushed authorization request named, when the
        // provider binds tokens; the token request must present the same
        // key. A stash that is not read is a ceremony an old release began,
        // tampering or a bug, and is refused as a malformed verifier is; the
        // log says which.
        match session.get_custom(oauth_keys::DPOP_KEY).await {
            None => Ok(None),
            Some(value) => match value
                .as_str()
                .ok_or(StoredDpopKeyError::Malformed)
                .and_then(super::helpers::decode_dpop_key)
            {
                Ok(key) => Ok(Some(key)),
                Err(error) => {
                    tracing::warn!(
                        provider = %super::super::logged_provider_name(provider_name),
                        %error,
                        "the DPoP key of a login in progress is not read; the login is refused"
                    );
                    self.record_oauth_failure_and_clear(
                        AuthFailureReason::DpopKeyInvalid,
                        provider_name,
                        session,
                    )
                    .await?;
                    Err(OAuthError::InvalidParameter)
                }
            },
        }
    }

    /// Refuse an authorization response in a form the provider does not
    /// accept: a plain response where it requires JARM, or an `iss` that
    /// does not match.
    async fn check_authorization_response_form(
        &self,
        provider: &std::sync::Arc<dyn axess_factors::oauth::OAuthProvider>,
        provider_name: &str,
        iss: Option<&str>,
        form: ResponseForm,
        session: &AuthSession,
    ) -> Result<(), axess_factors::oauth::OAuthError> {
        use axess_factors::oauth::OAuthError;

        if provider.authorization_response_jwt_required() && form != ResponseForm::Jarm {
            tracing::warn!(
                provider = %super::super::logged_provider_name(provider_name),
                "plain authorization response for a provider that requires JARM; refusing"
            );
            self.record_oauth_failure_and_clear(
                AuthFailureReason::ProviderMismatch,
                provider_name,
                session,
            )
            .await?;
            return Err(OAuthError::InvalidParameter);
        }

        self.verify_response_iss(provider, provider_name, iss, session)
            .await
    }

    /// Exchange the code at the provider, recording and clearing the ceremony
    /// when the exchange fails.
    async fn exchange_code_for_login(
        &self,
        provider: &std::sync::Arc<dyn axess_factors::oauth::OAuthProvider>,
        provider_name: &str,
        code: &str,
        stashed: StashedCeremony,
        session: &AuthSession,
    ) -> Result<axess_factors::oauth::OAuthClaims, axess_factors::oauth::OAuthError> {
        use axess_factors::oauth::OAuthError;

        let StashedCeremony {
            verifier,
            nonce,
            dpop_key: stashed_dpop_key,
        } = stashed;
        // A provider that binds tokens to a DPoP key presents the key the
        // begin stashed (and a pushed request named); the claims carry it
        // back. A ceremony begun without one (the provider started binding
        // between begin and callback, after a rediscovery) is refused and
        // restarts: a key improvised here was never named to the server.
        let dpop_key = match (provider.binds_to_dpop(), stashed_dpop_key) {
            (true, Some(key)) => Some(key),
            (true, None) => {
                tracing::warn!(
                    provider = %super::super::logged_provider_name(provider_name),
                    "the provider binds tokens to a DPoP key and the ceremony has none; \
                     the login restarts"
                );
                self.record_oauth_failure_and_clear(
                    AuthFailureReason::DpopKeyInvalid,
                    provider_name,
                    session,
                )
                .await?;
                return Err(OAuthError::InvalidParameter);
            }
            (false, _) => None,
        };
        let signer = dpop_key
            .as_ref()
            .map(|key| axess_factors::oauth::DpopSigner {
                key,
                rng: &*self.inner.rng,
            });

        match provider.exchange_code(code, verifier, nonce, signer).await {
            Ok(c) => Ok(c),
            Err(e) => {
                // Log the original error server-side but return a generic error
                // to prevent leaking provider-specific details to the caller.
                tracing::error!(
                    provider = %super::super::logged_provider_name(provider_name),
                    error = %e,
                    "OAuth token exchange failed"
                );
                self.record_oauth_failure_and_clear(
                    AuthFailureReason::TokenExchange,
                    provider_name,
                    session,
                )
                .await?;
                Err(OAuthError::TokenExchange(
                    "token exchange failed".to_string(),
                ))
            }
        }
    }

    /// After a successful exchange: clear the ceremony state, audit the
    /// login attempt, and only then stash the claim-binding lock, so a
    /// finish whose row could not be written leaves no lock that
    /// `complete_oauth_login` would accept. A lock that does not fit in the
    /// session's custom data is refused as
    /// [`OAuthError::NoFlow`](axess_factors::oauth::OAuthError::NoFlow):
    /// the login could not be completed without it. `finished`, what the
    /// completion has to know of the login, is one value with the lock.
    async fn seal_finished_login(
        &self,
        provider_name: &str,
        claims: &axess_factors::oauth::OAuthClaims,
        finished: Finished,
        session: &AuthSession,
    ) -> Result<(), axess_factors::oauth::OAuthError> {
        use axess_factors::oauth::{OAuthError, keys as oauth_keys};

        // Attribution: the local user is not resolved until
        // `complete_oauth_login`, whose row names it; the IdP subject is the
        // IdP's identifier and never a local user id, even when it parses as
        // one (a row under a foreign subject would attribute the login to
        // whatever local user shares that id). The tenant is the one the
        // begin bound the ceremony to, when it did; a row with no tenant is
        // a platform row that every tenant's `include_unscoped` query sees.
        let tenant = finished.binding.map(|binding| binding.tenant);
        let kind = finished.kind.clone();
        // Tenant and kind go with the ceremony: `finished` holds both.
        self.clear_oauth_state(session).await;
        self.emit_audit(
            AuthEventBuilder::success(AuthEventType::LoginAttempt)
                .maybe_attributed_to(None, tenant.as_ref())
                .with_factor(FactorKind::Federated(kind)),
        )
        .await
        .map_err(|e| OAuthError::AuditStore(e.to_string()))?;

        // The claim-binding lock, after the ceremony state is cleared so it
        // survives into the application's claims-to-user resolver and the
        // `complete_oauth_login` that follows, and after the row above, so
        // only a recorded finish leaves one. It binds the provider, the
        // subject the IdP attested and this session (`compute_claim_lock`);
        // `complete_oauth_login` recomputes it from its own arguments and
        // refuses a missing or different lock, which defeats a handler that
        // skips this method and passes claims of its own making.
        let lock = compute_claim_lock(provider_name, &claims.subject, session).await;
        let finished = finished.to_value(&lock);
        if session
            .mutate_custom(move |obj| {
                obj.insert(oauth_keys::CLAIM_LOCK.into(), finished);
            })
            .await
            .is_none()
        {
            tracing::warn!(
                provider = %super::super::logged_provider_name(provider_name),
                "the claim lock does not fit in the session's custom data; \
                 the login cannot be completed"
            );
            return Err(OAuthError::NoFlow);
        }
        Ok(())
    }

    /// RFC 9207: the `iss` parameter of the authorization response names the
    /// server that issued the code, which defeats a mix-up that the session
    /// state alone does not. A mismatch is recorded, the ceremony cleared, and
    /// the callback refused as a CSRF mismatch.
    async fn verify_response_iss(
        &self,
        provider: &std::sync::Arc<dyn axess_factors::oauth::OAuthProvider>,
        provider_name: &str,
        response_iss: Option<&str>,
        session: &AuthSession,
    ) -> Result<(), axess_factors::oauth::OAuthError> {
        if iss_parameter_acceptable(
            response_iss,
            provider.issuer(),
            provider.authorization_response_iss_required(),
        ) {
            return Ok(());
        }
        tracing::warn!(
            provider = %super::super::logged_provider_name(provider_name),
            "authorization response `iss` does not match the provider's issuer; refusing"
        );
        self.record_oauth_failure_and_clear(
            AuthFailureReason::ProviderMismatch,
            provider_name,
            session,
        )
        .await?;
        Err(axess_factors::oauth::OAuthError::CsrfMismatch)
    }

    /// Verify the callback's provider issuer matches what
    /// `begin_oauth_login` stashed (anti-confused-deputy rail).
    ///
    /// Without this check an attacker who compromises Provider A
    /// could replay a valid `state` value from a Provider A
    /// authorization request at Provider B's callback endpoint, since
    /// the begin-side stash of `(provider, csrf_state)` survives
    /// across providers because the session is the same. We pin the
    /// callback's provider to the begin-side issuer URL so a
    /// cross-provider `state` replay reaches an issuer inequality and is
    /// rejected as `CsrfMismatch`. The two are compared exactly as
    /// configured, as the ID token's `iss` is: a trailing slash, a default
    /// port written out or the host's case make another issuer.
    ///
    /// **Fails closed** when the issuer is missing from the session
    /// (old session, mid-flow library upgrade that didn't stash the
    /// issuer, tampering): rejected as `NoFlow` rather than
    /// silently letting the callback through. Both branches go
    /// through `record_oauth_failure_and_clear` so the SOC sees the
    /// rejection and the session-side ceremony state is released
    /// for the next `begin_oauth_login`.
    async fn verify_provider_issuer_matches(
        &self,
        provider: &std::sync::Arc<dyn axess_factors::oauth::OAuthProvider>,
        provider_name: &str,
        session: &AuthSession,
    ) -> Result<(), axess_factors::oauth::OAuthError> {
        use axess_factors::oauth::{OAuthError, keys as oauth_keys};

        let stored_provider_issuer = session
            .get_custom(oauth_keys::PROVIDER_ISSUER)
            .await
            .and_then(|v| v.as_str().map(|s| s.to_string()));
        match stored_provider_issuer {
            Some(stored_issuer) => {
                if provider.issuer() != Some(stored_issuer.as_str()) {
                    self.record_oauth_failure_and_clear(
                        AuthFailureReason::ProviderMismatch,
                        provider_name,
                        session,
                    )
                    .await?;
                    return Err(OAuthError::CsrfMismatch);
                }
                Ok(())
            }
            None => {
                self.record_oauth_failure_and_clear(
                    AuthFailureReason::MissingIssuer,
                    provider_name,
                    session,
                )
                .await?;
                Err(OAuthError::NoFlow)
            }
        }
    }
}

/// The strings `begin_oauth_login` stashed in the session, in this order:
/// the CSRF state, the nonce, the PKCE verifier and the provider name. Any
/// one missing means there is no ceremony to finish.
async fn read_stashed_ceremony(
    session: &AuthSession,
) -> Result<(String, String, String, String), axess_factors::oauth::OAuthError> {
    use axess_factors::oauth::{OAuthError, keys as oauth_keys};

    let get_str = |v: serde_json::Value| v.as_str().map(|s| s.to_string());

    let stored_csrf = session
        .get_custom(oauth_keys::CSRF_STATE)
        .await
        .and_then(get_str)
        .ok_or(OAuthError::NoFlow)?;
    let stored_nonce = session
        .get_custom(oauth_keys::NONCE)
        .await
        .and_then(get_str)
        .ok_or(OAuthError::NoFlow)?;
    let stored_verifier = session
        .get_custom(oauth_keys::PKCE_VERIFIER)
        .await
        .and_then(get_str)
        .ok_or(OAuthError::NoFlow)?;
    // Read before the PKCE validation that follows, so the warn!/record
    // failure paths can attribute the failure to a provider.
    let provider_name = session
        .get_custom(oauth_keys::PROVIDER)
        .await
        .and_then(get_str)
        .ok_or(OAuthError::NoFlow)?;
    Ok((stored_csrf, stored_nonce, stored_verifier, provider_name))
}

#[cfg(test)]
mod overtaken_tests;
#[cfg(test)]
mod seal_tests;

#[cfg(test)]
mod tests {
    use super::iss_parameter_acceptable;

    #[test]
    fn the_iss_parameter_rule() {
        let want = Some("https://idp.example");
        assert!(iss_parameter_acceptable(
            Some("https://idp.example"),
            want,
            true
        ));
        assert!(!iss_parameter_acceptable(
            Some("https://evil.example"),
            want,
            false
        ));
        assert!(!iss_parameter_acceptable(
            Some("https://idp.example/"),
            want,
            false
        ));
        assert!(!iss_parameter_acceptable(Some("x"), None, false));
        assert!(!iss_parameter_acceptable(None, want, true));
        assert!(iss_parameter_acceptable(None, want, false));
    }
}
