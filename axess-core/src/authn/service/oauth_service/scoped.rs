//! The by-name OAuth helpers, resolved the way the login resolves.
//!
//! A login begun with `begin_oauth_login` runs against the global
//! registration; one begun with `begin_oauth_login_with_tenant_provider` runs against the
//! tenant's provider, and its callback finds that provider from the tenant the
//! server stored in the session. The helpers that follow the login (refresh,
//! userinfo, revocation, the RP-Initiated Logout URL, DPoP proofs) take the
//! same choice here. None of them has a form on the service that takes a
//! provider by its name alone: a name is unique only inside one tenant's
//! providers or the global registration, and a token sent to the wrong one
//! of two providers of a name is disclosed to it. Every helper is called on
//! a [`ScopedOAuth`], which reads the tenant's provider when it has a
//! tenant, and the global registration otherwise. A scope taken from a
//! session that logged in through a tenant's provider reads that provider
//! and nothing else: any other name, a global provider's included, is
//! unknown under it.

use crate::authn::factor::FederatedProvider;
use crate::authn::ids::{TenantId, UserId};
use crate::authn::service::{AuthnService, RequestAuthnService};
use crate::authn::store::{FactorStore, IdentityStore};
use crate::session::extractor::AuthSession;
use axess_factors::oauth::{OAuthError, OAuthProvider, keys as oauth_keys};
use std::sync::Arc;

/// Where a by-name helper looks for its provider.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
enum Source {
    /// The global registration.
    #[default]
    Global,
    /// The tenant's provider.
    Tenant {
        tenant: TenantId,
        /// When set, the scope reaches only the tenant's provider of this
        /// name, and every other name is unknown under it: a session logged
        /// in through one provider says nothing about another, and a global
        /// provider of the other name is never read in its stead.
        only: Option<String>,
    },
    /// No provider: the session's login-tenant record is present but does
    /// not read, so neither the tenant's provider nor the global registration
    /// may stand in for it.
    Refused,
}

/// Where a scope reads the provider of one name.
enum Lookup<'s> {
    /// The tenant's provider of that name.
    Tenant(&'s TenantId),
    /// The global registration.
    Global,
    /// Nowhere: the scope is refused, or bound to another provider's name.
    Nowhere,
}

/// Where a by-name helper looks for its provider, and whom its audit rows
/// are attributed to.
#[derive(Debug, Clone, Default)]
pub(crate) struct Scope {
    source: Source,
    /// The local user the helpers act for, named on their audit rows.
    user: Option<UserId>,
    /// The tenant the audit rows belong to. Set with `tenant` by
    /// `oauth_in_tenant`, and from the session by `oauth_for_session` and
    /// `oauth_global_for_session`; a row with neither is a platform row that
    /// every tenant's `include_unscoped` query sees.
    audit_tenant: Option<TenantId>,
}

impl Scope {
    pub(crate) fn global() -> Self {
        Self::default()
    }

    /// The scope of a ceremony bound to a tenant: that tenant's provider of
    /// `name` when the binding says the provider comes from the tenant, the
    /// global registration otherwise. Its audit rows belong to the tenant.
    pub(super) fn ceremony(binding: super::login::CeremonyTenant, name: &str) -> Self {
        Self {
            source: if binding.provider_from_tenant {
                Source::Tenant {
                    tenant: binding.tenant,
                    only: Some(name.to_string()),
                }
            } else {
                Source::Global
            },
            user: None,
            audit_tenant: Some(binding.tenant),
        }
    }

    /// The scope a session's login-tenant record names. Absent, the global
    /// registration; present and well-formed, that tenant's provider of that
    /// name; present but malformed, an empty provider name included, a
    /// refusing scope, never a quiet fallback to the global provider.
    pub(crate) fn from_login_tenant(value: Option<&serde_json::Value>) -> Self {
        let Some(value) = value else {
            return Self::global();
        };
        match crate::session::data::read_login_tenant(value) {
            Some((tenant, provider)) => Self {
                source: Source::Tenant {
                    tenant,
                    only: Some(provider),
                },
                ..Self::global()
            },
            _ => Self::refused(),
        }
    }

    /// The scope of a session that could not be checked: whose login it
    /// stands for is not known, so it reaches no provider.
    pub(crate) fn refused() -> Self {
        Self {
            source: Source::Refused,
            ..Self::global()
        }
    }

    fn tenant(&self) -> Option<&TenantId> {
        match &self.source {
            Source::Tenant { tenant, .. } => Some(tenant),
            Source::Global | Source::Refused => None,
        }
    }

    /// Where the provider `name` is read under this scope.
    fn lookup(&self, name: &str) -> Lookup<'_> {
        match &self.source {
            Source::Global => Lookup::Global,
            Source::Tenant { tenant, only } if only.as_deref().is_none_or(|o| o == name) => {
                Lookup::Tenant(tenant)
            }
            Source::Tenant { .. } | Source::Refused => Lookup::Nowhere,
        }
    }

    /// `(user, tenant)` for the audit rows of a helper under this scope.
    pub(crate) fn attribution(&self) -> (Option<&UserId>, Option<&TenantId>) {
        (self.user.as_ref(), self.audit_tenant.as_ref())
    }
}

impl<I, F> AuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// The provider `name` under `scope`: the tenant's when the scope has a
    /// tenant for that name, the global registration's under a global scope,
    /// and none under a refusing scope or a tenant scope bound to another
    /// name.
    pub(crate) async fn scoped_provider(
        &self,
        scope: &Scope,
        name: &str,
    ) -> Result<Arc<dyn OAuthProvider>, OAuthError> {
        let unknown = || super::unknown_provider(name);
        match scope.lookup(name) {
            Lookup::Tenant(tenant) => self
                .tenant_oauth_provider(tenant, name)
                .await?
                .ok_or_else(unknown),
            Lookup::Global => self
                .inner
                .oauth_providers
                .load()
                .get(name)
                .cloned()
                .ok_or_else(unknown),
            Lookup::Nowhere => Err(unknown()),
        }
    }

    /// [`scoped_provider`](Self::scoped_provider) with the kind the rows of a
    /// call through it record, both from one read: one snapshot of the
    /// global registration, or one call to the tenant source
    /// ([`provider_with_kind`](crate::federation::oauth_tenant::TenantOAuthProviders::provider_with_kind)).
    /// Read apart, a reload between the two reads would have a row name a
    /// kind the provider called was not configured with.
    pub(crate) async fn scoped_provider_with_kind(
        &self,
        scope: &Scope,
        name: &str,
    ) -> Result<(Arc<dyn OAuthProvider>, FederatedProvider), OAuthError> {
        let unknown = || super::unknown_provider(name);
        match scope.lookup(name) {
            Lookup::Tenant(tenant) => match &self.inner.tenant_oauth_providers {
                Some(source) => source
                    .provider_with_kind(tenant, name)
                    .await?
                    .ok_or_else(unknown),
                None => Err(unknown()),
            },
            Lookup::Global => {
                let registry = self.inner.oauth_providers.load();
                let provider = registry.get(name).cloned().ok_or_else(unknown)?;
                Ok((provider, registry.provider_kind(name)))
            }
            Lookup::Nowhere => Err(unknown()),
        }
    }
}

impl<I, F> AuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// The kind the rows and the session record for the provider `name`
    /// under `scope`: the tenant's provider's when the scope has a tenant for
    /// that name, the global registration's under a global scope, and
    /// `Custom(name)` where the scope reads no provider of that name.
    pub(crate) async fn scoped_provider_kind(
        &self,
        scope: &Scope,
        name: &str,
    ) -> FederatedProvider {
        match scope.lookup(name) {
            Lookup::Tenant(tenant) => match &self.inner.tenant_oauth_providers {
                Some(source) => source.provider_kind(tenant, name).await,
                None => FederatedProvider::Custom(name.to_string()),
            },
            Lookup::Global => self.inner.oauth_providers.load().provider_kind(name),
            Lookup::Nowhere => FederatedProvider::Custom(name.to_string()),
        }
    }

    /// The kind a failure row records before the name `name` resolved: a
    /// configured kind, which is the configuration's and not the caller's
    /// text, as it is; `Custom` of the name otherwise, escaped and cut as a
    /// span carries it, since until it resolves the name is only the
    /// caller's text.
    pub(crate) async fn unresolved_provider_kind(
        &self,
        scope: &Scope,
        name: &str,
    ) -> FederatedProvider {
        match self.scoped_provider_kind(scope, name).await {
            FederatedProvider::Custom(_) => {
                FederatedProvider::Custom(super::logged_provider_name(name))
            }
            configured => configured,
        }
    }
}

impl<I, F> RequestAuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// The OAuth helpers for `tenant`'s providers.
    ///
    /// Use it where the tenant is known without a session: a background
    /// refresh keyed by a stored tenant id. The tenant must come from
    /// something the server established, never from a request body.
    pub fn oauth_in_tenant(&self, tenant: &TenantId) -> ScopedOAuth<'_, I, F> {
        ScopedOAuth {
            authn: self,
            scope: Scope {
                source: Source::Tenant {
                    tenant: *tenant,
                    only: None,
                },
                user: None,
                audit_tenant: Some(*tenant),
            },
        }
    }

    /// The OAuth helpers for the global registration, whatever a session
    /// logged in through.
    ///
    /// Use it where there is neither a session nor a tenant: a job that
    /// revokes a stored token of a provider every tenant shares. A request
    /// that holds a session uses
    /// [`oauth_for_session`](Self::oauth_for_session), which reads the
    /// tenant's provider when the login used one; the global registration
    /// read for such a session would send its token to another provider of
    /// the same name. A request of a session that logged in through a
    /// tenant's provider and means a global provider says so with
    /// [`oauth_global_for_session`](Self::oauth_global_for_session): the
    /// session's own scope reaches no other provider. The audit rows of the
    /// helpers carry no user and no tenant unless
    /// [`ScopedOAuth::attributed_to`] names one.
    pub fn oauth_global(&self) -> ScopedOAuth<'_, I, F> {
        ScopedOAuth {
            authn: self,
            scope: Scope::global(),
        }
    }

    /// The OAuth helpers for the global registration, whose audit rows
    /// name the user and the tenant of `session`.
    ///
    /// Use it where a request of a session that logged in through a
    /// tenant's provider calls a provider of the global registration, one
    /// every tenant shares: the session's own scope
    /// ([`oauth_for_session`](Self::oauth_for_session)) reaches only the
    /// provider its login ran against, and the rows of
    /// [`oauth_global`](Self::oauth_global) name no tenant, so a tenant's own
    /// audit query, which leaves out rows of no tenant unless it asks for
    /// them, would not show the call. The provider is read from the global
    /// registration, whatever the session logged in through; only the rows
    /// follow the session, as those of `oauth_for_session` do.
    pub async fn oauth_global_for_session(&self, session: &AuthSession) -> ScopedOAuth<'_, I, F> {
        ScopedOAuth {
            authn: self,
            scope: Scope {
                user: session.user_id().await,
                audit_tenant: session.tenant_id().await,
                ..Scope::global()
            },
        }
    }

    /// The OAuth helpers for the provider `session` logged in through.
    ///
    /// When the session's login was begun with
    /// [`begin_oauth_login_with_tenant_provider`](crate::authn::service::AuthnService::begin_oauth_login_with_tenant_provider),
    /// the helpers resolve that provider from the tenant the server recorded
    /// at login, and that provider only: any other name answers
    /// [`OAuthError::UnknownProvider`], a provider of the global registration
    /// included, since the session's token was issued by the tenant's
    /// identity provider and is not for another. Call
    /// [`oauth_global_for_session`](Self::oauth_global_for_session) for the
    /// global registration, which keeps the session's user and tenant on
    /// the rows. For
    /// a login begun with `begin_oauth_login`, or a session that has no OAuth
    /// login, the helpers read the global registration. A login-tenant
    /// record that does not read (a tenant that is not an id, a provider
    /// name that is missing or empty) refuses every name
    /// ([`ScopedOAuth::is_refused`]), and so does a session that could not be
    /// checked
    /// ([`ReadOnlySession::is_unverified`](crate::session::ReadOnlySession::is_unverified)).
    ///
    /// A session that [`Refresh`](crate::session::refresh::Refresh) made of a
    /// refresh token reads what the login behind the token did: the token
    /// carries the tenant provider's name
    /// ([`RefreshToken::tenant_provider`](crate::session::refresh::RefreshToken::tenant_provider))
    /// from the session it was issued to, through every rotation. A token
    /// without one, as every token issued before the field, gives a session
    /// that reads the global registration: name the tenant of the provider
    /// there with [`oauth_in_tenant`](Self::oauth_in_tenant).
    ///
    /// The audit rows of the helpers name the session's user and tenant when
    /// it is authenticated.
    pub async fn oauth_for_session(&self, session: &AuthSession) -> ScopedOAuth<'_, I, F> {
        if session.is_unverified().await {
            return ScopedOAuth {
                authn: self,
                scope: Scope::refused(),
            };
        }
        let mut scope =
            Scope::from_login_tenant(session.get_custom(oauth_keys::LOGIN_TENANT).await.as_ref());
        scope.user = session.user_id().await;
        scope.audit_tenant = session.tenant_id().await;
        ScopedOAuth { authn: self, scope }
    }
}

/// The by-name OAuth helpers under a scope: a tenant's providers or the
/// global registration.
///
/// Obtained from
/// [`RequestAuthnService::oauth_for_session`],
/// [`RequestAuthnService::oauth_in_tenant`],
/// [`RequestAuthnService::oauth_global`] or
/// [`RequestAuthnService::oauth_global_for_session`]. The helpers exist only
/// here: each resolves the provider it is given by name under the scope, as
/// described on those methods, and a name the scope cannot resolve is
/// [`OAuthError::UnknownProvider`].
pub struct ScopedOAuth<'a, I, F>
where
    I: IdentityStore,
    F: FactorStore,
{
    authn: &'a RequestAuthnService<I, F>,
    scope: Scope,
}

impl<I, F> ScopedOAuth<'_, I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// The tenant whose providers these helpers use, `None` for the global
    /// registration.
    ///
    /// `None` is also what a refused scope reads: the session could not be
    /// checked, or its login-tenant record is present but does not read, so
    /// neither a tenant's provider nor the global registration is used and
    /// every by-name helper answers
    /// [`OAuthError::UnknownProvider`]. Check [`is_refused`](Self::is_refused)
    /// to tell the two apart.
    pub fn tenant(&self) -> Option<&TenantId> {
        self.scope.tenant()
    }

    /// Whether the scope is refused: the session could not be checked, or its
    /// login-tenant record is present but does not read, so no provider
    /// resolves under it.
    pub fn is_refused(&self) -> bool {
        matches!(self.scope.source, Source::Refused)
    }

    /// Name `user` on the audit rows these helpers write: a background
    /// refresh runs for a stored user with no session to read one from. The
    /// id must come from the server's own record of whose token this is,
    /// never from the IdP subject or a request body.
    ///
    /// It changes the audit rows and nothing else: the provider the helpers
    /// reach is the scope's, whoever the rows name.
    #[must_use]
    pub fn attributed_to(mut self, user: UserId) -> Self {
        self.scope.user = Some(user);
        self
    }

    /// Refresh an OAuth token using a stored refresh token.
    ///
    /// Exchanges the refresh token at the IdP's token endpoint for new
    /// access/ID tokens. Validates the new ID token, when the IdP sent one,
    /// and returns it with the rotated tokens.
    ///
    /// # Arguments
    ///
    /// * `provider_name`: The provider, resolved under this scope.
    /// * `refresh_token`: The refresh token obtained from a previous login
    ///   (stored in [`OAuthClaims::refresh_token`](axess_factors::oauth::OAuthClaims::refresh_token)).
    /// * `expected_subject`: The IdP subject the login recorded
    ///   ([`OAuthClaims::subject`](axess_factors::oauth::OAuthClaims::subject)).
    ///   A response for any other subject is refused (OIDC Core 12.2) and
    ///   audited as a provider rejection.
    /// * `original_nonce`: The `nonce` of the login that produced the refresh
    ///   token ([`OAuthClaims::nonce`](axess_factors::oauth::OAuthClaims::nonce),
    ///   stored beside the refresh token).
    ///   A refresh ID token that carries a nonce must equal it (OIDC Core
    ///   12.2); one without a nonce is accepted, and one with a nonce when
    ///   this is `None` is refused.
    /// * `dpop_key`: The key the login's tokens are bound to, for a provider
    ///   that binds them to a DPoP key: the one the login returned in
    ///   [`OAuthClaims::dpop_key`](axess_factors::oauth::OAuthClaims::dpop_key),
    ///   or restored with `DpopKey::from_bytes`. The refresh request carries a
    ///   proof signed by it, and the rotated access token is bound to the
    ///   same key. `None` for a provider that does not bind.
    ///
    /// # Returns
    ///
    /// A [`RefreshOutcome`](axess_factors::oauth::RefreshOutcome). Store its
    /// `refresh_token` in place of the one you sent: a rotating IdP has spent
    /// the old one even when the response carries no ID token, in which case
    /// `id_token_claims` is `None` and the claims you already hold stand.
    ///
    /// # Errors
    ///
    /// [`OAuthError::DpopKeyRequired`]
    /// when the provider binds tokens and `dpop_key` is `None`, and
    /// [`OAuthError::DpopKeyAlgorithm`] when the FAPI profile binds them and
    /// `dpop_key` is not on P-256, both refused before anything is sent and
    /// audited as `token_refresh_dpop_key_missing`; the provider's own errors
    /// otherwise.
    pub async fn refresh_oauth_token(
        &self,
        provider_name: &str,
        refresh_token: &str,
        expected_subject: &str,
        original_nonce: Option<&str>,
        dpop_key: Option<&axess_factors::oauth::DpopKey>,
    ) -> Result<axess_factors::oauth::RefreshOutcome, OAuthError> {
        self.authn
            .refresh_scoped(
                &self.scope,
                provider_name,
                refresh_token,
                expected_subject,
                original_nonce,
                dpop_key,
            )
            .await
    }

    /// Fetch additional user claims from the OIDC UserInfo endpoint.
    ///
    /// Calls the provider's UserInfo endpoint using the access token obtained
    /// during login. Returns [`UserInfoClaims`](axess_factors::oauth::UserInfoClaims) with standard OIDC profile
    /// claims plus any provider-specific claims.
    ///
    /// # Arguments
    ///
    /// * `provider_name`: The provider, resolved under this scope.
    /// * `access_token`: The access token from [`OAuthClaims::access_token`](axess_factors::oauth::OAuthClaims::access_token).
    /// * `expected_subject`: The `sub` of the ID token the login verified
    ///   ([`OAuthClaims::subject`](axess_factors::oauth::OAuthClaims::subject)).
    ///   A response for any other subject is refused (OIDC Core 5.3.2): a
    ///   substituted token or a mis-routed proxy would otherwise hand back
    ///   another user's profile for the caller to merge or link on.
    /// * `dpop_key`: The key the access token is bound to, for a provider
    ///   that binds tokens to a DPoP key: the one the login returned in
    ///   [`OAuthClaims::dpop_key`](axess_factors::oauth::OAuthClaims::dpop_key).
    ///   The request then uses the `DPoP` authorization scheme and carries a
    ///   proof signed by it that names the token's hash. `None` for a
    ///   provider that does not bind.
    ///
    /// Each failure writes a `LoginAttempt` failure row naming the provider
    /// and the scope's user and tenant, with a reason that says which
    /// (`UserinfoNoToken`, `UserinfoUnknownProvider`,
    /// `UserinfoSubjectMismatch`, `UserinfoDpopKeyMissing`,
    /// `UserinfoProviderRejected`); a success writes none.
    ///
    /// # Errors
    ///
    /// * [`OAuthError::DpopKeyRequired`]: the provider binds tokens to a DPoP key
    ///   and `dpop_key` is `None`; nothing is sent.
    /// * [`OAuthError::DpopKeyAlgorithm`]: the FAPI profile binds tokens to a
    ///   DPoP key and `dpop_key` is not on P-256; nothing is sent.
    /// * [`OAuthError::SubjectMismatch`]: the response is about another subject.
    /// * [`OAuthError::NoAccessToken`]: empty access token.
    /// * [`OAuthError::UnknownProvider`]: provider not registered.
    /// * [`OAuthError::AccessTokenExpired`]: token expired or invalid (HTTP 401).
    /// * [`OAuthError::InsufficientScope`]: missing required scope (HTTP 403).
    /// * [`OAuthError::UserInfo`]: other HTTP or parse errors.
    /// * [`OAuthError::AuditStore`]: the failure's row could not be written.
    pub async fn fetch_userinfo(
        &self,
        provider_name: &str,
        access_token: &str,
        expected_subject: &str,
        dpop_key: Option<&axess_factors::oauth::DpopKey>,
    ) -> Result<axess_factors::oauth::UserInfoClaims, OAuthError> {
        self.authn
            .userinfo_scoped(
                &self.scope,
                provider_name,
                access_token,
                expected_subject,
                dpop_key,
            )
            .await
    }

    /// Revoke an access or refresh token at the identity provider
    /// (RFC 7009), as part of a logout or when a token must not be used
    /// again.
    ///
    /// * `provider_name`: the provider, resolved under this scope.
    /// * `token`: the access or refresh token to revoke.
    /// * `token_type_hint`: `"access_token"` or `"refresh_token"`; optional,
    ///   and it helps the provider find the token.
    /// * `dpop_key`: the key the token is bound to, when the caller still
    ///   holds it: the request then carries a proof signed by it, for an
    ///   authorization server that wants one. A revocation issues no token,
    ///   so it is sent with `None` too, even to a provider that binds.
    ///
    /// The revocation writes two `LogoutAttempt` rows naming the provider
    /// and sharing a `request_id`: the request, a `Failure` with the reason
    /// [`OAUTH_REVOCATION_REQUESTED_REASON`](crate::authn::service::OAUTH_REVOCATION_REQUESTED_REASON),
    /// before the provider is asked; then the outcome, a `Success` when the
    /// provider revoked the token, or a `Failure` with its refusal (the
    /// provider's text escaped and cut at 1024 bytes) or marked unconfirmed
    /// when it did not answer. A row the audit pipeline sheds
    /// ([`AuditOutcome::Shed`](crate::authn::store::AuditOutcome::Shed))
    /// counts as written, as it does in every audited flow.
    ///
    /// # Errors
    ///
    /// [`OAuthError::UnknownProvider`] for a name the scope cannot resolve
    /// and the source's own error when it fails, both before any row is
    /// written; [`OAuthError::AuditStore`] when the request row cannot be
    /// written, and nothing is sent; the provider's error when it refused
    /// or did not answer. [`OAuthError::AuditStore`] after the provider was
    /// asked means the outcome row could not be written, and its message
    /// says what the provider answered: the token may be revoked. RFC 7009
    /// answers a token already revoked as it answers a live one, so sending
    /// the revocation again records its outcome. A provider that did not
    /// answer ([`OAuthError::TokenEndpointTransient`]) may have revoked the
    /// token or not; send it again.
    pub async fn revoke_oauth_token(
        &self,
        provider_name: &str,
        token: &str,
        token_type_hint: Option<&str>,
        dpop_key: Option<&axess_factors::oauth::DpopKey>,
    ) -> Result<(), OAuthError> {
        self.authn
            .revoke_scoped(&self.scope, provider_name, token, token_type_hint, dpop_key)
            .await
    }

    /// Build an RP-Initiated Logout URL for the given provider.
    ///
    /// Returns a URL that the application should redirect the user's browser to
    /// after invalidating the local session. The IdP will terminate its session
    /// and redirect the user back to `post_logout_redirect_uri`.
    ///
    /// Returns `None` if the provider doesn't advertise an `end_session_endpoint`
    /// in its OIDC discovery metadata. A `post_logout_redirect_uri` is
    /// forwarded only when it matches an entry of the provider's configured
    /// allowlist exactly; with no allowlist configured it is dropped.
    ///
    /// # Arguments
    ///
    /// * `provider_name`: The provider, resolved under this scope.
    /// * `id_token_hint`: The raw ID token JWT from [`OAuthClaims::id_token_hint`](axess_factors::oauth::OAuthClaims::id_token_hint).
    ///   Allows the IdP to identify the session without re-authentication.
    /// * `post_logout_redirect_uri`: Where the IdP redirects after logout.
    /// * `state`: Optional CSRF protection for the post-logout redirect.
    ///
    /// Async, because resolving a tenant's provider reads its store;
    /// `Ok(None)` is a provider with no end-session endpoint.
    ///
    /// # Errors
    ///
    /// [`OAuthError::UnknownProvider`] for a name the scope cannot resolve;
    /// the source's own error when it fails.
    pub async fn build_end_session_url(
        &self,
        provider_name: &str,
        id_token_hint: Option<&str>,
        post_logout_redirect_uri: Option<&str>,
        state: Option<&str>,
    ) -> Result<Option<url::Url>, OAuthError> {
        let provider = self
            .authn
            .scoped_provider(&self.scope, provider_name)
            .await?;
        Ok(provider.build_end_session_url(id_token_hint, post_logout_redirect_uri, state))
    }

    /// A fresh DPoP key for one session with `provider_name`, drawn from
    /// the service's injected [`SecureRng`](axess_rng::SecureRng), on the
    /// curve of the algorithm the provider signs its proofs with
    /// ([`OAuthProvider::dpop_algorithm`](axess_factors::oauth::OAuthProvider::dpop_algorithm)).
    ///
    /// RFC 9449 binds an access token to one key (`cnf.jkt`) and requires
    /// every proof presented with that token to be signed by it. Make one key
    /// when the session starts, keep it for the token's life (`to_bytes`
    /// exports it), and pass it to every
    /// [`generate_dpop_proof`](Self::generate_dpop_proof) call. A login
    /// against a provider that binds its tokens makes its own key and
    /// returns it in
    /// [`OAuthClaims::dpop_key`](axess_factors::oauth::OAuthClaims::dpop_key).
    ///
    /// # Errors
    ///
    /// [`OAuthError::UnknownProvider`] for a name the scope cannot resolve;
    /// the source's own error when it fails.
    pub async fn new_dpop_key(
        &self,
        provider_name: &str,
    ) -> Result<axess_factors::oauth::DpopKey, OAuthError> {
        self.authn.dpop_key_scoped(&self.scope, provider_name).await
    }

    /// Generate a DPoP proof JWT for an API call to a resource server.
    ///
    /// The proof is signed with `key`, the one key the token is bound to, so
    /// two proofs for different URLs report the same `thumbprint`, which is
    /// the `jkt` of the sender-constrained access token. Include the returned
    /// JWT in the `DPoP` header. Pass `access_token` to add the `ath` claim
    /// that ties the proof to that token.
    ///
    /// The 16 bytes behind the `jti` are drawn from the service's injected
    /// [`SecureRng`](axess_rng::SecureRng), and `iat` is read from its
    /// injected clock, so DST tests get reproducible proofs.
    ///
    /// # Errors
    ///
    /// [`OAuthError::UnknownProvider`] for a name the scope cannot resolve;
    /// the source's own error when it fails; the provider's error when the
    /// proof cannot be signed, [`OAuthError::DpopKeyAlgorithm`] among them
    /// when the FAPI profile binds tokens and `key` is not on P-256.
    pub async fn generate_dpop_proof(
        &self,
        provider_name: &str,
        key: &axess_factors::oauth::DpopKey,
        http_method: &str,
        http_url: &str,
        access_token: Option<&str>,
    ) -> Result<axess_factors::oauth::DpopProof, OAuthError> {
        self.authn
            .dpop_proof_scoped(
                &self.scope,
                provider_name,
                key,
                http_method,
                http_url,
                access_token,
            )
            .await
    }
}

#[cfg(test)]
mod login_tenant_scope_tests {
    use super::{Scope, Source};
    use serde_json::json;

    #[test]
    fn an_absent_login_tenant_is_the_global_scope() {
        let scope = Scope::from_login_tenant(None);
        assert_eq!(scope.source, Source::Global);
    }

    #[test]
    fn a_malformed_login_tenant_refuses_instead_of_falling_back_to_global() {
        for value in [
            json!({ "tenant": "not-a-tenant-id", "provider": "google" }),
            json!({ "provider": "google" }),
            json!({ "tenant": "not-a-tenant-id" }),
            json!("garbage"),
        ] {
            let scope = Scope::from_login_tenant(Some(&value));
            assert_eq!(scope.source, Source::Refused, "{value} must refuse");
        }
    }

    #[test]
    fn an_empty_provider_in_the_login_tenant_refuses() {
        let tenant = crate::authn::ids::testing::tenant("t1");
        let value = json!({ "tenant": tenant.to_string(), "provider": "" });
        let scope = Scope::from_login_tenant(Some(&value));
        assert_eq!(scope.source, Source::Refused);
    }

    #[test]
    fn only_a_refused_scope_reads_as_refused() {
        let tenant = crate::authn::ids::testing::tenant("t1");
        let well_formed = json!({ "tenant": tenant.to_string(), "provider": "google" });
        for (value, refused) in [
            (None, false),
            (Some(&well_formed), false),
            (Some(&json!("garbage")), true),
        ] {
            let scope = Scope::from_login_tenant(value);
            assert_eq!(matches!(scope.source, Source::Refused), refused);
        }
    }

    #[test]
    fn a_well_formed_login_tenant_names_the_tenant_and_provider() {
        let tenant = crate::authn::ids::testing::tenant("t1");
        let value = json!({ "tenant": tenant.to_string(), "provider": "google" });
        let scope = Scope::from_login_tenant(Some(&value));
        assert_eq!(
            scope.source,
            Source::Tenant {
                tenant,
                only: Some("google".to_string())
            }
        );
    }
}
