//! Provider changes made by a named administrator, each recorded as an audit
//! row, and undone when the row cannot be written.
//!
//! Changing an identity provider is the most powerful administrative act in a
//! multi-tenant deployment: a tenant's logins go wherever the new provider
//! points. Each method here takes the administrator who made the change and
//! writes a `MethodEnabled` (reload) or `MethodDisabled` (removal) row naming
//! them, the provider and, for a tenant's provider, the tenant. A refused
//! change writes a failure row with the refusal. When the row of a change
//! that was made cannot be written, the change is undone and refused as
//! [`ProviderChangeError::Audit`]: a provider change nobody can account for
//! does not stand. A row the store sheds under load is not written either. A
//! caller that gives up while the row is written undoes the change too. The
//! undo writes a failure row of its own, with the reason
//! [`PROVIDER_CHANGE_UNDONE_REASON`], since the store may have written the
//! first row without confirming it. The changes of one service are made one at
//! a time, each from its swap to its row.
//!
//! A change a follower applies from its
//! [`ProviderSource`](super::ProviderSource) has no administrator: its row
//! names none and carries the reason [`PROVIDER_SOURCE_REASON`], and the
//! same rule holds, so a change whose row cannot be written is undone and
//! tried again at the follower's next read. A shed row does not hold such a
//! change back: the source accounts for it, and over a store that sheds
//! every row no follower could change anything.

use super::unrecorded::Unrecorded;
use super::{ProviderChange, ProviderKey, ProviderReloadError};
use crate::authn::event::{AuthEventBuilder, AuthEventType, AuthFailureReason};
use crate::authn::factor::FactorKind;
use crate::authn::ids::UserId;
use crate::authn::service::RequestAuthnService;
use crate::authn::store::{AuditOutcome, FactorStore, IdentityStore};

const TARGET: &str = "axess::authn::provider_reload";

/// The reason a provider change a follower applied from its source carries
/// on its audit row, in place of an administrator.
pub const PROVIDER_SOURCE_REASON: &str = "provider_source";

/// The reason on the audit row of a provider change that was undone, because
/// the row that says it was made was not written or not confirmed in time.
/// The row is a failure and names what the change's own row names. The two
/// can stand side by side, and then this one is right.
pub const PROVIDER_CHANGE_UNDONE_REASON: &str = "provider_change_undone";

/// Why a change or an act that needs its row does not stand after the store
/// dropped it.
pub(super) const SHED: &str = "the audit store shed the row";

/// What the audit rows of one provider change name, whatever became of it.
#[derive(Clone)]
pub(super) struct ChangeRow {
    /// The administrator; `None` for a change a follower applied.
    pub(super) actor: Option<UserId>,
    pub(super) key: ProviderKey,
    pub(super) removal: bool,
    /// The provider, as a factor: an OAuth provider's configured kind.
    pub(super) factor: FactorKind,
}

impl ChangeRow {
    /// Whether the change stands only with its row in the store. A
    /// follower's does not need it: its source accounts for the change.
    pub(super) fn needs_a_row(&self) -> bool {
        self.actor.is_some()
    }
}

/// What became of a provider change, for its audit row.
pub(super) enum RowOutcome<'a> {
    Made,
    Refused(&'a ProviderReloadError),
    Undone,
}

/// Why an audited provider change did not happen. The previous provider
/// stays in force in every case.
#[derive(Debug, thiserror::Error)]
pub enum ProviderChangeError {
    /// The reload or removal itself was refused.
    #[error(transparent)]
    Refused(#[from] ProviderReloadError),
    /// The audit row of the change could not be written, so the change was
    /// undone: a provider change that cannot be accounted for does not stand.
    /// An attestation is not given and a hand-over not begun then. A row the
    /// store shed ([`AuditOutcome::Shed`]) was not written, and neither was one
    /// it did not answer for within the validation deadline.
    #[error("the provider change was undone because its audit row could not be written: {reason}")]
    Audit {
        /// The audit store's error, or that it shed the row.
        reason: String,
    },
    /// The operator who would attest a tenant's client, or hand a pair to
    /// a tenant, is a user of that tenant: a tenant does not vouch for
    /// itself, a deployment operator does.
    #[error(
        "the operator acts for the tenant it would attest or hand a pair to; a deployment \
         operator, who checks ownership out of band, must do it"
    )]
    OperatorActsForTenant,
    /// The operator is not a user of the deployment's operator tenant,
    /// [`TenantId::SYSTEM`](crate::authn::ids::TenantId::SYSTEM): a user of
    /// any other tenant acts for that tenant, and a party that holds two
    /// tenants would otherwise take one tenant's client for the other.
    #[error(
        "the operator is not a user of the deployment's operator tenant (the system tenant), \
         so it cannot attest a client or hand a pair over"
    )]
    NotADeploymentOperator,
    /// The operator is the reserved
    /// [`UserId::SYSTEM`](crate::authn::ids::UserId::SYSTEM), which automated
    /// paths (seeding, signup) act as: it names nobody who checked ownership.
    #[error(
        "the reserved system user names no operator, so it cannot attest a client or hand a \
         pair over"
    )]
    OperatorIsSystemUser,
    /// The operator's account is not active (suspended, pending
    /// verification, or not yet provisioned) as of the service's clock.
    #[error(
        "the operator's account is not active, so it cannot attest a client or hand a pair over"
    )]
    OperatorNotActive,
    /// The operator is not a known user, so nothing shows which tenant it
    /// acts for.
    #[error("the operator is not a known user, so nothing shows it is a deployment operator")]
    OperatorUnknown,
    /// The identity store could not say which tenant the operator acts for.
    #[error("the operator's tenant could not be read: {reason}")]
    OperatorLookup {
        /// The identity store's error.
        reason: String,
    },
    /// The record to be attested carries its credential sealed. An
    /// attestation covers the credential the write carries, and the service
    /// holds no cipher to open a sealed one: attest the record as the write
    /// hands it to the directory, its credential in clear text.
    #[cfg(feature = "oauth")]
    #[error(
        "the record's credential is sealed; attest the record as the write carries it, with its \
         credential in clear text"
    )]
    SealedCredential,
    /// The directory refused an operator's hand-over of a pair; nothing was
    /// removed or written.
    #[cfg(feature = "oauth")]
    #[error("the hand-over was refused: {0}")]
    HandOver(#[source] axess_factors::oauth::OAuthError),
}

impl ProviderKey {
    /// The factor the audit row of a change of this key names when the
    /// change names no kind and removed nothing: for an OAuth key the
    /// name's `Custom(name)`.
    pub(super) fn factor_kind(&self) -> FactorKind {
        match self {
            #[cfg(feature = "oauth")]
            Self::OAuth { name, .. } => FactorKind::Federated(
                crate::authn::factor::FederatedProvider::Custom(name.to_string()),
            ),
            #[cfg(feature = "fido2")]
            Self::Fido2 => FactorKind::Fido2,
            #[cfg(feature = "ldap")]
            Self::Ldap => FactorKind::LdapBind,
        }
    }

    /// The factor the audit row of a removal of this key names: the kind
    /// of the provider it took out, or [`factor_kind`](Self::factor_kind)
    /// when it took nothing out.
    #[cfg(feature = "oauth")]
    fn removal_factor<I, F>(
        &self,
        removed: &Result<Unrecorded<I, F>, ProviderReloadError>,
    ) -> FactorKind
    where
        I: IdentityStore,
        F: FactorStore<Error = I::Error>,
    {
        removed
            .as_ref()
            .ok()
            .and_then(Unrecorded::removed_factor)
            .unwrap_or_else(|| self.factor_kind())
    }

    /// The tenant an audit row for this key belongs to: a tenant's provider's
    /// tenant, none for a global provider.
    fn audit_tenant(&self) -> Option<crate::authn::ids::TenantId> {
        match self {
            #[cfg(feature = "oauth")]
            Self::OAuth { tenant, .. } => *tenant,
            #[cfg(any(feature = "fido2", feature = "ldap"))]
            _ => None,
        }
    }
}

impl<I, F> RequestAuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// Replace or add the global OAuth provider named `name` with the one
    /// `candidate` builds, as `actor`: the change is recorded as a
    /// `MethodEnabled` audit row naming them and the provider, and a refusal
    /// as a failure row.
    ///
    /// `kind` is the [`FederatedProvider`](crate::authn::factor::FederatedProvider)
    /// every login through the new provider records, as
    /// [`with_oauth_provider_of_kind`](crate::authn::service::AuthnServiceBuilder::with_oauth_provider_of_kind)
    /// names it at construction: `FederatedProvider::Google` for a provider
    /// that is Google's, `FederatedProvider::Custom(name)` for one of no
    /// named kind. It replaces the kind the name had with the provider, and
    /// the audit row names it as the factor.
    ///
    /// `candidate` is awaited under the validation deadline; pass the future
    /// of `OAuthProviderConfig::discover(..)` finished with `.build()`, so the
    /// discovery fetch and the issuer check run before anything is swapped.
    /// The provider's own name must equal `name`. On success the next
    /// `begin_oauth_login(name, ..)` uses the new provider; a login begun
    /// against the old one finishes only if the issuer is unchanged.
    ///
    /// # Errors
    ///
    /// [`ProviderChangeError::Refused`] with the reload's refusal
    /// ([`ProviderReloadError::Build`],
    /// [`TimedOut`](ProviderReloadError::TimedOut) or
    /// [`NameMismatch`](ProviderReloadError::NameMismatch)), or
    /// [`ProviderChangeError::Audit`] when the row could not be written, in
    /// which case the swap is undone. The previous provider keeps serving in
    /// every case.
    ///
    /// # Example
    ///
    /// An administrator points `sso` at the identity provider's new address:
    ///
    /// ```
    /// # #[cfg(not(feature = "testing"))]
    /// # fn main() {}
    /// # #[cfg(feature = "testing")]
    /// # #[tokio::main]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use axess_core::authn::factor::FederatedProvider;
    /// use axess_core::authn::service::provider_reload::ProviderChangeKind;
    /// # use axess_core::authn::{AuditContext, AuthEventType, AuthnService, IdentityLookup, RequestAudit};
    /// # use axess_core::{InMemoryBackend, testing::{fixtures::provider_admin, test_session}};
    /// # use axess_factors::oauth::{MockOAuthProvider, OAuthError, OAuthLoginOptions};
    /// # let backend = InMemoryBackend::new()
    /// #     .with_default_tenant("acme", "Acme Inc.")
    /// #     .with_user_password("alice", "acme", "Sample2+");
    /// # let at = |issuer| MockOAuthProvider::new("sso").with_issuer(issuer)
    /// #     .with_user("idp-alice", "alice@example.com", vec![], vec![]);
    /// # let authn = AuthnService::builder_from_backend(backend.clone())
    /// #     .with_oauth_provider(at("https://old.example.com"))
    /// #     .build();
    /// # // In a handler: `authn.with_audit_context(audit)`, `audit` its extractor.
    /// # let service = authn.with_audit_context(RequestAudit::for_test(AuditContext::default()));
    /// # let admin = provider_admin();
    /// # let candidate = async { Ok::<_, OAuthError>(at("https://new.example.com")) };
    /// # let session = test_session();
    ///
    /// // `candidate` discovers and builds the provider under the name `sso`.
    /// let kind = FederatedProvider::Custom("sso".into());
    /// let change = service.reload_oauth_provider_as(&admin, "sso", kind, candidate).await?;
    /// assert_eq!(change.kind, ProviderChangeKind::Replaced);
    ///
    /// // The next login goes to the new address.
    /// let options = OAuthLoginOptions::default();
    /// let (idp_url, state) = service.begin_oauth_login("sso", &options, &session).await?;
    /// assert_eq!(idp_url.host_str(), Some("new.example.com"));
    /// # use axess_core::authn::service::OAuthCallbackRoute;
    /// # let route = OAuthCallbackRoute::global("sso");
    /// # let claims = service.finish_oauth_login(route, "code", &state, None, &session).await?;
    /// # let tenant = backend.default_tenant().await?.id;
    /// # let user = backend.find_user("alice", &tenant).await?.ok_or("a user")?;
    /// # service.complete_oauth_login(&user, &claims, &session).await?;
    /// # assert!(session.is_authenticated().await);
    /// # let rows = backend.identity_store().events();
    /// # let row = rows.iter().find(|row| row.event_type == AuthEventType::MethodEnabled);
    /// # assert_eq!(row.and_then(|row| row.actor_id), Some(admin));
    /// # Ok(())
    /// # }
    /// ```
    #[cfg(feature = "oauth")]
    pub async fn reload_oauth_provider_as<P, E>(
        &self,
        actor: &UserId,
        name: &str,
        kind: crate::authn::factor::FederatedProvider,
        candidate: impl std::future::Future<Output = Result<P, E>>,
    ) -> Result<ProviderChange, ProviderChangeError>
    where
        P: axess_factors::oauth::OAuthProvider,
        E: std::fmt::Display,
    {
        let key = super::oauth_key(None, name);
        let factor = FactorKind::Federated(kind.clone());
        let swapped = self.oauth_swap(&key, kind, candidate).await;
        self.settle_as(actor, &key, false, factor, swapped).await
    }

    /// Take the global OAuth provider named `name` out, as `actor`, recorded
    /// as a `MethodDisabled` audit row naming the kind it was configured
    /// with. Its routes refuse by name
    /// (`OAuthError::UnknownProvider`) from the next call on; a login in
    /// flight fails its callback the same way.
    ///
    /// # Errors
    ///
    /// [`ProviderChangeError::Refused`] with
    /// [`ProviderReloadError::NotFound`] when no such provider is
    /// registered, or [`ProviderChangeError::Audit`] as for
    /// [`reload_oauth_provider_as`](Self::reload_oauth_provider_as).
    #[cfg(feature = "oauth")]
    pub async fn remove_oauth_provider_as(
        &self,
        actor: &UserId,
        name: &str,
    ) -> Result<ProviderChange, ProviderChangeError> {
        let key = super::oauth_key(None, name);
        let removed = self.remove_key(&key).await;
        let factor = key.removal_factor(&removed);
        self.settle_as(actor, &key, true, factor, removed).await
    }

    /// As [`reload_oauth_provider_as`](Self::reload_oauth_provider_as), for
    /// the provider `tenant` has under `name`: the audit row names the
    /// actor, the provider's `kind` and the tenant, and every login through
    /// the entry records `kind`
    /// ([`TenantOAuthProviders::provider_kind`](crate::federation::oauth_tenant::TenantOAuthProviders::provider_kind)).
    /// Only that entry changes: another tenant's provider of the same name
    /// is not read or rebuilt.
    ///
    /// # Errors
    ///
    /// As [`reload_oauth_provider_as`](Self::reload_oauth_provider_as), and
    /// a refusal with [`ProviderReloadError::NoTenantRegistry`] without
    /// [`with_live_tenant_oauth_providers`](crate::authn::service::AuthnServiceBuilder::with_live_tenant_oauth_providers),
    /// or with [`PairHeld`](ProviderReloadError::PairHeld) when another
    /// provider holds the candidate's issuer and client id.
    #[cfg(feature = "oauth")]
    pub async fn reload_tenant_oauth_provider_as<P, E>(
        &self,
        actor: &UserId,
        tenant: &crate::authn::ids::TenantId,
        name: &str,
        kind: crate::authn::factor::FederatedProvider,
        candidate: impl std::future::Future<Output = Result<P, E>>,
    ) -> Result<ProviderChange, ProviderChangeError>
    where
        P: axess_factors::oauth::OAuthProvider,
        E: std::fmt::Display,
    {
        let key = super::oauth_key(Some(*tenant), name);
        let factor = FactorKind::Federated(kind.clone());
        let swapped = self.oauth_swap(&key, kind, candidate).await;
        self.settle_as(actor, &key, false, factor, swapped).await
    }

    /// Take the provider `tenant` has under `name` out of the live registry,
    /// as `actor`, recorded as a `MethodDisabled` audit row of the tenant
    /// naming the kind the entry was installed with.
    ///
    /// # Errors
    ///
    /// [`ProviderChangeError::Refused`] with
    /// [`ProviderReloadError::NotFound`] or
    /// [`NoTenantRegistry`](ProviderReloadError::NoTenantRegistry), or
    /// [`ProviderChangeError::Audit`] as for
    /// [`reload_oauth_provider_as`](Self::reload_oauth_provider_as).
    #[cfg(feature = "oauth")]
    pub async fn remove_tenant_oauth_provider_as(
        &self,
        actor: &UserId,
        tenant: &crate::authn::ids::TenantId,
        name: &str,
    ) -> Result<ProviderChange, ProviderChangeError> {
        let key = super::oauth_key(Some(*tenant), name);
        let removed = self.remove_key(&key).await;
        let factor = key.removal_factor(&removed);
        self.settle_as(actor, &key, true, factor, removed).await
    }

    /// Replace or add the FIDO2 provider with the one `candidate` builds, as
    /// `actor`, recorded as a `MethodEnabled` audit row.
    ///
    /// `candidate` parses the relying party (`WebauthnBuilder::build`), so an
    /// invalid RP id or origin is refused before the swap. Changing the RP id
    /// orphans every registered credential, so a candidate whose
    /// [`relying_party_id`](axess_factors::fido2::Fido2Provider::relying_party_id)
    /// differs from the provider in force is refused as
    /// [`RpIdChanged`](ProviderReloadError::RpIdChanged); use
    /// [`reload_fido2_with_as`](Self::reload_fido2_with_as) to acknowledge
    /// it.
    ///
    /// # Errors
    ///
    /// [`ProviderChangeError::Refused`] with [`ProviderReloadError::Build`],
    /// [`TimedOut`](ProviderReloadError::TimedOut) or
    /// [`RpIdChanged`](ProviderReloadError::RpIdChanged), or
    /// [`ProviderChangeError::Audit`] as for
    #[cfg_attr(
        feature = "oauth",
        doc = "[`reload_oauth_provider_as`](Self::reload_oauth_provider_as)."
    )]
    #[cfg_attr(not(feature = "oauth"), doc = "`reload_oauth_provider_as`.")]
    #[cfg(feature = "fido2")]
    pub async fn reload_fido2_as<P, E>(
        &self,
        actor: &UserId,
        candidate: impl std::future::Future<Output = Result<P, E>>,
    ) -> Result<ProviderChange, ProviderChangeError>
    where
        P: axess_factors::fido2::Fido2Provider,
        E: std::fmt::Display,
    {
        self.reload_fido2_with_as(actor, candidate, super::ReloadFido2::default())
            .await
    }

    /// As [`reload_fido2_as`](Self::reload_fido2_as), with `options` stating
    /// what the caller accepts.
    /// [`ReloadFido2::allow_rp_id_change`](super::ReloadFido2::allow_rp_id_change)
    /// lets a changed relying-party id through; the change is counted
    /// (`ProviderRegistryMetrics::fido2_rp_id_changed`) and logged with both
    /// ids on `axess::authn::provider_reload`.
    ///
    /// # Errors
    ///
    /// As [`reload_fido2_as`](Self::reload_fido2_as).
    #[cfg(feature = "fido2")]
    pub async fn reload_fido2_with_as<P, E>(
        &self,
        actor: &UserId,
        candidate: impl std::future::Future<Output = Result<P, E>>,
        options: super::ReloadFido2,
    ) -> Result<ProviderChange, ProviderChangeError>
    where
        P: axess_factors::fido2::Fido2Provider,
        E: std::fmt::Display,
    {
        let key = ProviderKey::Fido2;
        let swapped = self.fido2_swap(&key, candidate, options).await;
        self.settle_as(actor, &key, false, key.factor_kind(), swapped)
            .await
    }

    /// Take the FIDO2 provider out, as `actor`, recorded as a
    /// `MethodDisabled` audit row. Its ceremony steps answer
    /// `AuthnError::NoFlow` from the next call on; credentials already
    /// registered stay in the store.
    ///
    /// # Errors
    ///
    /// [`ProviderChangeError::Refused`] with
    /// [`ProviderReloadError::NotFound`] when no FIDO2 provider is attached,
    /// or [`ProviderChangeError::Audit`] as for
    #[cfg_attr(
        feature = "oauth",
        doc = "[`reload_oauth_provider_as`](Self::reload_oauth_provider_as)."
    )]
    #[cfg_attr(not(feature = "oauth"), doc = "`reload_oauth_provider_as`.")]
    #[cfg(feature = "fido2")]
    pub async fn remove_fido2_as(
        &self,
        actor: &UserId,
    ) -> Result<ProviderChange, ProviderChangeError> {
        let key = ProviderKey::Fido2;
        let removed = self.remove_key(&key).await;
        self.settle_as(actor, &key, true, key.factor_kind(), removed)
            .await
    }

    /// Replace or add the LDAP provider with the one `candidate` builds, as
    /// `actor`, recorded as a `MethodEnabled` audit row, after its directory
    /// answered
    /// [`check_reachable`](axess_factors::ldap::LdapProvider::check_reachable)
    /// within the validation deadline.
    ///
    /// # Errors
    ///
    /// [`ProviderChangeError::Refused`] with [`ProviderReloadError::Build`],
    /// [`TimedOut`](ProviderReloadError::TimedOut) or
    /// [`Unreachable`](ProviderReloadError::Unreachable), or
    /// [`ProviderChangeError::Audit`] as for
    #[cfg_attr(
        feature = "oauth",
        doc = "[`reload_oauth_provider_as`](Self::reload_oauth_provider_as)."
    )]
    #[cfg_attr(not(feature = "oauth"), doc = "`reload_oauth_provider_as`.")]
    #[cfg(feature = "ldap")]
    pub async fn reload_ldap_as<P, E>(
        &self,
        actor: &UserId,
        candidate: impl std::future::Future<Output = Result<P, E>>,
    ) -> Result<ProviderChange, ProviderChangeError>
    where
        P: axess_factors::ldap::LdapProvider,
        E: std::fmt::Display,
    {
        let key = ProviderKey::Ldap;
        let swapped = self.ldap_swap(&key, candidate).await;
        self.settle_as(actor, &key, false, key.factor_kind(), swapped)
            .await
    }

    /// Take the LDAP provider out, as `actor`, recorded as a
    /// `MethodDisabled` audit row. A factor chain with
    /// [`FactorKind::LdapBind`]
    /// answers `FactorOutcome::InvalidCredential` from the next call on.
    ///
    /// # Errors
    ///
    /// [`ProviderChangeError::Refused`] with
    /// [`ProviderReloadError::NotFound`] when no LDAP provider is attached,
    /// or [`ProviderChangeError::Audit`] as for
    #[cfg_attr(
        feature = "oauth",
        doc = "[`reload_oauth_provider_as`](Self::reload_oauth_provider_as)."
    )]
    #[cfg_attr(not(feature = "oauth"), doc = "`reload_oauth_provider_as`.")]
    #[cfg(feature = "ldap")]
    pub async fn remove_ldap_as(
        &self,
        actor: &UserId,
    ) -> Result<ProviderChange, ProviderChangeError> {
        let key = ProviderKey::Ldap;
        let removed = self.remove_key(&key).await;
        self.settle_as(actor, &key, true, key.factor_kind(), removed)
            .await
    }

    /// Record the outcome of a swap as `actor`'s, with `factor` as the row's
    /// factor, then count, log and announce it as every change is. A swap
    /// whose row cannot be written is undone.
    async fn settle_as(
        &self,
        actor: &UserId,
        key: &ProviderKey,
        removal: bool,
        factor: FactorKind,
        swapped: Result<Unrecorded<I, F>, ProviderReloadError>,
    ) -> Result<ProviderChange, ProviderChangeError> {
        let row = ChangeRow {
            actor: Some(*actor),
            key: key.clone(),
            removal,
            factor,
        };
        let swapped = match swapped {
            Ok(swapped) => swapped,
            Err(refusal) => {
                // The change did not happen; its refusal is recorded as well
                // as the store allows in the time a change's row has, and
                // reported whether or not it was.
                let now = self.inner.clock.now();
                let refused = RowOutcome::Refused(&refusal);
                if let Err(reason) = self.record_provider_change(&row, refused, now).await {
                    tracing::error!(
                        target: TARGET,
                        provider = %crate::authn::service::log_text::logged_request_text(&key.label()),
                        error = %reason,
                        "the refusal of a provider change could not be recorded"
                    );
                }
                let settled = self.settle(key, Err(refusal), true).await;
                return settled.map_err(ProviderChangeError::Refused);
            }
        };
        match swapped.recorded(self.clone(), row).await {
            Ok(kind) => self
                .settle(key, Ok(kind), true)
                .await
                .map_err(ProviderChangeError::Refused),
            Err(reason) => {
                tracing::error!(
                    target: TARGET,
                    provider = %crate::authn::service::log_text::logged_request_text(&key.label()),
                    error = %reason,
                    "the provider change was undone: its audit row could not be written"
                );
                Err(ProviderChangeError::Audit { reason })
            }
        }
    }

    /// One audit row for a provider change, at `event_time`: `MethodEnabled`
    /// for a reload, `MethodDisabled` for a removal, naming what `row` names
    /// and the tenant. A refused change is a failure with the refusal as its
    /// reason, an undone one a failure with [`PROVIDER_CHANGE_UNDONE_REASON`].
    /// A change made with no actor is a follower's, from its source, and the
    /// row says so with [`PROVIDER_SOURCE_REASON`].
    pub(super) async fn record_provider_change(
        &self,
        row: &ChangeRow,
        outcome: RowOutcome<'_>,
        event_time: axess_clock::Timestamp,
    ) -> Result<AuditOutcome, String> {
        let event_type = if row.removal {
            AuthEventType::MethodDisabled
        } else {
            AuthEventType::MethodEnabled
        };
        let builder = match (outcome, row.actor) {
            (RowOutcome::Made, Some(_)) => AuthEventBuilder::success(event_type),
            (RowOutcome::Made, None) => AuthEventBuilder::success(event_type)
                .with_error(AuthFailureReason::from(PROVIDER_SOURCE_REASON)),
            (RowOutcome::Refused(refusal), _) => AuthEventBuilder::failure(event_type)
                .with_error(AuthFailureReason::Other(refusal.to_string())),
            (RowOutcome::Undone, _) => AuthEventBuilder::failure(event_type)
                .with_error(AuthFailureReason::from(PROVIDER_CHANGE_UNDONE_REASON)),
        };
        let builder = match row.actor {
            Some(actor) => builder.with_actor(actor),
            None => builder,
        };
        let tenant = row.key.audit_tenant();
        let builder = builder
            .maybe_attributed_to(None, tenant.as_ref())
            .with_factor(row.factor.clone());
        self.row_in_time(builder, event_time).await
    }

    /// Write the row that a provider change or an operator's act waits for,
    /// and tell whether the store kept it.
    ///
    /// A store without an answer within the validation deadline has not
    /// written the row: a change holds the turn while it waits, and every
    /// later change of the service, a follower's too, waits for the turn.
    pub(super) async fn row_in_time(
        &self,
        row: AuthEventBuilder,
        event_time: axess_clock::Timestamp,
    ) -> Result<AuditOutcome, String> {
        let after = self.inner.provider_reload.validation_timeout;
        match tokio::time::timeout(after, self.audit_outcome_at(row, event_time)).await {
            Ok(answered) => answered.map_err(|e| e.to_string()),
            Err(_) => {
                self.inner.metrics.audit.audit_store_outage();
                Err(format!("no answer from the audit store within {after:?}"))
            }
        }
    }
}
