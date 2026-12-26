//! Admin actions: `suspend_user` / `activate_user`.
//!
//! Each operation has two exposed variants, and both name who acted:
//!
//! - `suspend_user` / `activate_user`: tenant-scoped. The target must belong
//!   to `expected_tenant`, or the call refuses with
//!   [`AuthnError::CrossTenant`](crate::authn::AuthnError) and writes a
//!   failed audit row naming the actor. The canonical path for the handler
//!   of one tenant's administrators.
//! - `*_across_tenants`: no tenant rail, for a platform operator whose reach
//!   is every tenant.
//!
//! Both delegate to a private `*_inner` helper that holds the tenant-rail
//! check, the registry invalidation (suspend only; activate doesn't touch
//! live sessions), and the audit-event emission.

use crate::authn::service::detached::run_to_end;
use crate::authn::service::{Actor, RequestAuthnService};
use crate::authn::{
    error::AuthnError,
    event::{AuthEventBuilder, AuthEventType},
    store::{FactorStore, IdentityStore},
    types::StatusDetail,
};

impl<I, F> RequestAuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// Suspend a user account of `expected_tenant` on behalf of `actor`.
    ///
    /// Updates the user's status in the identity store, revokes the user's
    /// refresh tokens (when the service was given the refresh store), and
    /// then invalidates all active sessions for the user via the session
    /// registry (if configured), removing the stored rows too when the
    /// service was given the session store. The tokens go first: once the
    /// sessions are ended, no token is left to refresh into a new one, and a
    /// refresh whose checks ran before the ending cannot register its
    /// session after it. The audit event records `actor` as its `actor_id`
    /// (none for [`Actor::System`]).
    ///
    /// From the change of the status on, the call runs to its end in a task of
    /// its own: a caller that goes away leaves nobody suspended and signed in.
    ///
    /// **Tenant boundary**: refuses with [`AuthnError::CrossTenant`] when the
    /// target user does not belong to `expected_tenant`, and a user that does
    /// not exist gets the same refusal, so the answer does not say which ids
    /// exist elsewhere. Use [`suspend_user_across_tenants`](Self::suspend_user_across_tenants)
    /// only for a platform-operator console where cross-tenant access is the
    /// intent.
    ///
    /// # Example
    ///
    #[cfg_attr(feature = "testing", doc = "```")]
    #[cfg_attr(not(feature = "testing"), doc = "```ignore")]
    /// use axess_core::authn::{Actor, AuthnError, EntityState, StatusDetail};
    ///
    /// # use axess_core::Clock;
    /// # use axess_core::authn::{AuditContext, AuthnService, IdentityLookup, RequestAudit};
    /// # #[tokio::main]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # let clock = axess_core::MockClock::at_reference();
    /// # let backend = axess_core::InMemoryBackend::new()
    /// #     .with_default_tenant("acme", "Acme")
    /// #     .with_user_password("alice", "acme", "Sample2+");
    /// # let tenant = backend.default_tenant().await?.id;
    /// # let user = backend.find_user("alice", &tenant).await?.ok_or("alice")?.id;
    /// # let service = AuthnService::builder_from_backend(backend.clone())
    /// #     .with_clock(std::sync::Arc::new(clock.clone()))
    /// #     .build()
    /// #     .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    /// # let admin = axess_identity::testing::user("admin");
    /// // `admin` is the signed-in administrator of `tenant`.
    /// let detail = StatusDetail::administrative("unpaid invoices", clock.now());
    /// service.suspend_user(Actor::Admin(&admin), &user, &tenant, detail.clone()).await?;
    /// assert!(matches!(backend.account_status(&user).await?, EntityState::Suspended(_)));
    ///
    /// // An administrator of another tenant cannot reach the user.
    /// let other = axess_identity::testing::tenant("other");
    /// let refused = service.suspend_user(Actor::Admin(&admin), &user, &other, detail).await;
    /// assert!(matches!(refused, Err(AuthnError::CrossTenant)));
    /// # Ok(())
    /// # }
    /// ```
    #[tracing::instrument(skip(self, detail))]
    pub async fn suspend_user(
        &self,
        actor: Actor<'_>,
        user_id: &crate::authn::ids::UserId,
        expected_tenant: &crate::authn::ids::TenantId,
        detail: StatusDetail,
    ) -> Result<(), AuthnError<I::Error>> {
        self.suspend_user_inner(actor, Some(*expected_tenant), user_id, detail)
            .await
    }

    /// Suspend a user account in any tenant, on behalf of `actor`.
    ///
    /// Like [`suspend_user`](Self::suspend_user) without the tenant rail: for
    /// system-tenant administrative paths (a platform-operator console).
    #[tracing::instrument(skip(self, detail))]
    pub async fn suspend_user_across_tenants(
        &self,
        actor: Actor<'_>,
        user_id: &crate::authn::ids::UserId,
        detail: StatusDetail,
    ) -> Result<(), AuthnError<I::Error>> {
        self.suspend_user_inner(actor, None, user_id, detail).await
    }

    async fn suspend_user_inner(
        &self,
        actor: Actor<'_>,
        expected_tenant: Option<crate::authn::ids::TenantId>,
        user_id: &crate::authn::ids::UserId,
        detail: StatusDetail,
    ) -> Result<(), AuthnError<I::Error>> {
        let user = self
            .verify_admin_target_in_tenant(user_id, actor.id(), expected_tenant.as_ref(), "suspend")
            .await?;

        let service = self.clone();
        let actor = actor.id().copied();
        run_to_end("a suspension", async move {
            service.suspend_and_end(&user, actor, detail).await
        })
        .await?
    }

    /// Suspend `user`, end what they are signed in with, and write the row.
    async fn suspend_and_end(
        &self,
        user: &crate::authn::types::User,
        actor: Option<crate::authn::ids::UserId>,
        detail: StatusDetail,
    ) -> Result<(), AuthnError<I::Error>> {
        let user_id = &user.id;
        self.inner
            .identity
            .suspend_user(user_id, detail)
            .await
            .map_err(AuthnError::Store)?;

        // Refresh tokens are a separate credential: a suspended account's
        // holder could otherwise refresh into a new session the moment the
        // suspension lapsed, or through a path that does not check status.
        // They go before the sessions, so that no token is left to refresh
        // into a session once the sessions are ended, and again after them.
        self.revoke_refresh_tokens_early(user_id).await;

        // Drop every session from the registry. A session is refused on its
        // next request only where the registry is consulted: everywhere when
        // the sessions were built with a registry, and otherwise behind
        // `AuthGate::live`. Behind `AuthGate::authenticated` alone, sessions
        // built without one keep the stored session working until its TTL.
        // A registry that fails is reported after the audit row below, like a
        // refresh-token revocation that fails.
        let sessions_ended = self.end_user_sessions(user_id).await;
        let revoked = self.revoke_refresh_tokens(user_id).await;

        let mut builder = AuthEventBuilder::success(AuthEventType::AccountSuspended)
            .attributed_to(&user.id, &user.tenant_id);
        if let Some(actor_id) = actor {
            builder = builder.with_actor(actor_id);
        }

        self.emit_audit(builder).await?;

        sessions_ended?;
        revoked?;
        Ok(())
    }

    /// Activate a user account of `expected_tenant` (e.g. unsuspend, or
    /// complete a manual review) on behalf of `actor`.
    ///
    /// Transitions the user to [`EntityState::Active`](crate::authn::types::EntityState::Active) regardless of current state.
    /// **Tenant boundary**: refuses with [`AuthnError::CrossTenant`] when the
    /// target user does not belong to `expected_tenant`; see
    /// [`activate_user_across_tenants`](Self::activate_user_across_tenants)
    /// for the platform-operator form.
    ///
    /// # Example
    ///
    #[cfg_attr(feature = "testing", doc = "```")]
    #[cfg_attr(not(feature = "testing"), doc = "```ignore")]
    /// use axess_core::authn::{Actor, EntityState, StatusDetail};
    ///
    /// # use axess_core::Clock;
    /// # use axess_core::authn::{AuditContext, AuthnService, IdentityLookup, RequestAudit};
    /// # #[tokio::main]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # let clock = axess_core::MockClock::at_reference();
    /// # let backend = axess_core::InMemoryBackend::new()
    /// #     .with_default_tenant("acme", "Acme")
    /// #     .with_user_password("alice", "acme", "Sample2+");
    /// # let tenant = backend.default_tenant().await?.id;
    /// # let user = backend.find_user("alice", &tenant).await?.ok_or("alice")?.id;
    /// # let service = AuthnService::builder_from_backend(backend.clone())
    /// #     .with_clock(std::sync::Arc::new(clock.clone()))
    /// #     .build()
    /// #     .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    /// # let admin = axess_identity::testing::user("admin");
    /// # let detail = StatusDetail::administrative("unpaid invoices", clock.now());
    /// # service.suspend_user(Actor::Admin(&admin), &user, &tenant, detail).await?;
    /// // `user` was suspended until the invoices were paid.
    /// service.activate_user(Actor::Admin(&admin), &user, &tenant).await?;
    /// assert_eq!(backend.account_status(&user).await?, EntityState::Active);
    /// # Ok(())
    /// # }
    /// ```
    #[tracing::instrument(skip(self))]
    pub async fn activate_user(
        &self,
        actor: Actor<'_>,
        user_id: &crate::authn::ids::UserId,
        expected_tenant: &crate::authn::ids::TenantId,
    ) -> Result<(), AuthnError<I::Error>> {
        self.activate_user_inner(actor, Some(*expected_tenant), user_id)
            .await
    }

    /// Activate a user account in any tenant, on behalf of `actor`.
    ///
    /// Like [`activate_user`](Self::activate_user) without the tenant rail:
    /// for system-tenant administrative paths only.
    #[tracing::instrument(skip(self))]
    pub async fn activate_user_across_tenants(
        &self,
        actor: Actor<'_>,
        user_id: &crate::authn::ids::UserId,
    ) -> Result<(), AuthnError<I::Error>> {
        self.activate_user_inner(actor, None, user_id).await
    }

    /// Erase a user account of `expected_tenant` on behalf of `actor`: the
    /// GDPR right-to-erasure verb, done in the order the store alone cannot
    /// manage.
    ///
    /// Every refresh token of the user is revoked first (with
    /// [`with_refresh_store`](crate::authn::service::AuthnServiceBuilder::with_refresh_store)),
    /// so none is left to refresh into a session, then the user's registered
    /// sessions are ended (registry entries and, with
    /// [`with_session_store`](crate::authn::service::AuthnServiceBuilder::with_session_store),
    /// the stored rows), then [`IdentityAdmin::delete_user`](crate::authn::store::IdentityAdmin::delete_user)
    /// erases the user and every row naming them, and an `AccountDeleted`
    /// row records `actor`. A session or token that could not be ended stops
    /// the erasure before the user is deleted, so no live credential is left
    /// pointing at a user that no longer exists; the administrator retries.
    /// Both are ended once more after the user is gone, for a login that
    /// finished in between. An error of a store there is answered after the
    /// row is written: the user is deleted,
    /// [`invalidate_user_sessions`](Self::invalidate_user_sessions) ends the
    /// sessions that are left, and
    /// [`RefreshTokenStore::revoke_user_tokens`](crate::session::refresh::RefreshTokenStore::revoke_user_tokens)
    /// the refresh tokens. From the deletion on, the call runs to its end in a
    /// task of its own, whatever becomes of the caller.
    ///
    /// **Tenant boundary**: refuses with [`AuthnError::CrossTenant`] when the
    /// target user does not belong to `expected_tenant`, and a user that does
    /// not exist gets the same refusal. Use
    /// [`delete_user_across_tenants`](Self::delete_user_across_tenants) only
    /// for a platform-operator console.
    #[tracing::instrument(skip(self))]
    pub async fn delete_user(
        &self,
        actor: Actor<'_>,
        user_id: &crate::authn::ids::UserId,
        expected_tenant: &crate::authn::ids::TenantId,
    ) -> Result<(), AuthnError<I::Error>> {
        self.delete_user_inner(actor, Some(*expected_tenant), user_id)
            .await
    }

    /// Erase a user account in any tenant, on behalf of `actor`.
    ///
    /// Like [`delete_user`](Self::delete_user) without the tenant rail: for
    /// system-tenant administrative paths only. A user that does not exist is
    /// [`AuthnError::NoFlow`].
    #[tracing::instrument(skip(self))]
    pub async fn delete_user_across_tenants(
        &self,
        actor: Actor<'_>,
        user_id: &crate::authn::ids::UserId,
    ) -> Result<(), AuthnError<I::Error>> {
        self.delete_user_inner(actor, None, user_id).await
    }

    async fn delete_user_inner(
        &self,
        actor: Actor<'_>,
        expected_tenant: Option<crate::authn::ids::TenantId>,
        user_id: &crate::authn::ids::UserId,
    ) -> Result<(), AuthnError<I::Error>> {
        let user = self
            .verify_admin_target_in_tenant(user_id, actor.id(), expected_tenant.as_ref(), "delete")
            .await?;

        // Credentials first, user last: a registry or token store that
        // cannot be reached stops the erasure here, before anything is
        // gone, rather than leaving a live session or token for a user the
        // store no longer knows. The tokens go before the sessions, so that
        // no token is left to refresh into a session once they are ended,
        // and again after them.
        self.revoke_refresh_tokens(user_id).await?;
        self.end_user_sessions(user_id).await?;
        self.revoke_refresh_tokens(user_id).await?;

        let service = self.clone();
        let actor = actor.id().copied();
        run_to_end("an erasure", async move {
            service.erase_and_record(&user, actor).await
        })
        .await?
    }

    /// Erase `user`, end what a login left meanwhile, and write the row.
    async fn erase_and_record(
        &self,
        user: &crate::authn::types::User,
        actor: Option<crate::authn::ids::UserId>,
    ) -> Result<(), AuthnError<I::Error>> {
        let user_id = &user.id;
        self.inner
            .identity
            .delete_user(user_id)
            .await
            .map_err(AuthnError::Store)?;

        // A login that read the account before it was gone may have
        // registered since the sessions were ended. What fails here is
        // reported once the erasure is on record.
        self.revoke_refresh_tokens_early(user_id).await;
        let sessions_ended = self.end_user_sessions(user_id).await;
        let revoked = self.revoke_refresh_tokens(user_id).await;

        let mut builder = AuthEventBuilder::success(AuthEventType::AccountDeleted)
            .attributed_to(&user.id, &user.tenant_id);
        if let Some(actor_id) = actor {
            builder = builder.with_actor(actor_id);
        }
        self.emit_audit(builder).await?;

        sessions_ended?;
        revoked?;
        Ok(())
    }

    async fn activate_user_inner(
        &self,
        actor: Actor<'_>,
        expected_tenant: Option<crate::authn::ids::TenantId>,
        user_id: &crate::authn::ids::UserId,
    ) -> Result<(), AuthnError<I::Error>> {
        let user = self
            .verify_admin_target_in_tenant(
                user_id,
                actor.id(),
                expected_tenant.as_ref(),
                "activate",
            )
            .await?;

        self.inner
            .identity
            .activate_user(user_id)
            .await
            .map_err(AuthnError::Store)?;

        let mut builder = AuthEventBuilder::success(AuthEventType::AccountActivated)
            .attributed_to(&user.id, &user.tenant_id);
        if let Some(actor_id) = actor.id() {
            builder = builder.with_actor(*actor_id);
        }

        self.emit_audit(builder).await?;

        Ok(())
    }
}

impl<I, F> RequestAuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// Resolve `user_id` to a [`User`](crate::authn::types::User) and
    /// enforce the expected-tenant rail.
    ///
    /// Returns the resolved user on success. Returns
    /// `Err(AuthnError::NoFlow)` if the user does not exist (admin
    /// targeting a deleted/never-existed id) or
    /// `Err(AuthnError::CrossTenant)` when `expected_tenant` is `Some`
    /// and the resolved user's tenant doesn't match. The
    /// `action_label` parameter is only used in the warn-log
    /// message ("cross-tenant {action} refused") so SOC
    /// dashboards can distinguish suspend vs activate vs any future
    /// admin action; **it is not user-controlled**: call sites pass
    /// short literal strings.
    ///
    /// This converged helper replaced duplicated bodies in
    /// `suspend_user_inner` and `activate_user_inner`; `delete_user_inner`
    /// uses it too. A future admin action (e.g.
    /// `force_password_reset_inner`) can adopt the same fail-closed rail
    /// with a single call rather than re-implementing it.
    async fn verify_admin_target_in_tenant(
        &self,
        user_id: &crate::authn::ids::UserId,
        actor: Option<&crate::authn::ids::UserId>,
        expected_tenant: Option<&crate::authn::ids::TenantId>,
        action_label: &'static str,
    ) -> Result<crate::authn::types::User, AuthnError<I::Error>> {
        // With a tenant named, resolve within it. A user of another tenant
        // and a user that does not exist are then the same `CrossTenant`
        // refusal, so the answer does not say which ids exist elsewhere,
        // and both write the same failed audit row naming the actor.
        let user = match expected_tenant {
            Some(expected) => {
                let found = self
                    .inner
                    .identity
                    .get_user_in_tenant(user_id, expected)
                    .await
                    .map_err(AuthnError::Store)?;
                match found {
                    Some(user) => user,
                    None => {
                        tracing::warn!(
                            user_id = %user_id,
                            expected_tenant = %expected,
                            actor = ?actor,
                            action = %action_label,
                            "cross-tenant admin action refused"
                        );
                        let event_type = match action_label {
                            "suspend" => AuthEventType::AccountSuspended,
                            "delete" => AuthEventType::AccountDeleted,
                            _ => AuthEventType::AccountActivated,
                        };
                        let mut builder = AuthEventBuilder::failure(event_type)
                            .maybe_attributed_to(None, Some(expected))
                            .with_error(crate::authn::event::AuthFailureReason::from(
                                "cross_tenant_admin_action",
                            ));
                        if let Some(actor_id) = actor {
                            builder = builder.with_actor(*actor_id);
                        }
                        self.emit_audit(builder).await?;
                        return Err(AuthnError::CrossTenant);
                    }
                }
            }
            None => self
                .inner
                .identity
                .get_user(user_id)
                .await
                .map_err(AuthnError::Store)?
                .ok_or(AuthnError::NoFlow)?,
        };
        Ok(user)
    }
}
