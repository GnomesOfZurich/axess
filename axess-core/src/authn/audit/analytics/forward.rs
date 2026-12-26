//! The administrative and password traits of the inner store, forwarded, so
//! that the log over a full identity store is one: an
//! [`AuthnService`](crate::authn::service::AuthnService) takes it, and the
//! password reset and history of the inner store stay reachable.

use std::future::Future;

use axess_clock::Timestamp;
use uuid::Uuid;

use super::{AuditLogWithAnalytics, AuthnAnalyticsSink, RichAuthnEvent};
use crate::authn::event::AuthEvent;
use crate::authn::ids::UserId;
use crate::authn::store::{
    IdentityAdmin, IdentityAuthnLog, IdentityPasswordHistory, IdentityPasswordReset,
};
use crate::authn::types::{StatusDetail, Tenant, User};

impl<L, S, E, EFut> IdentityAdmin for AuditLogWithAnalytics<L, S, E>
where
    L: IdentityAdmin,
    S: AuthnAnalyticsSink,
    E: Fn(AuthEvent) -> EFut + Send + Sync + 'static,
    EFut: Future<Output = RichAuthnEvent> + Send + 'static,
{
    fn create_tenant(
        &self,
        tenant: Tenant,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.inner.create_tenant(tenant)
    }

    fn create_user(&self, user: User) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.inner.create_user(user)
    }

    fn activate_user(
        &self,
        user_id: &UserId,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.inner.activate_user(user_id)
    }

    fn suspend_user(
        &self,
        user_id: &UserId,
        detail: StatusDetail,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.inner.suspend_user(user_id, detail)
    }

    fn delete_user(
        &self,
        user_id: &UserId,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.inner.delete_user(user_id)
    }

    fn delete_candidates_created_before(
        &self,
        before: Timestamp,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<User>, Self::Error>> + Send {
        self.inner.delete_candidates_created_before(before, limit)
    }

    fn assign_webauthn_id(
        &self,
        user_id: &UserId,
        minted: Uuid,
    ) -> impl Future<Output = Result<Option<Uuid>, Self::Error>> + Send {
        self.inner.assign_webauthn_id(user_id, minted)
    }
}

impl<L, S, E, EFut> IdentityPasswordReset for AuditLogWithAnalytics<L, S, E>
where
    L: IdentityAuthnLog + IdentityPasswordReset,
    S: AuthnAnalyticsSink,
    E: Fn(AuthEvent) -> EFut + Send + Sync + 'static,
    EFut: Future<Output = RichAuthnEvent> + Send + 'static,
{
    fn store_reset_token(
        &self,
        user_id: &UserId,
        token_hash: &str,
        expires_at: Timestamp,
        now: Timestamp,
        max_live: usize,
    ) -> impl Future<Output = Result<bool, Self::Error>> + Send {
        self.inner
            .store_reset_token(user_id, token_hash, expires_at, now, max_live)
    }

    fn verify_reset_token(
        &self,
        user_id: &UserId,
        token_hash: &str,
        now: Timestamp,
    ) -> impl Future<Output = Result<bool, Self::Error>> + Send {
        self.inner.verify_reset_token(user_id, token_hash, now)
    }

    fn check_reset_token(
        &self,
        user_id: &UserId,
        token_hash: &str,
        now: Timestamp,
    ) -> impl Future<Output = Result<bool, Self::Error>> + Send {
        self.inner.check_reset_token(user_id, token_hash, now)
    }
}

impl<L, S, E, EFut> IdentityPasswordHistory for AuditLogWithAnalytics<L, S, E>
where
    L: IdentityAuthnLog + IdentityPasswordHistory,
    S: AuthnAnalyticsSink,
    E: Fn(AuthEvent) -> EFut + Send + Sync + 'static,
    EFut: Future<Output = RichAuthnEvent> + Send + 'static,
{
    fn record_password_hash(
        &self,
        user_id: &UserId,
        hash: &str,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.inner.record_password_hash(user_id, hash)
    }

    fn password_history(
        &self,
        user_id: &UserId,
        count: usize,
    ) -> impl Future<Output = Result<Vec<String>, Self::Error>> + Send {
        self.inner.password_history(user_id, count)
    }
}
