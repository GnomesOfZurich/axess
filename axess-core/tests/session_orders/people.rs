//! The mock identity store of one request. A row of the audit log that the
//! statements read is a step, and so is a call about the account of Carol, who
//! signs up: the requests share both. Every other call is a private one, since
//! each request has a mock of its own.

use axess_core::Timestamp;
use axess_core::authn::event::AuthEvent;
use axess_core::authn::factor::PasswordRules;
use axess_core::authn::ids::{TenantId, UserId};
use axess_core::authn::store::{AuditOutcome, IdentityAdmin, IdentityAuthnLog, IdentityLookup};
use axess_core::authn::types::{
    EntityState, IpPolicy, LockoutPolicy, StatusDetail, Tenant, Throttle, ThrottleState,
    ThrottleSubject, User,
};
use axess_core::testing::mock_authn::{MockIdentityStore, MockStoreError};

use crate::doubles::Gated;
use crate::ledger::{Ledger, Person};
use crate::steps::{At, Grant};

pub struct GatedPeople {
    pub people: MockIdentityStore,
    pub gated: Gated,
}

impl GatedPeople {
    async fn private(&self, what: &'static str) -> &MockIdentityStore {
        self.gated.lane.step(At::Private, what).await;
        &self.people
    }

    /// Whether the account asked for is there, to a call about Carol's, and
    /// `None` to one about another.
    async fn signed_up(&self, asked: bool, what: &'static str) -> Option<bool> {
        if !asked {
            return None;
        }
        self.gated.lane.step(At::Account, what).await;
        let there = self.gated.shared.ledger().signed_up;
        self.gated.lane.note(&there);
        Some(there)
    }

    async fn has_no_account(&self, user_id: &UserId, what: &'static str) -> bool {
        let carol = *user_id == Person::Carol.id();
        self.signed_up(carol, what).await == Some(false)
    }
}

impl IdentityLookup for GatedPeople {
    type Error = MockStoreError;

    async fn find_user(
        &self,
        identifier: &str,
        tenant_id: &TenantId,
    ) -> Result<Option<User>, MockStoreError> {
        let carol = identifier == Person::Carol.name();
        if self.signed_up(carol, "find_user").await == Some(false) {
            return Ok(None);
        }
        let people = self.private("find_user").await;
        people.find_user(identifier, tenant_id).await
    }

    async fn get_user(&self, user_id: &UserId) -> Result<Option<User>, MockStoreError> {
        if self.has_no_account(user_id, "get_user").await {
            return Ok(None);
        }
        self.private("get_user").await.get_user(user_id).await
    }

    async fn get_tenant(&self, tenant_id: &TenantId) -> Result<Option<Tenant>, MockStoreError> {
        self.private("get_tenant").await.get_tenant(tenant_id).await
    }

    async fn find_tenant(&self, identifier: &str) -> Result<Option<Tenant>, MockStoreError> {
        let people = self.private("find_tenant").await;
        people.find_tenant(identifier).await
    }

    async fn default_tenant(&self) -> Result<Tenant, MockStoreError> {
        self.private("default_tenant").await.default_tenant().await
    }

    async fn account_status(&self, user_id: &UserId) -> Result<EntityState, MockStoreError> {
        if self.has_no_account(user_id, "account_status").await {
            return Err(MockStoreError::NotFound);
        }
        let people = self.private("account_status").await;
        people.account_status(user_id).await
    }

    fn lockout_policy_for_tenant(&self, tenant_id: &TenantId) -> LockoutPolicy {
        self.people.lockout_policy_for_tenant(tenant_id)
    }

    async fn password_rules_for_tenant(
        &self,
        tenant_id: &TenantId,
    ) -> Result<PasswordRules, MockStoreError> {
        let people = self.private("password_rules_for_tenant").await;
        people.password_rules_for_tenant(tenant_id).await
    }

    async fn ip_policy_for_tenant(&self, tenant_id: &TenantId) -> Result<IpPolicy, MockStoreError> {
        let people = self.private("ip_policy_for_tenant").await;
        people.ip_policy_for_tenant(tenant_id).await
    }
}

impl IdentityAuthnLog for GatedPeople {
    async fn record_event(&self, event: AuthEvent) -> Result<AuditOutcome, MockStoreError> {
        if !Ledger::reads(&event) {
            return self.private("record_event").await.record_event(event).await;
        }
        let grant = self.gated.lane.step(At::Audit, "record_event").await;
        if grant == Grant::Refused {
            self.gated.lane.note(&"not recorded");
            self.gated.shared.ledger().does_not_record(&event);
            return Err(MockStoreError::Unavailable);
        }
        self.gated.shared.ledger().records(&event);
        self.people.record_event(event).await
    }

    async fn record_failed_attempt(
        &self,
        user_id: &UserId,
        policy: &LockoutPolicy,
    ) -> Result<u32, MockStoreError> {
        let people = self.private("record_failed_attempt").await;
        people.record_failed_attempt(user_id, policy).await
    }

    async fn failed_attempts(
        &self,
        user_id: &UserId,
        policy: &LockoutPolicy,
    ) -> Result<(u32, Option<Timestamp>), MockStoreError> {
        let people = self.private("failed_attempts").await;
        people.failed_attempts(user_id, policy).await
    }

    async fn reserve_attempt(
        &self,
        user_id: &UserId,
        policy: &LockoutPolicy,
    ) -> Result<Option<u32>, MockStoreError> {
        let people = self.private("reserve_attempt").await;
        people.reserve_attempt(user_id, policy).await
    }

    async fn release_attempt(&self, user_id: &UserId) -> Result<(), MockStoreError> {
        let people = self.private("release_attempt").await;
        people.release_attempt(user_id).await
    }

    async fn throttle_state(
        &self,
        key: &ThrottleSubject,
    ) -> Result<Option<ThrottleState>, MockStoreError> {
        let people = self.private("throttle_state").await;
        people.throttle_state(key).await
    }

    async fn record_throttle_failure(
        &self,
        key: &ThrottleSubject,
        throttle: &Throttle,
    ) -> Result<(), MockStoreError> {
        let people = self.private("record_throttle_failure").await;
        people.record_throttle_failure(key, throttle).await
    }

    async fn clear_throttle(&self, key: &ThrottleSubject) -> Result<(), MockStoreError> {
        self.private("clear_throttle")
            .await
            .clear_throttle(key)
            .await
    }

    async fn reset_failed_attempts(&self, user_id: &UserId) -> Result<(), MockStoreError> {
        let people = self.private("reset_failed_attempts").await;
        people.reset_failed_attempts(user_id).await
    }

    async fn record_last_login(
        &self,
        user_id: &UserId,
        at: Timestamp,
    ) -> Result<(), MockStoreError> {
        let people = self.private("record_last_login").await;
        people.record_last_login(user_id, at).await
    }
}

impl IdentityAdmin for GatedPeople {
    async fn create_tenant(&self, tenant: Tenant) -> Result<(), MockStoreError> {
        self.people.create_tenant(tenant).await
    }

    async fn create_user(&self, user: User) -> Result<(), MockStoreError> {
        assert_eq!(user.id, Person::Carol.id(), "only Carol signs up");
        self.gated.lane.step(At::Account, "create_user").await;
        let taken = std::mem::replace(&mut self.gated.shared.ledger().signed_up, true);
        self.gated.lane.note(&taken);
        if taken {
            return Err(MockStoreError::AlreadyExists);
        }
        Ok(())
    }

    async fn activate_user(&self, user_id: &UserId) -> Result<(), MockStoreError> {
        self.people.activate_user(user_id).await
    }

    async fn suspend_user(
        &self,
        user_id: &UserId,
        detail: StatusDetail,
    ) -> Result<(), MockStoreError> {
        self.people.suspend_user(user_id, detail).await
    }

    async fn delete_user(&self, user_id: &UserId) -> Result<(), MockStoreError> {
        self.people.delete_user(user_id).await
    }

    async fn delete_candidates_created_before(
        &self,
        before: Timestamp,
        limit: usize,
    ) -> Result<Vec<User>, MockStoreError> {
        self.people
            .delete_candidates_created_before(before, limit)
            .await
    }

    async fn assign_webauthn_id(
        &self,
        user_id: &UserId,
        minted: uuid::Uuid,
    ) -> Result<Option<uuid::Uuid>, MockStoreError> {
        self.people.assign_webauthn_id(user_id, minted).await
    }
}
