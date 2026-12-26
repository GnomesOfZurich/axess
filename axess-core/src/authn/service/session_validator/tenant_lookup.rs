//! The tenant cross-check asks the identity store for the user's tenant
//! only, never for the whole user.

use std::io::Error;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use super::*;
use crate::authn::ids::{TenantId, UserId};
use crate::authn::types::{EntityState, Tenant, User};
use crate::session::extractor::AuthSession;
use crate::session::layer::{SessionHandle, SessionInner};

/// A lookup whose `get_user` must not be called: only the narrow tenant
/// projection is implemented.
struct TenantOnly {
    tenant: TenantId,
    tenant_calls: AtomicUsize,
    down: AtomicBool,
}

impl IdentityLookup for TenantOnly {
    type Error = Error;

    async fn find_user(&self, _: &str, _: &TenantId) -> Result<Option<User>, Error> {
        unreachable!("not used by the validator")
    }
    async fn get_user(&self, _: &UserId) -> Result<Option<User>, Error> {
        unreachable!("the tenant cross-check must not load the whole user")
    }
    async fn get_user_tenant(&self, _: &UserId) -> Result<Option<TenantId>, Error> {
        self.tenant_calls.fetch_add(1, Ordering::SeqCst);
        if self.down.load(Ordering::SeqCst) {
            return Err(Error::other("the identity store did not answer"));
        }
        Ok(Some(self.tenant))
    }
    async fn get_tenant(&self, _: &TenantId) -> Result<Option<Tenant>, Error> {
        unreachable!("not used by the validator")
    }
    async fn find_tenant(&self, _: &str) -> Result<Option<Tenant>, Error> {
        unreachable!("not used by the validator")
    }
    async fn default_tenant(&self) -> Result<Tenant, Error> {
        unreachable!("not used by the validator")
    }
    async fn account_status(&self, _: &UserId) -> Result<EntityState, Error> {
        unreachable!("not used by the validator")
    }
    fn lockout_policy_for_tenant(&self, _: &TenantId) -> crate::authn::types::LockoutPolicy {
        unreachable!("not used by the validator")
    }
    async fn password_rules_for_tenant(
        &self,
        _: &TenantId,
    ) -> Result<crate::authn::factor::PasswordRules, Error> {
        unreachable!("not used by the validator")
    }
    async fn ip_policy_for_tenant(
        &self,
        _: &TenantId,
    ) -> Result<crate::authn::types::IpPolicy, Error> {
        unreachable!("not used by the validator")
    }
}

async fn session_in(tenant: TenantId) -> AuthSession {
    let inner = SessionInner::detached(std::sync::Arc::new(axess_rng::SystemRng));
    let session = AuthSession::from_handle(SessionHandle::new(inner));
    session
        .set_authenticated(
            axess_identity::testing::user("u"),
            tenant,
            axess_clock::testing::MockClock::reference_time(),
        )
        .await;
    session
}

#[tokio::test]
async fn the_cross_check_reads_only_the_tenant() {
    let tenant = axess_identity::testing::tenant("t");
    let store = Arc::new(TenantOnly {
        tenant,
        tenant_calls: AtomicUsize::new(0),
        down: AtomicBool::new(false),
    });
    let validator = SessionValidator {
        registry: None,
        identity: Some(Arc::new(IdentityWrapper(store.clone()))),
        audit: std::sync::Arc::new(crate::session::UnrecordedSessionEnds::quiet()),
    };

    let session = session_in(tenant).await;
    assert!(validator.is_valid(&session).await.unwrap());
    assert_eq!(store.tenant_calls.load(Ordering::SeqCst), 1);

    let other = axess_identity::testing::tenant("other");
    assert!(
        !validator.is_valid(&*session_in(other).await).await.unwrap(),
        "a session stating another tenant is invalid"
    );
}

/// An identity store that errs says nothing of the tenant: the session is
/// neither valid nor invalid, and it is valid again once the store answers.
#[tokio::test]
async fn a_failing_identity_store_leaves_the_session_unverified() {
    let tenant = axess_identity::testing::tenant("t");
    let store = Arc::new(TenantOnly {
        tenant,
        tenant_calls: AtomicUsize::new(0),
        down: AtomicBool::new(true),
    });
    let validator = SessionValidator {
        registry: None,
        identity: Some(Arc::new(IdentityWrapper(store.clone()))),
        audit: std::sync::Arc::new(crate::session::UnrecordedSessionEnds::quiet()),
    };
    let session = session_in(tenant).await;
    assert_eq!(validator.enforce(&session).await, Err(SessionUnverified));
    assert!(session.is_authenticated().await);

    store.down.store(false, Ordering::SeqCst);
    assert_eq!(validator.enforce(&session).await, Ok(true));
}
