//! What an administrator did between the two steps of a signup stands: the
//! right secret does not undo it. An outage at that check keeps the signup.

use super::*;
use crate::authn::event::AuthEventStatus;
use crate::authn::service::{AuthnService, SignupOutcome};
use crate::authn::store::IdentityLookup;
use crate::authn::types::StatusDetail;
use crate::authn::{AuditContext, RequestAudit};
use crate::session::store::{MemorySessionRegistry, SessionRegistry};
use crate::testing::fixtures::{start, test_clock, test_tenant, test_user, tid, uid};
use crate::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use crate::testing::test_session;
use axess_clock::testing::Shift;
use axess_clock::{SignedDuration, Until};
use std::sync::Arc;

/// Alice's signup, begun in the tenant `t1` and waiting for its secret.
struct Begun {
    service: RequestAuthnService<MockIdentityStore, MockFactorStore>,
    identity: MockIdentityStore,
    registry: MemorySessionRegistry,
    session: AuthSession,
    secret: String,
}

impl Begun {
    fn over(identity: MockIdentityStore) -> Self {
        let clock = test_clock();
        let identity = identity
            .with_clock(clock.clone())
            .with_tenant(test_tenant());
        let registry = MemorySessionRegistry::new().with_clock(Arc::new(clock.clone()));
        let service = AuthnService::builder(identity.clone(), MockFactorStore::new())
            .with_clock(clock)
            .with_registry(registry.clone())
            .build()
            .with_audit_context(RequestAudit::for_test(AuditContext::default()));
        Self {
            service,
            identity,
            registry,
            session: test_session(),
            secret: "the-secret".to_owned(),
        }
    }

    /// A signup that holds its account in the session.
    async fn new() -> Self {
        let mut begun = Self::over(MockIdentityStore::new());
        let alice = test_user("u1", "alice@example.com");
        let outcome = begun
            .service
            .begin_signup(alice, None, "default", &begun.session)
            .await;
        let Ok(SignupOutcome::Started(Some(verification))) = outcome else {
            panic!("{outcome:?}");
        };
        begun.secret = verification.secret().to_owned();
        begun
    }

    /// A signup of an earlier release, whose account is stored as `status`.
    async fn earlier(status: EntityState) -> Self {
        let mut alice = test_user("u1", "alice@example.com");
        alice.status = status;
        let begun = Self::over(MockIdentityStore::new().with_user(alice));
        let workflow = WorkflowState::new(WorkflowKind::Signup, 1, start()).with_verification(
            secret_digest(&begun.secret),
            Until::At(start().plus(SignedDuration::hours(1))),
        );
        begun
            .session
            .set_pending_workflow(uid("u1"), tid("t1"), workflow)
            .await;
        begun
    }

    async fn complete(&self) -> Result<(), AuthnError<crate::testing::MockStoreError>> {
        self.service
            .complete_signup(&self.session, &self.secret)
            .await
    }

    /// The reasons of the refusals recorded, with the user each names.
    fn refusals(&self) -> Vec<(String, Option<UserId>)> {
        let failed = |e: &&crate::authn::event::AuthEvent| {
            e.event_type == AuthEventType::SignupStarted
                && e.event_status == AuthEventStatus::Failure
        };
        let reason = |e: &crate::authn::event::AuthEvent| {
            let reason = e.error.as_ref().map(|r| r.as_str().to_owned());
            (reason.unwrap_or_default(), e.user_id)
        };
        self.identity
            .events()
            .iter()
            .filter(failed)
            .map(reason)
            .collect()
    }

    /// The signup is over: a guest's session, none registered.
    async fn assert_over(&self, case: &str) {
        let state = self.session.auth_state().await;
        assert!(matches!(state, AuthState::Guest), "{case}: {state:?}");
        let held = self.registry.active_sessions(&uid("u1")).await.unwrap();
        assert!(held.is_empty(), "{case}");
    }
}

fn on_hold() -> EntityState {
    EntityState::Suspended(StatusDetail::administrative("hold", start()))
}

/// An account suspended or closed since the signup began stays so, and one
/// that is active already is not signed in to by the signup's secret.
#[tokio::test]
async fn only_an_account_still_waiting_is_activated() {
    let closed = EntityState::Terminated(StatusDetail::administrative("closed", start()));
    for status in [on_hold(), closed, EntityState::Active] {
        let case = format!("{status:?}");
        let begun = Begun::earlier(status.clone()).await;

        let refused = begun.complete().await;

        assert!(
            matches!(&refused, Err(AuthnError::NotActive(s)) if *s == status),
            "{case}: {refused:?}"
        );
        let stored = begun.identity.account_status(&uid("u1")).await.unwrap();
        assert_eq!(stored, status, "{case}");
        begun.assert_over(&case).await;
        let named = ("not_awaiting_activation".to_owned(), Some(uid("u1")));
        assert_eq!(begun.refusals(), [named], "{case}");
    }
}

/// A tenant suspended since the signup began takes no account, and the
/// signup is over. A tenant that could not be read says nothing: the signup
/// stays pending, nothing is recorded, and the same secret completes it.
#[tokio::test]
async fn a_tenant_on_hold_ends_the_signup_and_an_unread_one_keeps_it() {
    for earlier in [false, true] {
        let case = format!("of an earlier release: {earlier}");
        let begin = async || match earlier {
            true => Begun::earlier(EntityState::Candidate).await,
            false => Begun::new().await,
        };

        let begun = begin().await;
        let mut tenant = test_tenant();
        tenant.status = on_hold();
        let _ = begun.identity.clone().with_tenant(tenant);
        let refused = begun.complete().await;
        assert!(
            matches!(&refused, Err(AuthnError::NotActive(s)) if *s == on_hold()),
            "{case}: {refused:?}"
        );
        begun.assert_over(&case).await;
        let named = earlier.then(|| uid("u1"));
        assert_eq!(
            begun.refusals(),
            [("tenant_not_active".to_owned(), named)],
            "{case}"
        );
        let stored = begun.identity.get_user(&uid("u1")).await.unwrap();
        assert!(stored.is_none_or(|u| !u.status.is_active()), "{case}");

        let begun = begin().await;
        begun.identity.fail_next_get_tenant();
        let unread = begun.complete().await;
        assert!(
            matches!(unread, Err(AuthnError::Store(_))),
            "{case}: {unread:?}"
        );
        assert!(begun.refusals().is_empty(), "{case}");
        begun.complete().await.expect(&case);
        assert!(begun.session.is_authenticated().await, "{case}");
    }
}
