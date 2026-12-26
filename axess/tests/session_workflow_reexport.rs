//! An application's own workflow step (`AuthSession::set_pending_workflow`)
//! is built from names of the facade alone.
#![cfg(feature = "testing")]

use axess::authn::{TenantId, UserId};
use axess::session::{WorkflowKind, WorkflowState};
use axess::testing::{MockClock, test_session};
use axess::{AuthState, Clock, SystemRng};

#[tokio::test]
async fn an_application_enters_and_leaves_a_workflow_of_its_own() {
    let session = test_session();
    let (user, tenant) = (UserId::new(&SystemRng), TenantId::new(&SystemRng));
    let kyc = WorkflowState::new(
        WorkflowKind::Custom("kyc".into()),
        2,
        MockClock::at_reference().now(),
    );

    session.set_pending_workflow(user, tenant, kyc).await;
    let pending = session.data().await.auth_state;
    assert!(
        matches!(
            &pending,
            AuthState::PendingWorkflow { workflow, .. }
                if workflow.kind == WorkflowKind::Custom("kyc".into())
        ),
        "{pending:?}"
    );
    assert!(!session.is_authenticated().await, "not signed in meanwhile");

    session.clear().await;
    assert!(session.data().await.auth_state.is_guest());
}
