//! A provider login refused at its completion leaves one failed row that says
//! why, as one refused at its callback does: the callback's own row says that
//! the provider vouched for the person, so without it the trail would hold a
//! login that worked.

#![cfg(all(feature = "oauth", feature = "testing", feature = "memory"))]

use std::sync::Arc;

use axess_clock::{Clock as _, testing::MockClock};
use axess_core::authn::error::AuthnError;
use axess_core::authn::event::{AuthEvent, AuthEventStatus, AuthEventType, AuthFailureReason};
use axess_core::authn::factor::{FactorKind, FederatedProvider};
use axess_core::authn::service::{AuthnService, OAuthCallbackRoute, RequestAuthnService};
use axess_core::authn::types::{EntityState, StatusDetail, User};
use axess_core::authn::{AuditContext, RequestAudit};
use axess_core::federation::sid_store::SidStore;
use axess_core::session::extractor::AuthSession;
use axess_core::session::store::MemorySessionRegistry;
use axess_core::testing::fixtures as common;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore, MockStoreError};
use axess_core::testing::test_session;
use axess_factors::oauth::{MockOAuthProvider, OAuthClaims, OAuthLoginOptions, keys};

const ISSUER: &str = "https://idp.example";

struct World {
    service: RequestAuthnService<MockIdentityStore, MockFactorStore>,
    identity: MockIdentityStore,
    clock: MockClock,
    session: AuthSession,
    claims: OAuthClaims,
}

/// A login of Alice in `status`, back from her provider and not completed.
async fn at_the_completion(status: EntityState) -> World {
    let clock = common::test_clock();
    let mut user = common::test_user("u1", "alice");
    user.status = status;
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(common::test_tenant())
        .with_user(user);
    let idp = MockOAuthProvider::new("idp")
        .with_clock(Arc::new(clock.clone()))
        .with_issuer(ISSUER)
        .with_user("idp-alice", "alice@example.org", vec![], vec![]);
    let service = AuthnService::builder(identity.clone(), MockFactorStore::new())
        .with_clock(clock.clone())
        .with_registry(MemorySessionRegistry::new().with_clock(Arc::new(clock.clone())))
        .with_oauth_provider(idp)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();
    service
        .begin_oauth_login("idp", &OAuthLoginOptions::default(), &session)
        .await
        .expect("begins");
    let state = session.get_custom(keys::CSRF_STATE).await.expect("state");
    let claims = service
        .finish_oauth_login(
            OAuthCallbackRoute::global("idp"),
            "code",
            state.as_str().expect("text"),
            None,
            &session,
        )
        .await
        .expect("the code is exchanged");
    World {
        service,
        identity,
        clock,
        session,
        claims,
    }
}

/// Complete the login of `world` for `user`, which is refused, and the one
/// row that leaves.
async fn refused(world: &World, user: &User) -> (AuthnError<MockStoreError>, AuthEvent) {
    let before = world.identity.events().len();
    let presented = world.session.session_key().await;

    let refusal = world
        .service
        .complete_oauth_login(user, &world.claims, &world.session)
        .await
        .expect_err("the login is refused");

    assert!(!world.session.is_authenticated().await);
    let mut rows = world.identity.events().split_off(before);
    assert_eq!(rows.len(), 1, "one row says why: {rows:?}");
    let row = rows.remove(0);
    assert_eq!(row.event_type, AuthEventType::LoginAttempt);
    assert_eq!(row.user_id, Some(user.id));
    assert_eq!(row.tenant_id, Some(user.tenant_id));
    assert_eq!(row.session_key, Some(presented));
    assert_eq!(
        row.factor_kind,
        Some(FactorKind::Federated(FederatedProvider::Custom(
            "idp".into()
        )))
    );
    (refusal, row)
}

fn alice() -> User {
    common::test_user("u1", "alice")
}

/// The control: a login that is completed leaves no failed row, and the time
/// of it as the person's last one, as every other login does.
#[tokio::test]
async fn a_completed_login_is_the_persons_last_one() {
    let world = at_the_completion(EntityState::Active).await;
    let before = world.identity.events().len();
    assert_eq!(world.identity.last_login(&alice().id), None);

    world
        .service
        .complete_oauth_login(&alice(), &world.claims, &world.session)
        .await
        .expect("signed in");

    let rows = world.identity.events().split_off(before);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].event_type, AuthEventType::Authenticated);
    let last = world.identity.last_login(&alice().id);
    assert_eq!(last, Some(world.clock.now()));
}

#[tokio::test]
async fn claims_that_are_not_the_callbacks_leave_a_row() {
    let mut world = at_the_completion(EntityState::Active).await;
    world.claims.subject = "idp-mallory".into();

    let (refusal, row) = refused(&world, &alice()).await;

    assert!(matches!(refusal, AuthnError::NoFlow), "{refusal:?}");
    assert_eq!(row.event_status, AuthEventStatus::Failure);
    assert_eq!(row.error, Some(AuthFailureReason::from("claims_mismatch")));
}

#[tokio::test]
async fn a_callback_too_long_ago_leaves_a_row() {
    let world = at_the_completion(EntityState::Active).await;
    world.clock.advance_secs(60 * 60);

    let (refusal, row) = refused(&world, &alice()).await;

    assert!(matches!(refusal, AuthnError::NoFlow), "{refusal:?}");
    assert_eq!(row.error, Some(AuthFailureReason::CeremonyExpired));
}

#[tokio::test]
async fn a_logout_since_the_callback_leaves_a_row() {
    let world = at_the_completion(EntityState::Active).await;
    world.clock.advance_secs(1);
    let sids = world.service.sid_map();
    SidStore::note_logout(
        &sids,
        ISSUER,
        None,
        Some("idp-alice"),
        None,
        world.clock.now(),
    )
    .await
    .expect("noted");

    let (refusal, row) = refused(&world, &alice()).await;

    assert!(matches!(refusal, AuthnError::NoFlow), "{refusal:?}");
    assert_eq!(
        row.error,
        Some(AuthFailureReason::from("logged_out_since_callback"))
    );
}

/// A suspended account's row is a locked one, as at every other step of a
/// login.
#[tokio::test]
async fn a_suspended_account_leaves_a_locked_row() {
    let held = EntityState::Suspended(StatusDetail::administrative("hold", common::start()));
    let world = at_the_completion(held).await;
    let (refusal, row) = refused(&world, &alice()).await;
    assert!(matches!(refusal, AuthnError::Locked { .. }), "{refusal:?}");
    assert_eq!(row.event_status, AuthEventStatus::Locked);
}

/// An account in another state that may not log in leaves a failed row.
#[tokio::test]
async fn an_account_that_is_not_active_yet_leaves_a_failed_row() {
    let world = at_the_completion(EntityState::Candidate).await;
    let (refusal, row) = refused(&world, &alice()).await;
    assert!(matches!(refusal, AuthnError::NotActive(_)), "{refusal:?}");
    assert_eq!(row.event_status, AuthEventStatus::Failure);
    assert_eq!(row.error, Some(AuthFailureReason::NotActive));
}

/// No refusal goes unrecorded: a row the store does not take is the answer in
/// place of the refusal, and nobody is signed in.
#[tokio::test]
async fn a_refusal_whose_row_is_not_written_says_so() {
    let mut world = at_the_completion(EntityState::Active).await;
    world.claims.subject = "idp-mallory".into();
    world.identity.arm_record_event_failure();

    let refusal = world
        .service
        .complete_oauth_login(&alice(), &world.claims, &world.session)
        .await;

    assert!(matches!(refusal, Err(AuthnError::Store(_))), "{refusal:?}");
    assert!(!world.session.is_authenticated().await);
}
