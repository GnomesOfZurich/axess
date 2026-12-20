#![cfg(feature = "testing")]
//! `begin_signup` creates no account, so a `Candidate` row is one an earlier
//! release left. It holds its identifier until `purge_expired_candidates`
//! removes it once it is older than its lifetime, and a signup for its
//! identifier is answered as for any taken one, after the same work.

use axess_core::testing::fixtures as common;

use axess_clock::{
    Timestamp,
    testing::{MockClock, Shift},
};
use axess_core::authn::RequestAudit;
use axess_core::authn::{AuditContext, RequestAuthnService};
use axess_core::authn::{
    event::{AuthEventStatus, AuthEventType},
    ids::UserId,
    service::{AuthnService, DEFAULT_CANDIDATE_TTL, SignupOutcome},
    store::IdentityLookup,
    types::{EntityState, User},
};
use axess_core::session::data::{WorkflowKind, WorkflowState};
use axess_core::testing::{
    mock_authn::{MockFactorStore, MockIdentityStore},
    test_session,
};
use common::{test_tenant, tid, uid};
use std::time::Duration;

type Svc = RequestAuthnService<MockIdentityStore, MockFactorStore>;

fn candidate(id: &str, identifier: &str, created_at: Timestamp) -> User {
    User {
        id: uid(id),
        tenant_id: tid("t1"),
        identifier: identifier.into(),
        display_name: identifier.into(),
        status: EntityState::Candidate,
        webauthn_id: None,
        created_by: UserId::system(),
        created_at,
        updated_by: UserId::system(),
        updated_at: created_at,
    }
}

fn rig(
    configure: impl FnOnce(AuthnServiceBuilder) -> AuthnServiceBuilder,
) -> (Svc, MockClock, MockIdentityStore) {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    let builder =
        AuthnService::builder(identity.clone(), MockFactorStore::new()).with_clock(clock.clone());
    let svc = configure(builder)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    (svc, clock, identity)
}

type AuthnServiceBuilder =
    axess_core::authn::service::AuthnServiceBuilder<MockIdentityStore, MockFactorStore>;

/// A candidate an earlier release created at the reference instant.
fn left_behind(identity: &MockIdentityStore, id: &str, identifier: &str) {
    let _ = identity
        .clone()
        .with_user(candidate(id, identifier, common::start()));
}

async fn begin(svc: &Svc, who: &str, identifier: &str) -> SignupOutcome {
    svc.begin_signup(
        candidate(who, identifier, common::start()),
        None,
        "default",
        &test_session(),
    )
    .await
    .unwrap()
}

async fn holds(identity: &MockIdentityStore, identifier: &str) -> Option<UserId> {
    identity
        .find_user(identifier, &tid("t1"))
        .await
        .unwrap()
        .map(|user| user.id)
}

fn past(clock: &MockClock, ttl: Duration, extra: axess_clock::SignedDuration) {
    clock.advance(
        axess_clock::SignedDuration::try_from(ttl)
            .unwrap()
            .checked_add(extra)
            .unwrap(),
    );
}

#[tokio::test]
async fn a_signup_leaves_no_candidate_behind() {
    let (svc, clock, identity) = rig(|b| b);
    assert!(matches!(
        begin(&svc, "nobody", "alice@corp.example").await,
        SignupOutcome::Started(Some(_))
    ));
    assert_eq!(holds(&identity, "alice@corp.example").await, None);

    past(
        &clock,
        DEFAULT_CANDIDATE_TTL,
        axess_clock::SignedDuration::seconds(1),
    );
    assert_eq!(svc.purge_expired_candidates(100).await.unwrap(), 0);
}

#[tokio::test]
async fn an_expired_candidate_holds_its_identifier_until_the_sweep() {
    let (svc, clock, identity) = rig(|b| b);
    left_behind(&identity, "attacker", "alice@corp.example");
    past(
        &clock,
        DEFAULT_CANDIDATE_TTL,
        axess_clock::SignedDuration::seconds(1),
    );

    let out = begin(&svc, "victim", "alice@corp.example").await;
    assert!(
        matches!(out, SignupOutcome::Started(None)),
        "the begin takes no row over: {out:?}"
    );
    assert_eq!(
        holds(&identity, "alice@corp.example").await,
        Some(uid("attacker"))
    );

    assert_eq!(svc.purge_expired_candidates(100).await.unwrap(), 1);
    assert!(
        identity
            .events()
            .iter()
            .any(|e| e.event_type == AuthEventType::AccountDeleted
                && e.user_id == Some(uid("attacker"))),
        "the release of the identifier is audited"
    );
    let out = begin(&svc, "victim", "alice@corp.example").await;
    assert!(matches!(out, SignupOutcome::Started(Some(_))), "{out:?}");
}

/// A signup an earlier release began left the candidate it created and
/// its session pending that candidate, with no account in the session.
/// Submitted again from that session, even past the candidate's lifetime,
/// it is resumed as that release resumed it: a new secret, a
/// `SignupResumed` row naming the candidate, and the new secret activates
/// the candidate.
#[tokio::test]
async fn the_session_an_earlier_release_left_pending_resumes_its_signup() {
    let (svc, clock, identity) = rig(|b| b);
    left_behind(&identity, "mine", "alice@corp.example");
    let session = test_session();
    let lapsed = common::start().plus(axess_clock::SignedDuration::hours(1));
    session
        .set_pending_workflow(
            uid("mine"),
            tid("t1"),
            WorkflowState::new(WorkflowKind::Signup, 1, common::start())
                .with_verification("0".repeat(64), axess_clock::Until::At(lapsed)),
        )
        .await;
    past(
        &clock,
        DEFAULT_CANDIDATE_TTL,
        axess_clock::SignedDuration::hours(1),
    );

    let out = svc
        .begin_signup(
            candidate("fresh", "alice@corp.example", common::start()),
            None,
            "default",
            &session,
        )
        .await
        .unwrap();

    let SignupOutcome::Started(Some(verification)) = out else {
        panic!("the signup is not resumed: {out:?}");
    };
    assert!(
        identity
            .events()
            .iter()
            .any(|e| e.event_type == AuthEventType::SignupResumed
                && e.event_status == AuthEventStatus::Success
                && e.user_id == Some(uid("mine"))),
        "the resumption is audited against the candidate"
    );
    svc.complete_signup(&session, verification.secret())
        .await
        .unwrap();
    assert!(
        identity
            .account_status(&uid("mine"))
            .await
            .unwrap()
            .is_active()
    );
    assert_eq!(
        holds(&identity, "alice@corp.example").await,
        Some(uid("mine"))
    );
}

#[tokio::test]
async fn the_lifetime_is_the_builders() {
    let (svc, clock, identity) = rig(|b| {
        b.with_signup_verification_ttl(Duration::from_secs(60))
            .with_candidate_ttl(Duration::from_secs(600))
    });
    left_behind(&identity, "first", "alice@corp.example");

    clock.advance(axess_clock::SignedDuration::seconds(601));

    assert_eq!(svc.purge_expired_candidates(100).await.unwrap(), 1);
}

#[tokio::test]
async fn a_candidate_never_expires_before_its_verification_secret() {
    let (svc, clock, identity) = rig(|b| {
        b.with_signup_verification_ttl(Duration::from_secs(3600))
            .with_candidate_ttl(Duration::from_secs(60))
    });
    left_behind(&identity, "first", "alice@corp.example");

    clock.advance(axess_clock::SignedDuration::seconds(600));

    assert_eq!(svc.purge_expired_candidates(100).await.unwrap(), 0);
}

#[tokio::test]
async fn an_active_account_never_expires() {
    let (svc, clock, identity) = rig(|b| b);
    let session = test_session();
    let SignupOutcome::Started(Some(v)) = svc
        .begin_signup(
            candidate("real", "alice@corp.example", common::start()),
            None,
            "default",
            &session,
        )
        .await
        .unwrap()
    else {
        panic!("signup did not start");
    };
    svc.complete_signup(&session, v.secret()).await.unwrap();

    clock.advance(axess_clock::SignedDuration::days(400));
    assert_eq!(svc.purge_expired_candidates(100).await.unwrap(), 0);
    let out = begin(&svc, "other", "alice@corp.example").await;

    assert!(matches!(out, SignupOutcome::Started(None)), "{out:?}");
    assert_eq!(
        holds(&identity, "alice@corp.example").await,
        Some(uid("real"))
    );
}

#[tokio::test]
async fn the_sweep_deletes_only_the_candidates_past_their_lifetime() {
    let (svc, clock, identity) = rig(|b| b);
    left_behind(&identity, "old-a", "a@corp.example");
    left_behind(&identity, "old-b", "b@corp.example");
    let young = common::start()
        .checked_add(axess_clock::SignedDuration::hours(25))
        .unwrap();
    let _ = identity
        .clone()
        .with_user(candidate("young", "c@corp.example", young));
    clock.advance(axess_clock::SignedDuration::hours(25));

    let deleted = svc.purge_expired_candidates(100).await.unwrap();

    assert_eq!(deleted, 2);
    for gone in ["a@corp.example", "b@corp.example"] {
        assert_eq!(holds(&identity, gone).await, None, "{gone}");
    }
    assert_eq!(holds(&identity, "c@corp.example").await, Some(uid("young")));
    let audited = identity
        .events()
        .iter()
        .filter(|e| e.event_type == AuthEventType::AccountDeleted)
        .count();
    assert_eq!(audited, 2, "one audit row per deletion");
    assert_eq!(svc.purge_expired_candidates(100).await.unwrap(), 0);
}

#[tokio::test]
async fn the_sweep_is_bounded_and_never_touches_an_active_account() {
    let (svc, clock, identity) = rig(|b| b);
    let session = test_session();
    let SignupOutcome::Started(Some(v)) = svc
        .begin_signup(
            candidate("real", "r@corp.example", common::start()),
            None,
            "default",
            &session,
        )
        .await
        .unwrap()
    else {
        panic!("signup did not start");
    };
    svc.complete_signup(&session, v.secret()).await.unwrap();
    for n in 0..5 {
        left_behind(&identity, &format!("c{n}"), &format!("c{n}@corp.example"));
    }
    clock.advance(axess_clock::SignedDuration::days(3));

    assert_eq!(svc.purge_expired_candidates(3).await.unwrap(), 3);
    assert_eq!(svc.purge_expired_candidates(3).await.unwrap(), 2);
    assert_eq!(holds(&identity, "r@corp.example").await, Some(uid("real")));
}

/// The lifetime ends after its last instant, not at it: a candidate exactly
/// as old as the lifetime is left by the sweep; one second later the sweep
/// takes it.
#[tokio::test]
async fn a_candidate_exactly_as_old_as_its_lifetime_has_not_expired() {
    let (svc, clock, identity) = rig(|b| b);
    left_behind(&identity, "first", "alice@corp.example");

    clock.advance(axess_clock::SignedDuration::try_from(DEFAULT_CANDIDATE_TTL).unwrap());
    assert_eq!(svc.purge_expired_candidates(100).await.unwrap(), 0);

    clock.advance(axess_clock::SignedDuration::seconds(1));
    assert_eq!(svc.purge_expired_candidates(100).await.unwrap(), 1);
}

/// A lifetime longer than a duration can count is no bound at all: the
/// sweep leaves the candidate.
#[tokio::test]
async fn a_lifetime_too_long_to_count_never_ends() {
    let (svc, clock, identity) = rig(|b| b.with_candidate_ttl(Duration::MAX));
    left_behind(&identity, "first", "alice@corp.example");

    clock.advance(axess_clock::SignedDuration::days(36_500));
    assert_eq!(svc.purge_expired_candidates(100).await.unwrap(), 0);
}
