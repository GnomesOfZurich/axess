//! A login or step-up whose flow stamp the session has no room for does not
//! begin: without the stamp nothing says what the credentials were when it
//! did.

#![cfg(all(feature = "testing", feature = "memory"))]

use std::sync::Arc;

use axess_core::authn::error::AuthnError;
use axess_core::authn::event::AuthEventType;
use axess_core::authn::factor::{FactorCredential, FactorKind, ZeroizedString};
use axess_core::authn::service::{AuthnService, FactorOutcome, RequestAuthnService};
use axess_core::authn::{AuditContext, RequestAudit};
use axess_core::blocking::KdfExecutor;
use axess_core::session::extractor::AuthSession;
use axess_core::testing::fixtures as common;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_core::testing::test_session;

type Service = RequestAuthnService<MockIdentityStore, MockFactorStore>;

fn service() -> Service {
    service_and_identity().0
}

fn service_and_identity() -> (Service, MockIdentityStore) {
    service_on(Arc::new(KdfExecutor::inline()))
}

fn service_on(kdf: Arc<KdfExecutor>) -> (Service, MockIdentityStore) {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_default_tenant(common::test_tenant())
        .with_user(common::test_user("u1", "alice"));
    let service = AuthnService::builder(
        identity.clone(),
        MockFactorStore::new()
            .with_factor(common::user_scope(), common::password_config("Sample2+"))
            .with_method(&common::uid("u1"), common::password_method()),
    )
    .with_clock(clock)
    .with_kdf_executor(kdf)
    .allow_plaintext_factor_secrets()
    .build()
    .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    (service, identity)
}

/// Fill the session's custom data so that no value of 200 bytes fits.
async fn fill(session: &AuthSession) {
    let mut refused = 0;
    for size in (4..16).rev().map(|power| 1_usize << power) {
        let kept = session.set_custom(format!("fill{size}"), "x".repeat(size).into());
        refused += usize::from(!kept.await);
    }
    assert!(refused > 0, "the session has room left");
}

async fn verify(service: &Service, session: &AuthSession) -> bool {
    let password = FactorCredential::Password(ZeroizedString::new("Sample2+"));
    let outcome = service.verify_factor(&password, session).await;
    matches!(outcome, Ok(FactorOutcome::Authenticated))
}

#[tokio::test]
async fn a_login_whose_stamp_does_not_fit_does_not_begin() {
    let ((service, identity), session) = (service_and_identity(), test_session());
    fill(&session).await;
    let begun = service.begin_login("alice", "default", &session).await;
    assert!(matches!(begun, Err(AuthnError::NoFlow)), "{begun:?}");
    assert_eq!(
        session.pending_user_id().await,
        None,
        "no login is under way"
    );

    let rows = identity.events();
    let attempts: Vec<_> = rows
        .iter()
        .filter(|row| row.event_type == AuthEventType::LoginAttempt)
        .map(|row| row.error.as_ref().map(ToString::to_string))
        .collect();
    assert_eq!(attempts, [Some("session_full".to_owned())]);
    let named = rows.iter().any(|row| row.user_id.is_some());
    assert!(!named, "nobody was looked up: {rows:?}");

    let begun = service.begin_login("alice", "default", &session).await;
    assert!(begun.is_ok(), "the next attempt has the room: {begun:?}");
    assert!(verify(&service, &session).await);
}

#[tokio::test]
async fn a_step_up_whose_stamp_does_not_fit_leaves_the_session_signed_in() {
    let (service, session) = (service(), test_session());
    let begun = service.begin_login("alice", "default", &session).await;
    begun.expect("begins");
    assert!(verify(&service, &session).await);
    let step_up = async || {
        service
            .begin_step_up(&session, vec![FactorKind::Password])
            .await
            .map(|_| ())
    };

    fill(&session).await;
    let before = session.get_custom("fill32768").await;
    let begun = step_up().await;
    assert!(matches!(begun, Err(AuthnError::NoFlow)), "{begun:?}");
    assert!(session.is_authenticated().await, "still signed in");
    assert_eq!(session.get_custom("fill32768").await, before);

    session.clear_custom().await;
    step_up().await.expect("begins");
    assert!(verify(&service, &session).await);
}

/// The form that asks for name and password together answers a known name and
/// an unknown one alike here too, and leaves a session the next try fits in.
#[tokio::test]
async fn a_password_form_does_not_say_by_a_full_session_which_names_exist() {
    let kdf = Arc::new(KdfExecutor::inline());
    let ((service, _), session) = (service_on(kdf.clone()), test_session());
    let mut work = Vec::new();
    for name in ["alice", "nobody"] {
        fill(&session).await;
        let before = kdf.jobs_started();
        let answer = service
            .login_with_password(name, "default", "Sample2+", &session)
            .await;
        assert!(
            matches!(answer, Ok(FactorOutcome::InvalidCredential)),
            "{name}: {answer:?}"
        );
        work.push(kdf.jobs_started() - before);
    }
    assert!(work[0] > 0, "a refusal spends the work of a password check");
    assert_eq!(work[0], work[1], "and the same for both names");
    let answer = service
        .login_with_password("alice", "default", "Sample2+", &session)
        .await;
    assert!(
        matches!(answer, Ok(FactorOutcome::Authenticated)),
        "{answer:?}"
    );
}

/// A step-up runs its own ceremony or the login's, never one that something
/// else left in the session. One that is refused takes nothing away.
#[tokio::test]
async fn a_step_up_drops_an_earlier_ceremony_only_when_it_begins() {
    const CEREMONY: &str = "axess.step_up.ceremony";
    let (service, session) = (service(), test_session());
    let begun = service.begin_login("alice", "default", &session).await;
    begun.expect("begins");
    assert!(verify(&service, &session).await);
    assert!(session.set_custom(CEREMONY, "earlier".into()).await);

    fill(&session).await;
    let step_up = || service.begin_step_up(&session, vec![FactorKind::Password]);
    let refused = step_up().await;
    assert!(matches!(refused, Err(AuthnError::NoFlow)), "{refused:?}");
    let kept = session.get_custom(CEREMONY).await;
    assert_eq!(kept, Some("earlier".into()), "a refusal changes nothing");

    session.clear_custom().await;
    assert!(session.set_custom(CEREMONY, "earlier".into()).await);
    step_up().await.expect("begins");
    assert_eq!(session.get_custom(CEREMONY).await, None);
}
