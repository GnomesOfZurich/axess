//! The claim lock a finish leaves, on the step that sets it. A callback
//! records the kind of its provider while the ceremony is still in the
//! session, and the ceremony the finish then clears takes more room than the
//! lock, so a session that held the kind holds the lock as well: a lock that
//! does not fit is reached here, on a session whose limit admits what the
//! callback left and nothing more.

use super::super::complete::claim_lock::Finished;
use super::super::state::record_ceremony_kind;
use crate::authn::RequestAudit;
use crate::authn::event::{AuditContext, AuthEventStatus, AuthEventType};
use crate::authn::factor::FederatedProvider;
use crate::authn::service::AuthnService;
use crate::session::data::{CustomLimits, json_byte_len};
use crate::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use crate::testing::test_session;
use axess_clock::testing::MockClock;
use axess_factors::oauth::{OAuthClaims, OAuthError, keys};

fn claims() -> OAuthClaims {
    OAuthClaims {
        provider: "idp".into(),
        subject: "alice".into(),
        email: None,
        email_verified: None,
        name: None,
        groups: vec![],
        roles: vec![],
        access_token: None,
        refresh_token: None,
        oidc_sid: None,
        id_token_hint: None,
        additional_claims: serde_json::Value::Null,
        nonce: None,
        dpop_key: None,
    }
}

/// Seal a finish of `idp` in a session that holds the kind its callback
/// recorded, with the session's custom data held to what it holds then plus
/// `room` bytes. Answers the result, whether a claim lock was left, and how
/// many successful login-attempt rows were written.
async fn seal_with_room(room: usize) -> (Result<(), OAuthError>, bool, usize) {
    let clock = MockClock::at_reference();
    let identity = MockIdentityStore::new().with_clock(clock.clone());
    let svc = AuthnService::builder(identity.clone(), MockFactorStore::new())
        .with_clock(clock)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();
    assert!(
        record_ceremony_kind(&session, &FederatedProvider::Custom("idp".into())).await,
        "the default limit holds the kind"
    );
    {
        let mut inner = session.handle().0.write().await;
        inner.custom_limits = CustomLimits::cap(json_byte_len(&inner.data.custom) + room);
    }
    let finished = Finished {
        at: MockClock::reference_time(),
        issuer: Some("https://idp.example.org".into()),
        binding: None,
        kind: FederatedProvider::Custom("idp".into()),
    };
    let sealed = svc
        .seal_finished_login("idp", &claims(), finished, &session)
        .await;
    let lock = session.get_custom(keys::CLAIM_LOCK).await.is_some();
    let rows = identity
        .events()
        .into_iter()
        .filter(|e| {
            e.event_type == AuthEventType::LoginAttempt
                && e.event_status == AuthEventStatus::Success
        })
        .count();
    (sealed, lock, rows)
}

/// A claim lock the session's custom data cannot hold fails the finish as
/// `NoFlow` and is not left, as no `complete_oauth_login` could accept the
/// claims without it. The finish's row is written before the lock is set,
/// so it stands in both cases.
#[tokio::test]
async fn a_claim_lock_the_session_cannot_hold_fails_the_finish() {
    let (sealed, lock, rows) = seal_with_room(0).await;
    assert!(matches!(sealed, Err(OAuthError::NoFlow)), "{sealed:?}");
    assert!(!lock, "a lock the session cannot hold is not left");
    assert_eq!(rows, 1, "the finish's row is written before the lock");

    let (sealed, lock, rows) = seal_with_room(1024).await;
    assert!(sealed.is_ok(), "{sealed:?}");
    assert!(lock, "a lock the session can hold is left");
    assert_eq!(rows, 1);
}
