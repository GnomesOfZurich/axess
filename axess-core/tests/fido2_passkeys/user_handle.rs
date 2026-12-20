//! The WebAuthn user handle of a registration: read from the identity store,
//! minted and stored there for a user who has none, and held to the user's
//! record when the registration finishes.

use axess_core::testing::fixtures as common;

use super::fixture::*;
use axess_core::authn::error::AuthnError;
use axess_core::authn::event::{AuthEventStatus, AuthEventType};
use axess_core::authn::store::IdentityLookup;
use axess_core::authn::types::User;
use common::{session_for, test_user};

const STORED_HANDLE: uuid::Uuid = uuid::Uuid::from_bytes(*b"alice-handle-001");
const OTHER_HANDLE: uuid::Uuid = uuid::Uuid::from_bytes(*b"other-handle-002");

/// Alice as the identity store holds her, with `handle`.
fn alice_holding(handle: Option<uuid::Uuid>) -> User {
    let mut user = test_user("u1", "alice");
    user.webauthn_id = handle;
    user
}

/// Replace the identity store's record of `user`, as a request elsewhere
/// (an administrator, a second registration) would.
fn store_record(f: &Fixture, user: User) {
    let _ = f.identity.clone().with_user(user);
}

async fn stored_handle(f: &Fixture) -> Option<uuid::Uuid> {
    f.identity
        .get_user(&test_user("u1", "alice").id)
        .await
        .unwrap()
        .and_then(|user| user.webauthn_id)
}

/// The failure reasons of the `FactorSetup` rows written so far.
fn failed_setup_reasons(f: &Fixture) -> Vec<String> {
    f.identity
        .events()
        .into_iter()
        .filter(|e| {
            e.event_type == AuthEventType::FactorSetup && e.event_status == AuthEventStatus::Failure
        })
        .filter_map(|e| e.error.map(|r| r.to_string()))
        .collect()
}

#[tokio::test]
async fn a_registration_finished_after_the_users_handle_changed_is_refused_with_its_row() {
    let f = fixture();
    store_record(&f, alice_holding(Some(STORED_HANDLE)));
    let user = alice_holding(Some(STORED_HANDLE));
    let session = session_for(&user).await;
    f.service
        .begin_fido2_registration(&user, &session)
        .await
        .unwrap();
    store_record(&f, alice_holding(Some(OTHER_HANDLE)));

    let result = f
        .service
        .finish_fido2_registration(&user, &dummy_response(), "new", &session)
        .await;

    assert!(matches!(result, Err(AuthnError::NoFlow)), "{result:?}");
    assert_eq!(stored_count(&f).await, 1, "nothing is stored");
    assert_eq!(
        failed_setup_reasons(&f),
        vec!["user_handle_mismatch".to_owned()]
    );
}

#[tokio::test]
async fn a_begin_for_a_user_with_no_handle_stores_the_one_it_mints() {
    let f = fixture();
    let user = test_user("u1", "alice");
    let session = session_for(&user).await;

    let challenge = f
        .service
        .begin_fido2_registration(&user, &session)
        .await
        .unwrap();

    let minted = stored_handle(&f)
        .await
        .expect("a handle is minted and stored");
    // The challenge names the user by the handle stored, as URL-safe base64.
    assert_eq!(
        challenge["publicKey"]["user"]["id"],
        base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            minted.as_bytes()
        )
    );
    f.service
        .finish_fido2_registration(&user, &dummy_response(), "new", &session)
        .await
        .expect("the finish holds the user to the handle the begin stored");
}

/// The caller's copy of the user may be older than the store's: a begin
/// registers under the handle the store holds, never a fresh one that would
/// part the user's credentials.
#[tokio::test]
async fn a_begin_with_a_stale_user_registers_under_the_stored_handle() {
    let f = fixture();
    store_record(&f, alice_holding(Some(STORED_HANDLE)));
    let stale = test_user("u1", "alice");
    let session = session_for(&stale).await;

    let challenge = f
        .service
        .begin_fido2_registration(&stale, &session)
        .await
        .unwrap();

    assert_eq!(
        stored_handle(&f).await,
        Some(STORED_HANDLE),
        "the stored handle is kept"
    );
    // The challenge names the user by the handle, as URL-safe base64.
    assert_eq!(
        challenge["publicKey"]["user"]["id"],
        "YWxpY2UtaGFuZGxlLTAwMQ"
    );
}
