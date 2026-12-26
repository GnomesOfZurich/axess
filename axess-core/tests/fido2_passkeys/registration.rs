//! Registering a passkey must never replace the passkeys a user already has,
//! and deleting one must never lose a passkey registered meanwhile.

use axess_clock::testing::Shift;
use axess_core::testing::fixtures as common;

use std::sync::atomic::Ordering;

use super::fixture::*;
use axess_core::authn::store::FactorStore;
use axess_core::testing::test_session;
use axess_testing::stall::{Gate, settle_spawned};
use axess_testing::stopwatch::Stopwatch;
use common::{session_for, test_user, test_user_in_tenant};
use webauthn_rs::prelude::*;

#[tokio::test]
async fn registration_adds_to_the_existing_passkeys() {
    let f = fixture();
    let user = test_user("u1", "alice");
    let session = session_for(&user).await;
    f.service
        .begin_fido2_registration(&user, &session)
        .await
        .unwrap();
    f.service
        .finish_fido2_registration(&user, &dummy_response(), "second", &session)
        .await
        .unwrap();
    assert_eq!(stored_count(&f).await, 2);
}

#[tokio::test]
async fn failed_read_during_registration_keeps_the_existing_passkeys() {
    let f = fixture();
    let user = test_user("u1", "alice");
    let session = session_for(&user).await;
    f.service
        .begin_fido2_registration(&user, &session)
        .await
        .unwrap();

    f.factors.fail_next_load.store(true, Ordering::SeqCst);
    let result = f
        .service
        .finish_fido2_registration(&user, &dummy_response(), "second", &session)
        .await;

    assert!(result.is_err(), "a failed read must fail the registration");
    assert_eq!(
        stored_count(&f).await,
        1,
        "the existing passkey must survive"
    );
}

#[tokio::test]
async fn failed_read_when_beginning_registration_is_an_error() {
    let f = fixture();
    let user = test_user("u1", "alice");
    f.factors.fail_next_load.store(true, Ordering::SeqCst);
    let result = f
        .service
        .begin_fido2_registration(&user, &session_for(&user).await)
        .await;
    assert!(result.is_err());
}

/// The list a user manages their passkeys by: their own, all of them, and
/// never one of the same user id in another tenant. A store that cannot be
/// read is an error, not an account without passkeys.
#[tokio::test]
async fn the_passkeys_listed_are_the_users_own() {
    let f = fixture();
    let alice = test_user("u1", "alice");
    let session = session_for(&alice).await;
    f.service
        .begin_fido2_registration(&alice, &session)
        .await
        .unwrap();
    f.service
        .finish_fido2_registration(&alice, &dummy_response(), "second", &session)
        .await
        .unwrap();

    let listed = f.service.list_fido2_credentials(&alice).await.unwrap();
    let ids: Vec<_> = listed.iter().map(|c| c.cred_id().to_vec()).collect();
    assert_eq!(ids, [b"aaaa".to_vec(), b"bbbb".to_vec()]);
    for other in [
        test_user("u2", "bob"),
        test_user_in_tenant("u1", "alice", "t2"),
    ] {
        let listed = f.service.list_fido2_credentials(&other).await.unwrap();
        assert!(listed.is_empty(), "{:?} has none", other.tenant_id);
    }

    f.factors.fail_next_load.store(true, Ordering::SeqCst);
    assert!(f.service.list_fido2_credentials(&alice).await.is_err());
}

#[tokio::test]
async fn an_ended_suspension_no_longer_blocks_passkey_registration() {
    let past = common::start().minus(axess_clock::SignedDuration::hours(1));
    let (service, user) = fixture_with_status(suspended_until(past));
    service
        .begin_fido2_registration(&user, &session_for(&user).await)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_running_suspension_still_blocks_passkey_registration() {
    let future = common::start().plus(axess_clock::SignedDuration::hours(1));
    let (service, user) = fixture_with_status(suspended_until(future));
    assert!(
        service
            .begin_fido2_registration(&user, &session_for(&user).await)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn an_ended_suspension_no_longer_blocks_discoverable_login() {
    use axess_core::authn::error::AuthnError;
    let past = common::start().minus(axess_clock::SignedDuration::hours(1));
    let (service, user) = fixture_with_status(suspended_until(past));
    let assertion: PublicKeyCredential = serde_json::from_value(serde_json::json!({
        "id": "AAAA", "rawId": "AAAA", "type": "public-key",
        "response": { "authenticatorData": "AAAA", "clientDataJSON": "AAAA",
                      "signature": "AAAA", "userHandle": null }
    }))
    .unwrap();
    let err = service
        .finish_discoverable_login(&assertion, &user, &[], &test_session())
        .await
        .unwrap_err();
    // Past the status check it stops at the missing ceremony, not at the suspension.
    assert!(matches!(err, AuthnError::NoFlow), "got {err:?}");
}

#[tokio::test]
async fn failed_read_during_delete_is_an_error_not_a_refusal() {
    let f = fixture();
    let user = test_user("u1", "alice");
    f.factors.fail_next_load.store(true, Ordering::SeqCst);
    let result = f
        .service
        .delete_fido2_credential(&user, &session_for(&user).await, &cred_id(AAAA), 0)
        .await;
    assert!(result.is_err(), "got {result:?}");
    assert_eq!(stored_count(&f).await, 1);
}

#[tokio::test]
async fn failed_write_during_delete_is_an_error_and_the_credential_stays() {
    let f = fixture();
    let user = test_user("u1", "alice");
    f.factors.fail_next_write.store(true, Ordering::SeqCst);
    let result = f
        .service
        .delete_fido2_credential(&user, &session_for(&user).await, &cred_id(AAAA), 0)
        .await;
    assert!(result.is_err(), "got {result:?}");
    assert_eq!(stored_ids(&f).await, vec![cred_id(AAAA)]);
}

#[tokio::test]
async fn registration_racing_another_registration_keeps_both() {
    let f = fixture();
    let user = test_user("u1", "alice");
    let session = session_for(&user).await;
    f.service
        .begin_fido2_registration(&user, &session)
        .await
        .unwrap();
    *f.factors.race_after_next_load.lock().unwrap() = Some(config_of(&[AAAA, CCCC]));
    f.service
        .finish_fido2_registration(&user, &dummy_response(), "second", &session)
        .await
        .unwrap();
    assert_eq!(
        stored_ids(&f).await,
        vec![cred_id(AAAA), cred_id(CCCC), cred_id(BBBB)]
    );
}

/// A concurrent registration by the same user stored this credential
/// between the request's read and its failed write. The stored credential
/// depends on the claim, so the failed request leaves it in place.
#[tokio::test]
async fn a_failed_write_keeps_the_claim_a_stored_credential_depends_on() {
    let f = fixture();
    let user = test_user("u1", "alice");
    let session = session_for(&user).await;
    f.service
        .begin_fido2_registration(&user, &session)
        .await
        .unwrap();
    *f.factors.race_after_next_load.lock().unwrap() = Some(config_of(&[AAAA, BBBB]));
    f.factors.fail_next_write.store(true, Ordering::SeqCst);
    let result = f
        .service
        .finish_fido2_registration(&user, &dummy_response(), "second", &session)
        .await;
    assert!(result.is_err(), "got {result:?}");
    assert_eq!(stored_ids(&f).await, vec![cred_id(AAAA), cred_id(BBBB)]);
    assert!(
        released(&f).is_empty(),
        "the claim a stored credential depends on was released: {:?}",
        released(&f)
    );
}

/// The passkey is removed before the claim is given back; a store that
/// refuses the release does not undo the removal, so the call succeeds and
/// the audit row that says the factor was disabled is written.
#[tokio::test]
async fn a_failed_claim_release_after_deletion_is_still_a_recorded_success() {
    use axess_core::authn::event::{AuthEventStatus, AuthEventType};
    let f = fixture();
    let user = test_user("u1", "alice");
    let session = session_for(&user).await;
    f.factors.fail_next_release.store(true, Ordering::SeqCst);
    let deleted = f
        .service
        .delete_fido2_credential(&user, &session, &cred_id(AAAA), 0)
        .await;
    assert!(
        matches!(deleted, Ok(true)),
        "the passkey is gone, so the deletion is a success: {deleted:?}"
    );
    assert_eq!(stored_ids(&f).await, Vec::<CredentialID>::new());
    let rows = f.identity.events();
    assert!(
        rows.iter()
            .any(|e| e.event_type == AuthEventType::FactorDisabled
                && e.event_status == AuthEventStatus::Success),
        "no FactorDisabled row for the removed passkey: {rows:?}"
    );
}

#[tokio::test]
async fn delete_racing_a_registration_keeps_the_new_passkey() {
    let f = fixture();
    let user = test_user("u1", "alice");
    f.factors
        .inner
        .save_factor(&f.scope, config_of(&[AAAA, CCCC]))
        .await
        .unwrap();
    *f.factors.race_after_next_load.lock().unwrap() = Some(config_of(&[AAAA, CCCC, DDDD]));
    let deleted = f
        .service
        .delete_fido2_credential(&user, &session_for(&user).await, &cred_id(AAAA), 1)
        .await
        .unwrap();
    assert!(deleted);
    assert_eq!(stored_ids(&f).await, vec![cred_id(CCCC), cred_id(DDDD)]);
}

#[tokio::test]
async fn delete_racing_a_delete_respects_the_minimum_on_the_fresh_list() {
    let f = fixture();
    let user = test_user("u1", "alice");
    f.factors
        .inner
        .save_factor(&f.scope, config_of(&[AAAA, CCCC]))
        .await
        .unwrap();
    // A concurrent request removes CCCC; deleting AAAA would now leave none.
    *f.factors.race_after_next_load.lock().unwrap() = Some(config_of(&[AAAA]));
    let deleted = f
        .service
        .delete_fido2_credential(&user, &session_for(&user).await, &cred_id(AAAA), 1)
        .await
        .unwrap();
    assert!(!deleted, "the minimum must hold against the fresh list");
    assert_eq!(stored_ids(&f).await, vec![cred_id(AAAA)]);
}

/// The caller goes away as the store answers the change: the passkey is stored
/// or removed all the same, and the row that says so is written.
#[tokio::test]
async fn a_passkey_change_whose_caller_goes_away_has_its_row() {
    use axess_core::authn::event::AuthEventType;
    let mut without = Vec::new();
    for (event, stored) in [
        (AuthEventType::FactorSetup, 2),
        (AuthEventType::FactorDisabled, 0),
    ] {
        let f = fixture();
        let user = test_user("u1", "alice");
        let session = session_for(&user).await;
        let begun = f.service.begin_fido2_registration(&user, &session).await;
        begun.unwrap();
        let gate = Gate::new();
        *f.factors.hold_next_answer.lock().unwrap() = Some(gate.clone());
        let change = async {
            if stored == 2 {
                let response = dummy_response();
                let done = f
                    .service
                    .finish_fido2_registration(&user, &response, "second", &session);
                done.await.map(|_| true)
            } else {
                let id = cred_id(AAAA);
                let done = f.service.delete_fido2_credential(&user, &session, &id, 0);
                done.await
            }
        };
        tokio::select! {
            done = change => panic!("the store was held: {done:?}"),
            () = gate.until_entered() => {}
        }
        gate.open();
        settle_spawned().await;
        assert_eq!(stored_count(&f).await, stored);
        let rows = f.identity.events();
        if !rows.iter().any(|row| row.event_type == event) {
            without.push(event);
        }
    }
    assert!(without.is_empty(), "changes with no row: {without:?}");
}

/// A store that does not answer a passkey change in time: the caller is told so
/// after ten seconds. The change may land all the same, and has its row then.
#[tokio::test(start_paused = true)]
async fn a_passkey_change_the_store_answers_late_has_its_row() {
    use axess_core::authn::{AuthnError, event::AuthEventType};
    use std::time::Duration;
    for (event, stored) in [
        (AuthEventType::FactorSetup, 2),
        (AuthEventType::FactorDisabled, 0),
    ] {
        let f = fixture();
        let user = test_user("u1", "alice");
        let session = session_for(&user).await;
        let begun = f.service.begin_fido2_registration(&user, &session).await;
        begun.unwrap();
        let gate = Gate::with_bound(Duration::from_secs(60));
        *f.factors.hold_next_answer.lock().unwrap() = Some(gate.clone());
        let watch = Stopwatch::start();
        let done = if stored == 2 {
            let response = dummy_response();
            let done = f
                .service
                .finish_fido2_registration(&user, &response, "second", &session);
            done.await
        } else {
            let id = cred_id(AAAA);
            let done = f.service.delete_fido2_credential(&user, &session, &id, 0);
            done.await.map(|_| ())
        };
        assert!(
            matches!(done, Err(AuthnError::ExternalService(_))),
            "{event:?}: {done:?}"
        );
        assert_eq!(watch.elapsed().as_secs(), 10, "{event:?}");
        let rows = || f.identity.events().into_iter();
        let written = || rows().filter(|row| row.event_type == event).count();
        assert_eq!(written(), 0, "{event:?}: nothing says it was made yet");

        gate.open();
        settle_spawned().await;
        assert_eq!(stored_count(&f).await, stored);
        assert_eq!(written(), 1, "{event:?}");
        let given_back = usize::from(stored == 0);
        assert_eq!(released(&f).len(), given_back, "{event:?}: the claim");
    }
}

/// What becomes of the session a passkey is registered in, before the store
/// answers for the passkey.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Meanwhile {
    Kept,
    Rotated,
    Ended,
}

/// A passkey signs in without the session it was registered in. One that lands
/// after that session was ended, when nobody who ended it could know of it, does
/// not stay.
#[tokio::test(start_paused = true)]
async fn a_passkey_stored_late_goes_when_its_session_has_ended() {
    use axess_core::authn::event::{AuthEventStatus, AuthEventType};
    use axess_core::session::store::SessionRegistry;
    use axess_core::{
        MoveOutcome,
        session::{SessionId, SessionKey},
    };
    use std::{sync::Arc, time::Duration};
    for meanwhile in [Meanwhile::Kept, Meanwhile::Rotated, Meanwhile::Ended] {
        let clock = common::test_clock();
        let registry = axess_core::MemorySessionRegistry::new().with_clock(Arc::new(clock.clone()));
        let options = axess_core::authn::factor::Fido2Options::default();
        let f = fixture_under(options, clock, Some(registry.clone()));
        let user = test_user("u1", "alice");
        let session = session_for(&user).await;
        let key = session.registered_key().await;
        let entered = registry.register(&user.id, &key, axess_core::Admission::immediate());
        entered.await.unwrap();
        let begun = f.service.begin_fido2_registration(&user, &session).await;
        begun.unwrap();
        let gate = Gate::with_bound(Duration::from_secs(60));
        *f.factors.hold_next_answer.lock().unwrap() = Some(gate.clone());
        let response = dummy_response();
        let done = f
            .service
            .finish_fido2_registration(&user, &response, "second", &session);
        assert!(done.await.is_err(), "{meanwhile:?}: it was answered");

        let next = SessionKey::of(&SessionId::new(&axess_core::testing::MockRng::new(5)));
        match meanwhile {
            Meanwhile::Kept => {}
            Meanwhile::Rotated => {
                let moved = registry.move_session(&user.id, &key, &next);
                assert_eq!(moved.await.unwrap(), MoveOutcome::Moved);
            }
            Meanwhile::Ended => {
                registry.invalidate_user(&user.id).await.unwrap();
            }
        }
        gate.open();
        settle_spawned().await;

        let stays = meanwhile != Meanwhile::Ended;
        let left = stored_ids(&f).await;
        assert_eq!(left.len(), if stays { 2 } else { 1 }, "{meanwhile:?}");
        assert!(left.contains(&cred_id(AAAA)), "the one registered before");
        assert_eq!(released(&f).is_empty(), stays, "{meanwhile:?}: its claim");
        let events = f.identity.events();
        let rows: Vec<_> = events
            .iter()
            .map(|row| (row.event_type.clone(), row.event_status.clone()))
            .collect();
        let expected = if stays {
            vec![(AuthEventType::FactorSetup, AuthEventStatus::Success)]
        } else {
            vec![
                (AuthEventType::FactorDisabled, AuthEventStatus::Success),
                (AuthEventType::FactorSetup, AuthEventStatus::Failure),
            ]
        };
        assert_eq!(rows, expected, "{meanwhile:?}");
    }
}

/// A store that never answers the release of a removed passkey's claim holds
/// nobody: the passkey is gone, and the caller is told so.
#[tokio::test(start_paused = true)]
async fn a_deletion_whose_claim_release_is_not_answered_is_a_success() {
    use std::time::Duration;
    let f = fixture();
    let user = test_user("u1", "alice");
    let session = session_for(&user).await;
    let gate = Gate::with_bound(Duration::from_secs(60));
    *f.factors.hold_next_release.lock().unwrap() = Some(gate);
    let watch = Stopwatch::start();
    let id = cred_id(AAAA);
    let deleted = f.service.delete_fido2_credential(&user, &session, &id, 0);
    let deleted = deleted.await;
    assert!(matches!(deleted, Ok(true)), "{deleted:?}");
    assert_eq!(watch.elapsed().as_secs(), 10);
    assert_eq!(stored_count(&f).await, 0);
}
