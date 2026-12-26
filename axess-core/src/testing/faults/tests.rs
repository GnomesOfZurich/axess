use super::*;
use crate::session::data::SessionData;
use crate::session::id::SessionKey;
use crate::session::store::{MemorySessionStore, SessionStore};
use crate::testing::store_double::StoreDouble;
use std::time::Duration;

#[tokio::test]
async fn each_call_fails_once_in_each_way() {
    let key = SessionKey::from_bytes([7; 32]);
    let ttl = Duration::from_secs(60);
    let sweep = every_fault(&FaultKind::ANSWERED, |faults| async move {
        let store = StoreDouble::over(MemorySessionStore::new()).before(faults.store_hook());
        let answers = faults
            .during(async {
                let saved = store.save(&key, &SessionData::default(), ttl).await.is_ok();
                let loaded = store.load(&key).await.is_ok_and(|row| row.is_some());
                (saved, loaded)
            })
            .await;
        // Outside the watched part nothing fails.
        (answers, store.load(&key).await.unwrap().is_some())
    })
    .await;
    assert_eq!(sweep.healthy, ((true, true), true));
    let save = Call::Store(StoreOp::Save);
    let load = Call::Store(StoreOp::Load);
    let fault = |at, call, kind| Fault { at, call, kind };
    assert_eq!(
        sweep.failed,
        [
            (fault(0, save, FaultKind::Refused), ((false, false), false)),
            (fault(0, save, FaultKind::AnswerLost), ((false, true), true)),
            (fault(1, load, FaultKind::Refused), ((true, false), true)),
            (fault(1, load, FaultKind::AnswerLost), ((true, false), true)),
        ]
    );
}

#[tokio::test]
#[should_panic(expected = "nothing was failed")]
async fn a_store_without_the_hook_is_not_a_pass() {
    every_fault(&FaultKind::ANSWERED, |faults| async move {
        let store = StoreDouble::over(MemorySessionStore::new());
        let key = SessionKey::from_bytes([7; 32]);
        faults.during(store.load(&key)).await.is_ok()
    })
    .await;
}

#[tokio::test]
#[should_panic(expected = "nothing was failed")]
async fn a_scenario_that_watches_nothing_is_not_a_pass() {
    every_fault(&FaultKind::ANSWERED, |faults| async move {
        let store = StoreDouble::over(MemorySessionStore::new()).before(faults.store_hook());
        store.load(&SessionKey::from_bytes([7; 32])).await.is_ok()
    })
    .await;
}

/// The call before the failed one differs, the failed one does not.
#[tokio::test]
#[should_panic(expected = "did not repeat")]
async fn a_scenario_that_changes_between_runs_is_refused() {
    let run = std::sync::atomic::AtomicUsize::new(0);
    every_fault(&[FaultKind::Refused], |faults| {
        let first = run.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < 2;
        async move {
            let store = StoreDouble::over(MemorySessionStore::new()).before(faults.store_hook());
            let key = SessionKey::from_bytes([7; 32]);
            faults
                .during(async {
                    if first {
                        let _ = store.delete(&key).await;
                    } else {
                        let _ = store.load(&key).await;
                    }
                    let _ = store.load(&key).await;
                })
                .await;
        }
    })
    .await;
}

/// A registry call is refused or never answered; it has no lost answer.
#[tokio::test(start_paused = true)]
async fn a_registry_call_fails_too() {
    use crate::session::store::SessionRegistry;
    use crate::testing::registry_double::{RegistryDouble, RegistryOp};
    let kinds = [FaultKind::Refused, FaultKind::AnswerLost, FaultKind::Hangs];
    let sweep = every_fault(&kinds, |faults| async move {
        let registry = RegistryDouble::new().before(faults.registry_hook());
        let user = crate::authn::ids::UserId::system();
        let key = SessionKey::from_bytes([7; 32]);
        let asked = faults.during(registry.is_valid(&user, &key));
        match tokio::time::timeout(Duration::from_secs(1), asked).await {
            Ok(Ok(valid)) => format!("valid: {valid}"),
            Ok(Err(_)) => "an error".into(),
            Err(_) => "no answer".into(),
        }
    })
    .await;
    assert_eq!(sweep.healthy, "valid: false");
    let call = Call::Registry(RegistryOp::IsValid);
    let fault = |kind| Fault { at: 0, call, kind };
    assert_eq!(
        sweep.failed,
        [
            (fault(FaultKind::Refused), "an error".to_owned()),
            (fault(FaultKind::Hangs), "no answer".to_owned()),
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn a_store_call_that_hangs_is_never_answered() {
    let sweep = every_fault(&[FaultKind::Hangs], |faults| async move {
        let store = StoreDouble::over(MemorySessionStore::new()).before(faults.store_hook());
        let key = SessionKey::from_bytes([7; 32]);
        let asked = faults.during(store.load(&key));
        let answer = tokio::time::timeout(Duration::from_secs(1), asked).await;
        answer.is_ok()
    })
    .await;
    assert!(sweep.healthy);
    assert!(sweep.failed.iter().all(|(_, answered)| !answered));
}
