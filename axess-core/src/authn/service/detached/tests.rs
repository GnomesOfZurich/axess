//! A write that is waited for no longer than a caller can wait, and goes on
//! after that.

use super::*;
use crate::testing::MockStoreError;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio::time::sleep;

type Answer = Result<u8, AuthnError<MockStoreError>>;

/// What became of a write: whether it was carried out, and the answers handed
/// to what follows a late one.
#[derive(Clone, Default)]
struct Outcome {
    written: Arc<AtomicBool>,
    late: Arc<Mutex<Vec<u8>>>,
}

impl Outcome {
    /// The answer to the caller of a write that takes `time`.
    async fn of_a_write_that_takes(&self, time: Duration) -> Answer {
        let (written, late) = (self.written.clone(), self.late.clone());
        let write = async move {
            sleep(time).await;
            written.store(true, Ordering::SeqCst);
            7
        };
        write_in_time("the store", write, move |answer| async move {
            late.lock().unwrap().push(answer);
        })
        .await
    }

    fn written(&self) -> bool {
        self.written.load(Ordering::SeqCst)
    }

    fn late(&self) -> Vec<u8> {
        self.late.lock().unwrap().clone()
    }
}

#[tokio::test(start_paused = true)]
async fn a_write_answered_in_time_is_the_callers() {
    let outcome = Outcome::default();
    let answer = outcome.of_a_write_that_takes(STORE_ANSWER / 2).await;
    assert!(matches!(answer, Ok(7)), "{answer:?}");
    sleep(LATE_WRITE).await;
    assert!(outcome.late().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_write_answered_late_is_followed_up_once() {
    let outcome = Outcome::default();
    let answer = outcome.of_a_write_that_takes(2 * STORE_ANSWER).await;
    assert!(
        matches!(answer, Err(AuthnError::ExternalService(_))),
        "{answer:?}"
    );
    assert!(!outcome.written(), "the caller did not wait for it");
    sleep(LATE_WRITE).await;
    assert!(outcome.written());
    assert_eq!(outcome.late(), [7]);
}

#[tokio::test(start_paused = true)]
async fn a_write_without_an_answer_is_given_up() {
    let outcome = Outcome::default();
    let answer = outcome.of_a_write_that_takes(2 * LATE_WRITE).await;
    assert!(
        matches!(answer, Err(AuthnError::ExternalService(_))),
        "{answer:?}"
    );
    sleep(3 * LATE_WRITE).await;
    assert!(!outcome.written(), "it goes on without end");
    assert!(outcome.late().is_empty());
}
