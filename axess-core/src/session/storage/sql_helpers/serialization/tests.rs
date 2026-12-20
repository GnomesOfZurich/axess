//! The serialization retries, with no server: each refusal is an error
//! made here with the SQLSTATE a server would answer.

use super::*;
use std::borrow::Cow;
use std::sync::atomic::{AtomicU32, Ordering};

/// A database error with the SQLSTATE given.
#[derive(Debug)]
struct Refused(&'static str);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "refused with SQLSTATE {}", self.0)
    }
}

impl std::error::Error for Refused {}

impl sqlx::error::DatabaseError for Refused {
    fn message(&self) -> &str {
        "refused"
    }
    fn code(&self) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed(self.0))
    }
    fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
        self
    }
    fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
        self
    }
    fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
        self
    }
    fn kind(&self) -> sqlx::error::ErrorKind {
        sqlx::error::ErrorKind::Other
    }
}

fn refused(code: &'static str) -> sqlx::Error {
    sqlx::Error::Database(Box::new(Refused(code)))
}

/// A run that fails with the SQLSTATEs given, in order, and then
/// answers its own number; with the number of calls made.
async fn runs(attempts: u32, failures: &[&'static str]) -> (Result<u32, sqlx::Error>, u32) {
    let calls = AtomicU32::new(0);
    let outcome = retry_serialization_failures(attempts, || {
        let n = calls.fetch_add(1, Ordering::SeqCst);
        let answer = match failures.get(n as usize) {
            Some(code) => Err(refused(code)),
            None => Ok(n + 1),
        };
        async move { answer }
    })
    .await;
    (outcome, calls.load(Ordering::SeqCst))
}

#[tokio::test(start_paused = true)]
async fn a_serialization_failure_runs_again_until_a_run_passes() {
    let (outcome, calls) = runs(10, &["40001", "40001"]).await;
    assert_eq!(outcome.unwrap(), 3);
    assert_eq!(calls, 3);
}

#[tokio::test(start_paused = true)]
async fn any_other_error_is_returned_at_once() {
    let (outcome, calls) = runs(10, &["40P01", "40001"]).await;
    assert!(
        matches!(outcome, Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("40P01"))
    );
    assert_eq!(calls, 1);
    let calls = AtomicU32::new(0);
    let outcome: Result<(), sqlx::Error> = retry_serialization_failures(10, || {
        calls.fetch_add(1, Ordering::SeqCst);
        async { Err(sqlx::Error::PoolTimedOut) }
    })
    .await;
    assert!(matches!(outcome, Err(sqlx::Error::PoolTimedOut)));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn the_last_refusal_is_returned_once_every_attempt_is_used() {
    let (outcome, calls) = runs(3, &["40001"; 5]).await;
    assert!(outcome.unwrap_err().is_serialization_failure());
    assert_eq!(calls, 3);
    let (outcome, calls) = runs(1, &["40001"]).await;
    assert!(outcome.unwrap_err().is_serialization_failure());
    assert_eq!(calls, 1, "one attempt is never repeated");
    let (outcome, calls) = runs(0, &["40001"]).await;
    assert!(outcome.unwrap_err().is_serialization_failure());
    assert_eq!(calls, 1, "a run always happens once");
}

/// The runs of a lone write whose runs fail with the SQLSTATEs given, in
/// order, and then pass, answering their number: the outcome, and which
/// of `lone` and `again` made each run.
#[cfg(feature = "postgres")]
async fn lone_runs(
    attempts: u32,
    failures: &[&'static str],
) -> (Result<usize, sqlx::Error>, Vec<&'static str>) {
    let runs = std::sync::Mutex::new(Vec::new());
    let run = |by: &'static str| {
        let n = {
            let mut runs = runs.lock().unwrap();
            runs.push(by);
            runs.len()
        };
        let answer = match failures.get(n - 1) {
            Some(code) => Err(refused(code)),
            None => Ok(n),
        };
        async move { answer }
    };
    let outcome = lone_then_again(attempts, || run("lone"), || run("again")).await;
    (outcome, runs.into_inner().unwrap())
}

#[cfg(feature = "postgres")]
#[tokio::test(start_paused = true)]
async fn a_lone_write_that_passes_runs_once() {
    let (outcome, runs) = lone_runs(POSTGRES_ATTEMPTS, &[]).await;
    assert_eq!(outcome.unwrap(), 1);
    assert_eq!(runs, ["lone"]);
}

#[cfg(feature = "postgres")]
#[tokio::test(start_paused = true)]
async fn a_refused_lone_write_runs_again_until_a_run_passes() {
    let (outcome, runs) = lone_runs(POSTGRES_ATTEMPTS, &["40001"; 3]).await;
    assert_eq!(outcome.unwrap(), 4);
    assert_eq!(runs, ["lone", "again", "again", "again"]);
}

/// Ten runs in all, the lone one counted, as the stores' documentation
/// says.
#[cfg(feature = "postgres")]
#[tokio::test(start_paused = true)]
async fn a_lone_write_refused_every_time_runs_ten_times_in_all() {
    assert_eq!(POSTGRES_ATTEMPTS, 10);
    let (outcome, runs) = lone_runs(POSTGRES_ATTEMPTS, &["40001"; 20]).await;
    assert!(outcome.unwrap_err().is_serialization_failure());
    assert_eq!(runs.len(), 10);
    assert_eq!(runs[0], "lone");
    assert!(runs[1..].iter().all(|by| *by == "again"));
}

#[cfg(feature = "postgres")]
#[tokio::test(start_paused = true)]
async fn one_attempt_runs_a_lone_write_once_and_so_does_none() {
    for attempts in [1, 0] {
        let (outcome, runs) = lone_runs(attempts, &["40001"; 3]).await;
        assert!(outcome.unwrap_err().is_serialization_failure());
        assert_eq!(runs, ["lone"], "{attempts} attempts");
    }
    let (outcome, runs) = lone_runs(2, &["40001"; 3]).await;
    assert!(outcome.unwrap_err().is_serialization_failure());
    assert_eq!(runs, ["lone", "again"]);
}

#[cfg(feature = "postgres")]
#[tokio::test(start_paused = true)]
async fn any_other_error_of_a_lone_write_is_returned_at_once() {
    let (outcome, runs) = lone_runs(POSTGRES_ATTEMPTS, &["40P01"]).await;
    assert!(
        matches!(outcome, Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("40P01"))
    );
    assert_eq!(runs, ["lone"]);
    let (outcome, runs) = lone_runs(POSTGRES_ATTEMPTS, &["40001", "23505"]).await;
    assert!(
        matches!(outcome, Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("23505"))
    );
    assert_eq!(runs, ["lone", "again"]);
}

#[test]
fn the_pause_lies_in_the_upper_half_of_a_step_that_doubles_to_its_cap() {
    let micros = |draw| move |failed| u64::try_from(pause_at(failed, draw).as_micros()).unwrap();
    assert_eq!(
        (1..=8).map(micros(u32::MAX)).collect::<Vec<_>>(),
        [1_000, 2_000, 4_000, 8_000, 16_000, 32_000, 32_000, 32_000],
        "the whole step at the highest draw"
    );
    assert_eq!(
        (1..=8).map(micros(0)).collect::<Vec<_>>(),
        [500, 1_000, 2_000, 4_000, 8_000, 16_000, 16_000, 16_000],
        "half the step at the lowest"
    );
    assert_eq!(micros(u32::MAX / 2)(1), 749, "the middle of the upper half");
    assert_eq!(micros(u32::MAX)(0), 1_000);
    assert_eq!(
        micros(u32::MAX)(u32::MAX),
        32_000,
        "a long run keeps the cap"
    );
}

#[test]
fn drawn_pauses_differ_and_stay_in_the_upper_half() {
    for failed in 1..=8 {
        let pauses: Vec<_> = (0..64).map(|_| pause_before(failed)).collect();
        let (half, step) = (pause_at(failed, 0), pause_at(failed, u32::MAX));
        assert!(
            pauses.iter().all(|p| (half..=step).contains(p)),
            "{failed}: {pauses:?}"
        );
        assert!(
            pauses.iter().any(|p| *p != pauses[0]),
            "{failed}: 64 equal pauses"
        );
    }
}

#[test]
fn only_sqlstate_40001_from_the_server_is_a_serialization_failure() {
    assert!(refused("40001").is_serialization_failure());
    assert!(!refused("40P01").is_serialization_failure());
    assert!(!refused("40003").is_serialization_failure());
    assert!(!sqlx::Error::PoolTimedOut.is_serialization_failure());
    assert!(!sqlx::Error::RowNotFound.is_serialization_failure());
}

#[cfg(feature = "device")]
#[test]
fn a_device_store_error_is_a_serialization_failure_only_from_the_server() {
    use crate::device::storage::sql_common::SqlDeviceStoreError;
    assert!(SqlDeviceStoreError::Db(refused("40001")).is_serialization_failure());
    assert!(!SqlDeviceStoreError::Db(refused("40P01")).is_serialization_failure());
    let timeout = SqlDeviceStoreError::CreateLockTimeout {
        tenant_id: "t".into(),
    };
    assert!(!timeout.is_serialization_failure());
}
