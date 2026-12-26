//! A sink that never answers and one that panics: the purge runs, the rows
//! beside a row that does it are archived, and the spawned loop goes on.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::*;
use crate::authn::event::{AuthEventBuilder, AuthEventType};

/// The hot table: rows leave it once they are marked. `purges` counts the
/// purges, and the first select panics when `broken` holds.
#[derive(Clone, Default)]
struct Table {
    rows: Arc<Mutex<Vec<u64>>>,
    purges: Arc<Mutex<u32>>,
    broken: Arc<Mutex<bool>>,
}

impl Table {
    fn with(rows: u64) -> Self {
        Self {
            rows: Arc::new(Mutex::new((0..rows).collect())),
            ..Self::default()
        }
    }

    fn left(&self) -> Vec<u64> {
        self.rows.lock().unwrap().clone()
    }

    fn purges(&self) -> u32 {
        *self.purges.lock().unwrap()
    }
}

impl AuditRetentionSource for Table {
    type EventId = u64;
    type Error = std::convert::Infallible;

    async fn select_unarchived_before(
        &self,
        _: axess_clock::Timestamp,
        limit: usize,
    ) -> Result<Vec<(u64, AuthEvent)>, Self::Error> {
        let broken = std::mem::take(&mut *self.broken.lock().unwrap());
        assert!(!broken, "the database driver blew up");
        let rows = self.left();
        Ok(rows
            .into_iter()
            .take(limit)
            .map(|id| {
                let mut event = AuthEventBuilder::success(AuthEventType::LoginAttempt)
                    .build_at(axess_clock::testing::MockClock::reference_time());
                event.event_time = id as i64;
                (id, event)
            })
            .collect())
    }

    async fn mark_archived(
        &self,
        ids: &[u64],
        _: axess_clock::Timestamp,
    ) -> Result<(), Self::Error> {
        self.rows.lock().unwrap().retain(|id| !ids.contains(id));
        Ok(())
    }

    async fn purge_hot_archived_before(
        &self,
        _: axess_clock::Timestamp,
    ) -> Result<u64, Self::Error> {
        *self.purges.lock().unwrap() += 1;
        Ok(0)
    }
}

/// What a sink does with a batch that holds one of its rows.
#[derive(Clone, Copy, PartialEq)]
enum Fault {
    Hangs,
    Panics,
}

/// Takes a batch unless it holds one of `rows`. Counts its calls.
struct Faulty {
    fault: Fault,
    rows: Vec<i64>,
    calls: Arc<Mutex<u32>>,
}

impl AuditArchiver for Faulty {
    type Error = std::io::Error;

    async fn archive_batch(
        &self,
        _: &ArchiveBatchId,
        events: &[AuthEvent],
    ) -> Result<(), Self::Error> {
        *self.calls.lock().unwrap() += 1;
        if events
            .iter()
            .any(|event| self.rows.contains(&event.event_time))
        {
            assert!(self.fault != Fault::Panics, "the sink blew up");
            std::future::pending::<()>().await;
        }
        Ok(())
    }

    fn name(&self) -> &'static str {
        "faulty"
    }
}

const LIMIT: Duration = Duration::from_secs(60);

/// A loop over `table` whose sink has `fault` for `rows`, and the count of its
/// calls.
fn retention(
    table: &Table,
    fault: Fault,
    rows: impl IntoIterator<Item = i64>,
) -> (AuditRetentionLoop<Table, Faulty>, Arc<Mutex<u32>>) {
    let calls = Arc::default();
    let sink = Faulty {
        fault,
        rows: rows.into_iter().collect(),
        calls: Arc::clone(&calls),
    };
    let lp = AuditRetentionLoop::new(table.clone(), sink, AuditRetentionPolicy::default())
        .with_archive_timeout(LIMIT);
    (lp, calls)
}

/// The answer of `call`, which ends once the paused clock has moved `span`:
/// not a second before, and within the second after.
async fn ends_after<T>(span: Duration, call: impl Future<Output = T>) -> T {
    const SECOND: Duration = Duration::from_secs(1);
    let mut call = std::pin::pin!(call);
    let early = tokio::time::timeout(span - SECOND, &mut call).await;
    assert!(early.is_err(), "it ended before {span:?}");
    let answer = tokio::time::timeout(2 * SECOND, call).await;
    answer.unwrap_or_else(|_| panic!("it goes on after {span:?}"))
}

/// A sink that answers nothing costs three calls, each up to the limit, and
/// the purge runs after them.
#[tokio::test(start_paused = true)]
async fn a_sink_that_never_answers_does_not_stop_the_purge() {
    let table = Table::with(5);
    let (lp, calls) = retention(&table, Fault::Hangs, 0..5);
    let answer = ends_after(3 * LIMIT, lp.tick()).await;
    assert!(
        matches!(answer, Err(RetentionError::ArchiverTimedOut(LIMIT))),
        "{answer:?}"
    );
    assert_eq!(*calls.lock().unwrap(), 3);
    assert_eq!(table.purges(), 1);
    assert_eq!(table.left().len(), 5);
}

/// Without a limit of its own a loop waits five minutes for one answer.
#[tokio::test(start_paused = true)]
async fn a_call_on_the_archiver_ends_after_five_minutes_by_default() {
    let table = Table::with(1);
    let (lp, _) = retention(&table, Fault::Hangs, [0]);
    let lp = AuditRetentionLoop {
        archive_timeout: DEFAULT_ARCHIVE_TIMEOUT,
        ..lp
    };
    let answer = ends_after(Duration::from_secs(300), lp.tick()).await;
    assert!(answer.is_err());
}

/// One row that makes the sink hang or panic holds back no other row.
#[tokio::test(start_paused = true)]
async fn a_row_the_sink_fails_on_does_not_hold_back_the_others() {
    for fault in [Fault::Hangs, Fault::Panics] {
        let table = Table::with(5);
        let (lp, _) = retention(&table, fault, [2]);
        assert!(lp.drain().await.is_err());
        assert!(lp.drain().await.is_ok(), "the row is set aside");
        assert_eq!(table.left(), [2]);
    }
}

/// A sink that stops answering part of the way through a batch is not waited
/// for once more for every row left.
#[tokio::test(start_paused = true)]
async fn a_sink_that_stops_answering_among_the_rows_is_asked_no_more_that_tick() {
    let table = Table::with(50);
    let (lp, calls) = retention(&table, Fault::Hangs, 2..50);
    assert!(lp.tick().await.is_err());
    // The batch, the oldest row, the second row and the third.
    assert_eq!(*calls.lock().unwrap(), 4);
    assert_eq!(table.left().len(), 48);
    assert_eq!(table.purges(), 1);
}

/// A panic is an error of the tick, and the purge runs.
#[tokio::test]
async fn a_sink_that_panics_does_not_stop_the_purge() {
    let table = Table::with(3);
    let (lp, _) = retention(&table, Fault::Panics, 0..3);
    let answer = lp.tick().await;
    assert!(
        matches!(answer, Err(RetentionError::ArchiverPanicked)),
        "{answer:?}"
    );
    assert_eq!(table.purges(), 1);
}

/// A panic in the source ends its drain and not the spawned loop.
#[tokio::test(start_paused = true)]
async fn the_spawned_loop_goes_on_after_a_panic_in_the_source() {
    let table = Table::with(3);
    *table.broken.lock().unwrap() = true;
    let (lp, _) = retention(&table, Fault::Panics, []);
    let handle = lp.with_tick_interval(Duration::from_secs(10)).spawn();
    tokio::time::sleep(Duration::from_secs(15)).await;
    assert!(!handle.is_finished());
    assert!(table.left().is_empty(), "the next drain archived the rows");
    handle.abort();
}
