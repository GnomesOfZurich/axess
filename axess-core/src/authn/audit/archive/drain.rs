//! Draining the backlog in one wake, and starting without a first rest.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::*;
use crate::authn::event::{AuthEventBuilder, AuthEventStatus, AuthEventType};

fn event() -> AuthEvent {
    AuthEventBuilder::new(
        None,
        None,
        AuthEventType::LoginAttempt,
        AuthEventStatus::Success,
    )
    .build()
}

/// The event of row `id`: its `event_time` names the row, so a sink can
/// refuse one particular row.
fn event_of(id: u64) -> AuthEvent {
    let mut e = event();
    e.event_time = id as i64;
    e
}

/// An in-memory hot table: `select` returns the oldest rows up to the limit
/// and `mark_archived` removes them, as a real table's `archived_at IS NULL`
/// filter would.
#[derive(Clone)]
struct Table {
    rows: Arc<Mutex<Vec<u64>>>,
    selects: Arc<Mutex<u32>>,
    purges: Arc<Mutex<u32>>,
}

impl Table {
    fn with(n: u64) -> Self {
        Self {
            rows: Arc::new(Mutex::new((0..n).collect())),
            selects: Arc::new(Mutex::new(0)),
            purges: Arc::new(Mutex::new(0)),
        }
    }
    fn left(&self) -> usize {
        self.rows.lock().unwrap().len()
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
        *self.selects.lock().unwrap() += 1;
        let rows = self.rows.lock().unwrap();
        Ok(rows
            .iter()
            .take(limit)
            .map(|id| (*id, event_of(*id)))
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

fn retention(table: &Table, batch: usize) -> AuditRetentionLoop<Table, NoopAuditArchiver> {
    AuditRetentionLoop::new(
        table.clone(),
        NoopAuditArchiver,
        AuditRetentionPolicy::default().with_archive_after(Duration::ZERO),
    )
    .with_batch_size(batch)
}

#[tokio::test]
async fn one_drain_clears_a_backlog_of_several_batches() {
    let table = Table::with(35);
    let report = retention(&table, 10).drain().await.unwrap();
    assert_eq!(report.archived, 35);
    assert_eq!(table.left(), 0);
    assert_eq!(*table.selects.lock().unwrap(), 4, "10 + 10 + 10 + 5");
}

#[tokio::test]
async fn a_short_batch_takes_exactly_one_tick() {
    let table = Table::with(5);
    let report = retention(&table, 10).drain().await.unwrap();
    assert_eq!(report.archived, 5);
    assert_eq!(*table.selects.lock().unwrap(), 1);
}

#[tokio::test]
async fn a_full_final_batch_costs_one_empty_tick_to_confirm() {
    let table = Table::with(20);
    let report = retention(&table, 10).drain().await.unwrap();
    assert_eq!(report.archived, 20);
    assert_eq!(*table.selects.lock().unwrap(), 3);
}

#[tokio::test]
async fn a_drain_is_capped_per_wake() {
    let table = Table::with(10_000);
    let report = retention(&table, 1).drain().await.unwrap();
    assert_eq!(report.archived, MAX_TICKS_PER_DRAIN as u64);
    assert_eq!(table.left(), 10_000 - MAX_TICKS_PER_DRAIN);
}

/// A failing tick ends the drain with its error, and the batches before it
/// stay archived.
#[tokio::test]
async fn a_drain_stops_at_the_first_error() {
    struct FailsAfter(Mutex<u32>);
    impl AuditArchiver for FailsAfter {
        type Error = std::io::Error;
        async fn archive_batch(
            &self,
            _: &ArchiveBatchId,
            _: &[AuthEvent],
        ) -> Result<(), Self::Error> {
            let mut left = self.0.lock().unwrap();
            if *left == 0 {
                return Err(std::io::Error::other("sink down"));
            }
            *left -= 1;
            Ok(())
        }
        fn name(&self) -> &'static str {
            "fails-after"
        }
    }
    let table = Table::with(50);
    let lp = AuditRetentionLoop::new(
        table.clone(),
        FailsAfter(Mutex::new(2)),
        AuditRetentionPolicy::default().with_archive_after(Duration::ZERO),
    )
    .with_batch_size(10);
    assert!(lp.drain().await.is_err());
    assert_eq!(table.left(), 30, "two batches were archived and marked");
}

/// The spawned loop does its first drain at once, not after a full interval.
#[tokio::test]
async fn the_spawned_loop_works_before_its_first_interval_has_passed() {
    let table = Table::with(25);
    let handle = retention(&table, 10)
        .with_tick_interval(Duration::from_secs(3600))
        .spawn();
    let mut waited = 0;
    while table.left() > 0 && waited < 3_000 {
        tokio::time::sleep(Duration::from_millis(10)).await;
        waited += 1;
    }
    handle.abort();
    assert_eq!(
        table.left(),
        0,
        "nothing archived within 30 s of an hour tick"
    );
}

/// A sink that refuses every batch holding the event of one row.
struct Refuses(u64);

impl AuditArchiver for Refuses {
    type Error = std::io::Error;
    async fn archive_batch(
        &self,
        _: &ArchiveBatchId,
        events: &[AuthEvent],
    ) -> Result<(), Self::Error> {
        if events.iter().any(|e| e.event_time == self.0 as i64) {
            return Err(std::io::Error::other("row refused"));
        }
        Ok(())
    }
    fn name(&self) -> &'static str {
        "refuses"
    }
}

/// One row the sink cannot take must not keep the other rows of its batch
/// on the hot table, and must not stop the purge.
#[tokio::test]
async fn a_row_the_sink_refuses_does_not_hold_back_the_others() {
    let table = Table::with(5);
    let lp = AuditRetentionLoop::new(
        table.clone(),
        Refuses(3),
        AuditRetentionPolicy::default().with_archive_after(Duration::ZERO),
    )
    .with_batch_size(10);

    assert!(lp.tick().await.is_err(), "the refused row is reported");

    assert_eq!(
        *table.rows.lock().unwrap(),
        vec![3],
        "only the refused row is left unarchived"
    );
    assert_eq!(*table.purges.lock().unwrap(), 1, "the purge still ran");
}

/// A sink that is down for everything must not stop archived rows from
/// leaving the hot table once their window has passed.
#[tokio::test]
async fn a_sink_that_is_down_does_not_stop_the_purge() {
    struct Down;
    impl AuditArchiver for Down {
        type Error = std::io::Error;
        async fn archive_batch(
            &self,
            _: &ArchiveBatchId,
            _: &[AuthEvent],
        ) -> Result<(), Self::Error> {
            Err(std::io::Error::other("sink down"))
        }
        fn name(&self) -> &'static str {
            "down"
        }
    }
    let table = Table::with(3);
    let lp = AuditRetentionLoop::new(
        table.clone(),
        Down,
        AuditRetentionPolicy::default().with_archive_after(Duration::ZERO),
    );

    assert!(lp.tick().await.is_err());

    assert_eq!(*table.purges.lock().unwrap(), 1, "the purge still ran");
    assert_eq!(table.left(), 3, "nothing was marked archived");
}

/// A sink that refuses every call and counts them.
struct CountingDown(Arc<Mutex<u32>>);

impl AuditArchiver for CountingDown {
    type Error = std::io::Error;
    async fn archive_batch(&self, _: &ArchiveBatchId, _: &[AuthEvent]) -> Result<(), Self::Error> {
        *self.0.lock().unwrap() += 1;
        Err(std::io::Error::other("sink down"))
    }
    fn name(&self) -> &'static str {
        "counting-down"
    }
}

/// A down sink costs a handful of calls a tick, not one per row.
#[tokio::test]
async fn a_down_sink_costs_three_calls_not_one_per_row() {
    let calls = Arc::new(Mutex::new(0));
    let table = Table::with(10);
    let lp = AuditRetentionLoop::new(
        table.clone(),
        CountingDown(calls.clone()),
        AuditRetentionPolicy::default().with_archive_after(Duration::ZERO),
    )
    .with_batch_size(10);
    assert!(lp.tick().await.is_err());
    assert_eq!(*calls.lock().unwrap(), 3, "the batch, then two probes");
    assert_eq!(table.left(), 10);
}

/// The oldest row refused for good does not stop the drain: the other rows
/// are archived across ticks and the refusal is reported at the end.
#[tokio::test]
async fn a_drain_archives_around_a_row_the_sink_always_refuses() {
    let table = Table::with(25);
    let lp = AuditRetentionLoop::new(
        table.clone(),
        Refuses(0),
        AuditRetentionPolicy::default().with_archive_after(Duration::ZERO),
    )
    .with_batch_size(10);
    assert!(lp.drain().await.is_err(), "the refused row is reported");
    assert_eq!(*table.rows.lock().unwrap(), vec![0]);
}

/// A sink that refuses every batch holding the event of any of its rows.
struct RefusesAll(Vec<u64>);

impl AuditArchiver for RefusesAll {
    type Error = std::io::Error;
    async fn archive_batch(
        &self,
        _: &ArchiveBatchId,
        events: &[AuthEvent],
    ) -> Result<(), Self::Error> {
        if events
            .iter()
            .any(|e| self.0.contains(&(e.event_time as u64)))
        {
            return Err(std::io::Error::other("row refused"));
        }
        Ok(())
    }
    fn name(&self) -> &'static str {
        "refuses-all"
    }
}

/// With a batch of one, the oldest row refused for good is the whole batch:
/// the rows behind it must still be archived.
#[tokio::test]
async fn a_batch_of_one_moves_past_a_row_the_sink_always_refuses() {
    let table = Table::with(4);
    let lp = AuditRetentionLoop::new(
        table.clone(),
        Refuses(0),
        AuditRetentionPolicy::default().with_archive_after(Duration::ZERO),
    )
    .with_batch_size(1);
    for _ in 0..20 {
        let _ = lp.tick().await;
    }
    assert_eq!(*table.rows.lock().unwrap(), vec![0]);
}

/// Bad rows at both ends of a batch look like a sink that is down; they must
/// not hold the good rows between them back for ever.
#[tokio::test]
async fn bad_rows_at_both_ends_of_a_batch_do_not_stop_the_rows_between() {
    let table = Table::with(14);
    let lp = AuditRetentionLoop::new(
        table.clone(),
        RefusesAll(vec![0, 9]),
        AuditRetentionPolicy::default().with_archive_after(Duration::ZERO),
    )
    .with_batch_size(10);
    for _ in 0..20 {
        let _ = lp.tick().await;
    }
    assert_eq!(*table.rows.lock().unwrap(), vec![0, 9]);
}

/// The default schedule drains once an hour, and a row is set aside for an
/// hour: rows the sink refuses for good at both ends of a batch, or as the
/// whole of a batch of one, must not hold the others back there either.
#[tokio::test]
async fn bad_rows_do_not_stop_the_others_when_the_drains_are_an_hour_apart() {
    for (batch, refused) in [(10, vec![0, 9]), (10, vec![0, 1, 8, 9]), (1, vec![0])] {
        let table = Table::with(14);
        let clock = axess_clock::testing::MockClock::at_reference();
        let lp = AuditRetentionLoop::new(
            table.clone(),
            RefusesAll(refused.clone()),
            AuditRetentionPolicy::default().with_archive_after(Duration::ZERO),
        )
        .with_batch_size(batch)
        .with_clock(Arc::new(clock.clone()));
        for _ in 0..20 {
            let _ = lp.drain().await;
            clock.advance(axess_clock::SignedDuration::hours(1));
        }
        assert_eq!(*table.rows.lock().unwrap(), refused, "batches of {batch}");
    }
}

/// The same with ticks an hour apart, from a scheduler of the application's.
#[tokio::test]
async fn bad_rows_do_not_stop_the_others_when_the_ticks_are_an_hour_apart() {
    let table = Table::with(14);
    let clock = axess_clock::testing::MockClock::at_reference();
    let lp = AuditRetentionLoop::new(
        table.clone(),
        RefusesAll(vec![0, 9]),
        AuditRetentionPolicy::default().with_archive_after(Duration::ZERO),
    )
    .with_batch_size(10)
    .with_clock(Arc::new(clock.clone()));
    for _ in 0..20 {
        let _ = lp.tick().await;
        clock.advance(axess_clock::SignedDuration::hours(1));
    }
    assert_eq!(*table.rows.lock().unwrap(), vec![0, 9]);
}

/// A tick that goes on past the rows it set aside and then finds the source
/// failing answers with that failure, not with the refusal before it.
#[tokio::test]
async fn a_source_that_fails_behind_refused_rows_is_the_error_of_the_tick() {
    /// One row on the first three selections, then a failure.
    struct Fails(Mutex<u32>);
    impl AuditRetentionSource for Fails {
        type EventId = u64;
        type Error = std::io::Error;
        async fn select_unarchived_before(
            &self,
            _: axess_clock::Timestamp,
            _: usize,
        ) -> Result<Vec<(u64, AuthEvent)>, Self::Error> {
            let mut selects = self.0.lock().unwrap();
            *selects += 1;
            if *selects > 3 {
                return Err(std::io::Error::other("table gone"));
            }
            Ok(vec![(0, event_of(0))])
        }
        async fn mark_archived(
            &self,
            _: &[u64],
            _: axess_clock::Timestamp,
        ) -> Result<(), Self::Error> {
            Ok(())
        }
        async fn purge_hot_archived_before(
            &self,
            _: axess_clock::Timestamp,
        ) -> Result<u64, Self::Error> {
            Ok(0)
        }
    }
    let lp = AuditRetentionLoop::new(
        Fails(Mutex::new(0)),
        Refuses(0),
        AuditRetentionPolicy::default().with_archive_after(Duration::ZERO),
    );
    for _ in 0..2 {
        assert!(matches!(lp.tick().await, Err(RetentionError::Archiver(_))));
    }
    // The third refusal sets the row aside, and the tick selects again.
    assert!(matches!(lp.tick().await, Err(RetentionError::Source(_))));
}

/// A sink that was down for a while takes the rows once it is back.
#[tokio::test]
async fn a_row_skipped_while_the_sink_was_down_is_offered_again() {
    struct Switch(Arc<Mutex<bool>>);
    impl AuditArchiver for Switch {
        type Error = std::io::Error;
        async fn archive_batch(
            &self,
            _: &ArchiveBatchId,
            _: &[AuthEvent],
        ) -> Result<(), Self::Error> {
            if *self.0.lock().unwrap() {
                Ok(())
            } else {
                Err(std::io::Error::other("sink down"))
            }
        }
        fn name(&self) -> &'static str {
            "switch"
        }
    }
    let up = Arc::new(Mutex::new(false));
    let table = Table::with(3);
    let clock = axess_clock::testing::MockClock::at_reference();
    let lp = AuditRetentionLoop::new(
        table.clone(),
        Switch(up.clone()),
        AuditRetentionPolicy::default().with_archive_after(Duration::ZERO),
    )
    .with_batch_size(1)
    .with_clock(Arc::new(clock.clone()));
    for _ in 0..10 {
        let _ = lp.tick().await;
    }
    assert_eq!(table.left(), 3, "nothing could be archived");
    *up.lock().unwrap() = true;
    clock.advance(axess_clock::SignedDuration::hours(25));
    for _ in 0..10 {
        let _ = lp.tick().await;
    }
    assert_eq!(
        table.left(),
        0,
        "everything is archived once the sink is up"
    );
}

/// A tick that archived rows ends there, also when it set a refused row
/// aside: it takes one batch, and its report counts all it archived.
#[tokio::test]
async fn a_tick_that_archived_rows_does_not_take_a_second_batch() {
    let table = Table::with(25);
    let lp = AuditRetentionLoop::new(
        table.clone(),
        Refuses(0),
        AuditRetentionPolicy::default().with_archive_after(Duration::ZERO),
    )
    .with_batch_size(10);
    let (report, result) = lp.tick_with_report().await;
    assert!(result.is_err(), "the refused row is reported");
    assert_eq!(*table.selects.lock().unwrap(), 1, "one selection");
    assert_eq!(table.left(), 16, "nine of the ten rows were archived");
    assert_eq!(report.archived, 9, "and all nine are counted");
}

/// A row that is the whole batch is offered once a tick, not once more on
/// its own, so it is set aside after three refusals in as many ticks.
#[tokio::test]
async fn a_batch_of_one_is_offered_once_a_tick_and_set_aside_after_three() {
    let calls = Arc::new(Mutex::new(0));
    let clock = axess_clock::testing::MockClock::at_reference();
    let lp = AuditRetentionLoop::new(
        Table::with(1),
        CountingDown(calls.clone()),
        AuditRetentionPolicy::default().with_archive_after(Duration::ZERO),
    )
    .with_batch_size(1)
    .with_clock(Arc::new(clock));
    let mut offered = Vec::new();
    for _ in 0..4 {
        let _ = lp.tick().await;
        offered.push(*calls.lock().unwrap());
    }
    assert_eq!(offered, [1, 2, 3, 3], "the fourth tick leaves the row out");
}

/// A sink that refuses every batch holding the event of one row, keeps every
/// other row it is given, and recognises no repeat.
struct Keeps {
    refuses: u64,
    kept: Arc<Mutex<Vec<u64>>>,
}

impl AuditArchiver for Keeps {
    type Error = std::io::Error;
    async fn archive_batch(
        &self,
        _: &ArchiveBatchId,
        events: &[AuthEvent],
    ) -> Result<(), Self::Error> {
        let rows: Vec<u64> = events.iter().map(|e| e.event_time as u64).collect();
        if rows.contains(&self.refuses) {
            return Err(std::io::Error::other("row refused"));
        }
        self.kept.lock().unwrap().extend(rows);
        Ok(())
    }
    fn name(&self) -> &'static str {
        "keeps"
    }
}

/// Wherever in a batch the refused row stands, every other row is archived in
/// that same tick and archived once: the rows offered alone first are not
/// offered again by the pass over the rest, and the report counts each once.
#[tokio::test]
async fn the_rows_beside_a_refused_one_are_each_archived_once_in_that_tick() {
    for refused in 0..5 {
        let table = Table::with(5);
        let kept = Arc::new(Mutex::new(Vec::new()));
        let lp = AuditRetentionLoop::new(
            table.clone(),
            Keeps {
                refuses: refused,
                kept: kept.clone(),
            },
            AuditRetentionPolicy::default().with_archive_after(Duration::ZERO),
        )
        .with_batch_size(10);
        let (report, result) = lp.tick_with_report().await;
        assert!(result.is_err(), "row {refused} is reported");
        let mut kept = kept.lock().unwrap().clone();
        kept.sort_unstable();
        let others: Vec<u64> = (0..5).filter(|row| *row != refused).collect();
        assert_eq!(kept, others, "row {refused} refused");
        assert_eq!(report.archived, 4, "row {refused} refused");
        assert_eq!(*table.rows.lock().unwrap(), vec![refused]);
    }
}

/// A sink that refuses as many calls as the count says, then takes all.
struct RefusesTimes(Arc<Mutex<u32>>);

impl AuditArchiver for RefusesTimes {
    type Error = std::io::Error;
    async fn archive_batch(&self, _: &ArchiveBatchId, _: &[AuthEvent]) -> Result<(), Self::Error> {
        let mut left = self.0.lock().unwrap();
        if *left == 0 {
            return Ok(());
        }
        *left -= 1;
        Err(std::io::Error::other("sink down"))
    }
    fn name(&self) -> &'static str {
        "refuses-times"
    }
}

/// A row the sink refused and then took is forgotten: offered once more (an
/// operator cleared its mark to archive it again), it has three refusals
/// before it is set aside, as any other row has. The refusals of rows long
/// archived would otherwise also fill the bounded record.
#[tokio::test]
async fn a_row_the_sink_took_starts_again_without_its_earlier_refusals() {
    let refusals = Arc::new(Mutex::new(2));
    let table = Table::with(1);
    let clock = axess_clock::testing::MockClock::at_reference();
    let lp = AuditRetentionLoop::new(
        table.clone(),
        RefusesTimes(refusals.clone()),
        AuditRetentionPolicy::default().with_archive_after(Duration::ZERO),
    )
    .with_batch_size(1)
    .with_clock(Arc::new(clock));
    for _ in 0..3 {
        let _ = lp.tick().await;
    }
    assert_eq!(table.left(), 0, "two refusals, then taken");

    table.rows.lock().unwrap().push(0);
    *refusals.lock().unwrap() = 1;
    for _ in 0..2 {
        let _ = lp.tick().await;
    }
    assert_eq!(
        table.left(),
        0,
        "one new refusal does not set the row aside"
    );
}

/// `Table`, whose every purge reports `each` rows deleted.
struct Purging {
    table: Table,
    each: u64,
}

impl AuditRetentionSource for Purging {
    type EventId = u64;
    type Error = std::convert::Infallible;

    async fn select_unarchived_before(
        &self,
        cutoff: axess_clock::Timestamp,
        limit: usize,
    ) -> Result<Vec<(u64, AuthEvent)>, Self::Error> {
        self.table.select_unarchived_before(cutoff, limit).await
    }
    async fn mark_archived(
        &self,
        ids: &[u64],
        at: axess_clock::Timestamp,
    ) -> Result<(), Self::Error> {
        self.table.mark_archived(ids, at).await
    }
    async fn purge_hot_archived_before(
        &self,
        cutoff: axess_clock::Timestamp,
    ) -> Result<u64, Self::Error> {
        self.table.purge_hot_archived_before(cutoff).await?;
        Ok(self.each)
    }
}

/// The report of a drain sums what each of its ticks deleted from the hot
/// table, as it sums what they archived.
#[tokio::test]
async fn a_drain_reports_the_rows_every_tick_purged() {
    let lp = AuditRetentionLoop::new(
        Purging {
            table: Table::with(25),
            each: 3,
        },
        NoopAuditArchiver,
        AuditRetentionPolicy::default().with_archive_after(Duration::ZERO),
    )
    .with_batch_size(10);
    let report = lp.drain().await.unwrap();
    assert_eq!((report.archived, report.purged), (25, 9), "three ticks");
}

/// A tick that archived nothing because the sink refused ends the drain: a
/// sink that is down is asked for one tick a wake, not for a hundred.
#[tokio::test]
async fn a_drain_over_a_down_sink_ends_after_one_tick() {
    let calls = Arc::new(Mutex::new(0));
    let table = Table::with(10);
    let lp = AuditRetentionLoop::new(
        table.clone(),
        CountingDown(calls.clone()),
        AuditRetentionPolicy::default().with_archive_after(Duration::ZERO),
    )
    .with_batch_size(10);
    assert!(lp.drain().await.is_err());
    assert_eq!(*calls.lock().unwrap(), 3, "the batch, then two probes");
    assert_eq!(*table.purges.lock().unwrap(), 1, "one tick");
}

/// What the spawned loop logs of its first drain, over `rows` rows due and a
/// purge that deletes `purged`.
async fn logged_of_the_first_drain(rows: u64, purged: u64) -> Vec<String> {
    let capture = axess_testing::mock_tracing::TracingCapture::install();
    let table = Table::with(rows);
    let handle = AuditRetentionLoop::new(
        Purging {
            table: table.clone(),
            each: purged,
        },
        NoopAuditArchiver,
        AuditRetentionPolicy::default().with_archive_after(Duration::ZERO),
    )
    .with_batch_size(10)
    .spawn();
    for _ in 0..1_000 {
        if *table.purges.lock().unwrap() > 0 {
            break;
        }
        tokio::task::yield_now().await;
    }
    handle.abort();
    assert_eq!(*table.purges.lock().unwrap(), 1, "one drain ran");
    capture
        .events()
        .into_iter()
        .map(|e| e.message)
        .filter(|message| message.contains("audit retention drain"))
        .collect()
}

/// A drain that archived or purged anything is logged with both counts, and
/// one that did neither is not: an idle loop does not write a line an hour.
#[tokio::test]
async fn a_drain_is_logged_when_it_moved_rows_and_only_then() {
    let idle = logged_of_the_first_drain(0, 0).await;
    assert!(idle.is_empty(), "{idle:?}");
    for (rows, purged) in [(5, 0), (0, 3), (5, 3)] {
        let logged = logged_of_the_first_drain(rows, purged).await;
        assert_eq!(logged.len(), 1, "{rows} archived, {purged} purged");
        assert!(
            logged[0].contains(&format!("archived={rows}"))
                && logged[0].contains(&format!("purged={purged}")),
            "{logged:?}"
        );
    }
}

/// However many rows in a row the sink refuses for good, the rows behind them
/// are archived in the end, also when the drains are an hour apart.
#[tokio::test]
async fn a_long_run_of_refused_rows_does_not_hold_back_the_row_behind_it() {
    let refused: Vec<u64> = (0..100).collect();
    let table = Table::with(101);
    let clock = axess_clock::testing::MockClock::at_reference();
    let lp = AuditRetentionLoop::new(
        table.clone(),
        RefusesAll(refused.clone()),
        AuditRetentionPolicy::default().with_archive_after(Duration::ZERO),
    )
    .with_batch_size(1)
    .with_clock(Arc::new(clock.clone()));
    // Three drains for each refused row alone in its batch, and some to spare.
    for _ in 0..400 {
        let _ = lp.drain().await;
        clock.advance(axess_clock::SignedDuration::hours(1));
    }
    assert_eq!(*table.rows.lock().unwrap(), refused);
}
