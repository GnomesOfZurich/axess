//! A batch re-sent after a failed `mark_archived` is stored once, including
//! when the retry comes from the retention loop itself.

use super::tests::{bid, make_event, tempdir};
use super::*;
use crate::authn::audit::archive::{
    AuditRetentionLoop, AuditRetentionPolicy, AuditRetentionSource,
};
use std::sync::Mutex;
use std::time::Duration;

fn lines(archiver: &FilesystemAuditArchiver, day: u32) -> usize {
    let path = archiver
        .path_for_date(axess_clock::UtcDate::new(2026, 5, u8::try_from(day).unwrap()).unwrap());
    std::fs::read_to_string(path).map_or(0, |t| t.lines().count())
}

/// The same batch id is applied once, whether the repeat is immediate or a
/// fresh archiver instance over the same directory (a process restart).
#[tokio::test]
async fn the_same_batch_id_is_not_appended_twice() {
    let tmp = tempdir();
    let archiver = FilesystemAuditArchiver::new(tmp.path());
    let events = [make_event(2026, 5, 19), make_event(2026, 5, 20)];

    archiver.archive_batch(&bid("b"), &events).await.unwrap();
    archiver.archive_batch(&bid("b"), &events).await.unwrap();
    let restarted = FilesystemAuditArchiver::new(tmp.path());
    restarted.archive_batch(&bid("b"), &events).await.unwrap();

    assert_eq!((lines(&archiver, 19), lines(&archiver, 20)), (1, 1));
}

/// A batch id on record says that the events were written, not that they are
/// still there. When a day file is gone and its sidecar is not, `Ok` would
/// have the hot rows purged, which are then the only copy. The day that is
/// gone is written again, and only that day.
#[tokio::test]
async fn a_batch_whose_day_file_is_gone_is_written_again() {
    let tmp = tempdir();
    let archiver = FilesystemAuditArchiver::new(tmp.path());
    let events = [make_event(2026, 5, 19), make_event(2026, 5, 20)];
    archiver.archive_batch(&bid("b"), &events).await.unwrap();
    let gone = archiver.path_for_date(axess_clock::UtcDate::new(2026, 5, 19).unwrap());
    std::fs::remove_file(gone).unwrap();

    archiver.archive_batch(&bid("b"), &events).await.unwrap();
    assert_eq!((lines(&archiver, 19), lines(&archiver, 20)), (1, 1));
    archiver.archive_batch(&bid("b"), &events).await.unwrap();
    assert_eq!((lines(&archiver, 19), lines(&archiver, 20)), (1, 1));
}

/// The first rewrite of a day file that is gone fails (a full disk) and
/// leaves an empty file, which the next retry does not take for the events.
#[tokio::test]
async fn a_failed_rewrite_of_a_gone_day_is_not_answered_as_archived() {
    let tmp = tempdir();
    let archiver = FilesystemAuditArchiver::new(tmp.path());
    let events = [make_event(2026, 5, 19)];
    archiver.archive_batch(&bid("b"), &events).await.unwrap();
    let gone = archiver.path_for_date(axess_clock::UtcDate::new(2026, 5, 19).unwrap());
    std::fs::remove_file(gone).unwrap();

    let full = Arc::new(|_| Err(std::io::Error::other("no space left")));
    let refused = archiver.archive_with_hook(&bid("b"), &events, full).await;
    refused.expect_err("the write fails");
    archiver.archive_batch(&bid("b"), &events).await.unwrap();
    assert_eq!(lines(&archiver, 19), 1);
}

/// Every batch of a day whose file is gone is written again, not the first
/// alone, whose rewrite brings the file back.
#[tokio::test]
async fn every_batch_of_a_gone_day_is_written_again() {
    let tmp = tempdir();
    let archiver = FilesystemAuditArchiver::new(tmp.path());
    let events = [make_event(2026, 5, 19)];
    for batch in ["a", "b"] {
        archiver.archive_batch(&bid(batch), &events).await.unwrap();
    }
    let gone = archiver.path_for_date(axess_clock::UtcDate::new(2026, 5, 19).unwrap());
    std::fs::remove_file(gone).unwrap();

    for batch in ["a", "b", "a"] {
        archiver.archive_batch(&bid(batch), &events).await.unwrap();
    }
    assert_eq!(lines(&archiver, 19), 2);
}

#[test]
fn batch_ids_follow_every_id_and_not_their_order() {
    let id = |ids: &[&str]| ArchiveBatchId::from_ids(ids.iter().copied());
    assert_eq!(id(&["1", "5", "9"]), id(&["9", "1", "5"]));
    assert_ne!(id(&["1", "5", "9"]), id(&["1", "6", "9"]), "a middle row");
    assert_ne!(id(&["1", "9"]), id(&["1", "5", "9"]));
    assert_ne!(
        id(&["ab", "c"]),
        id(&["a", "bc"]),
        "ids are not concatenated"
    );
    assert_eq!(id(&["1"]).as_str().len(), 64);
}

/// A source whose first `mark_archived` fails, as a database blip would.
struct FlakyMark {
    rows: Vec<(u64, AuthEvent)>,
    failures_left: Mutex<u32>,
}

impl AuditRetentionSource for FlakyMark {
    type EventId = u64;
    type Error = std::io::Error;

    async fn select_unarchived_before(
        &self,
        _: axess_clock::Timestamp,
        _: usize,
    ) -> Result<Vec<(u64, AuthEvent)>, Self::Error> {
        Ok(self.rows.clone())
    }
    async fn mark_archived(&self, _: &[u64], _: axess_clock::Timestamp) -> Result<(), Self::Error> {
        let mut left = self.failures_left.lock().unwrap();
        if *left > 0 {
            *left -= 1;
            return Err(std::io::Error::other("mark failed"));
        }
        Ok(())
    }
    async fn purge_hot_archived_before(
        &self,
        _: axess_clock::Timestamp,
    ) -> Result<u64, Self::Error> {
        Ok(0)
    }
}

#[tokio::test]
async fn a_tick_retried_after_a_failed_mark_archives_each_event_once() {
    let tmp = tempdir();
    let archiver = FilesystemAuditArchiver::new(tmp.path());
    let source = FlakyMark {
        rows: vec![
            (10, make_event(2026, 5, 19)),
            (11, make_event(2026, 5, 19)),
            (12, make_event(2026, 5, 19)),
        ],
        failures_left: Mutex::new(1),
    };
    let policy = AuditRetentionPolicy::default().with_archive_after(Duration::ZERO);
    let retention = AuditRetentionLoop::new(source, archiver.clone(), policy);

    assert!(retention.tick().await.is_err(), "the first mark fails");
    assert_eq!(lines(&archiver, 19), 3, "the batch was archived");
    let report = retention.tick().await.unwrap();
    assert_eq!(report.archived, 3);
    assert_eq!(lines(&archiver, 19), 3, "the retry did not duplicate it");
}
