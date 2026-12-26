//! The root lock, cancellation, rollback order and directory durability.

use super::tests::{bid, make_event, tempdir};
use super::*;
use std::time::Duration;

fn day(day: u32) -> axess_clock::UtcDate {
    axess_clock::UtcDate::new(2026, 5, u8::try_from(day).unwrap()).unwrap()
}

fn line_count(path: &std::path::Path) -> usize {
    std::fs::read_to_string(path).map_or(0, |t| t.lines().count())
}

/// Two archivers on one root that are given the same batch at the same time
/// store it once: before the root lock their private mutexes did not meet,
/// so both passed the batch-id check.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_instances_on_one_root_store_a_batch_once() {
    for round in 0..100 {
        let tmp = tempdir();
        let a = FilesystemAuditArchiver::new(tmp.path());
        let b = FilesystemAuditArchiver::new(tmp.path());
        let events = vec![make_event(2026, 5, 19), make_event(2026, 5, 20)];
        let id = bid("shared");
        let (ra, rb) = tokio::join!(a.archive_batch(&id, &events), b.archive_batch(&id, &events));
        ra.unwrap();
        rb.unwrap();
        for d in [19, 20] {
            let path = a.path_for_date(day(d));
            assert_eq!(line_count(&path), 1, "round {round}, day {d}");
            assert_eq!(
                line_count(&batches_path(&path)),
                1,
                "round {round}, sidecar"
            );
        }
    }
}

/// A caller blocks while another holder has the root lock, and proceeds when
/// it is released.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn archiving_waits_for_the_root_lock() {
    let tmp = tempdir();
    let archiver = FilesystemAuditArchiver::new(tmp.path());
    std::fs::create_dir_all(tmp.path()).unwrap();
    let held = lock_root(tmp.path()).unwrap();

    let a = archiver.clone();
    let task =
        tokio::spawn(async move { a.archive_batch(&bid("w"), &[make_event(2026, 5, 19)]).await });
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(!task.is_finished(), "the write must wait for the lock");
    assert_eq!(line_count(&archiver.path_for_date(day(19))), 0);

    drop(held);
    task.await.unwrap().unwrap();
    assert_eq!(line_count(&archiver.path_for_date(day(19))), 1);
}

/// A call that is aborted mid-write does not free the root for its retry:
/// the blocking task still holds the lock, so the retry waits, sees the id
/// and writes nothing. A lock held by the async future would be freed by the
/// abort, and the retry would run beside the first call's writes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_aborted_call_does_not_let_its_retry_interleave() {
    let tmp = tempdir();
    let archiver = FilesystemAuditArchiver::new(tmp.path());
    let events = vec![make_event(2026, 5, 19), make_event(2026, 5, 19)];
    let id = bid("cancelled");

    // The first call stalls inside its blocking task, before its first write.
    let first = {
        let (a, events, id) = (archiver.clone(), events.clone(), id.clone());
        tokio::spawn(async move {
            a.archive_with_hook(
                &id,
                &events,
                Arc::new(|i| {
                    if i == 0 {
                        std::thread::sleep(Duration::from_millis(400));
                    }
                    Ok(())
                }),
            )
            .await
        })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    first.abort();
    let _ = first.await;

    // The retry must not slip in beside the stalled task.
    archiver.archive_batch(&id, &events).await.unwrap();
    // Let the detached task finish, in case anything is still writing.
    tokio::time::sleep(Duration::from_millis(500)).await;

    let path = archiver.path_for_date(day(19));
    assert_eq!(line_count(&path), 2, "two events, stored once");
    assert_eq!(line_count(&batches_path(&path)), 1);
}

/// The marker (batch-id) file that cannot be restored keeps the events too:
/// truncating them while the id may remain would make the retry skip lost
/// events.
#[test]
fn an_unrestorable_marker_leaves_the_events_in_place() {
    let tmp = tempdir();
    let d1 = tmp.path().join("a/audit-1.jsonl");
    let d2 = tmp.path().join("b/audit-2.jsonl");
    let m1 = tmp.path().join("a/audit-1.jsonl.batches");
    let m2 = tmp.path().join("b/audit-2.jsonl.batches");
    let data = vec![
        (d1.clone(), b"E1\n".to_vec()),
        (d2.clone(), b"E2\n".to_vec()),
    ];
    let markers = vec![
        (m1.clone(), b"id\n".to_vec()),
        (m2.clone(), b"id\n".to_vec()),
    ];

    let result = append_all_or_none(
        tmp.path(),
        &data,
        &markers,
        &mut Faults {
            // Indexes: d1 0, d2 1, m1 2, m2 3. The second marker's write
            // fails after the first marker holds the id.
            before_write: Box::new(|i| {
                if i == 3 {
                    Err(std::io::Error::other("write failed"))
                } else {
                    Ok(())
                }
            }),
            // The first marker cannot be restored.
            trace: Box::new(|_| {}),
            before_rollback: Box::new(|i| {
                if i == 2 {
                    Err(std::io::Error::other("rollback failed"))
                } else {
                    Ok(())
                }
            }),
        },
    );
    assert!(result.is_err());
    assert_eq!(
        std::fs::read(&m1).unwrap(),
        b"id\n",
        "the id is still there"
    );
    assert_eq!(std::fs::read(&d1).unwrap(), b"E1\n", "so are its events");
    assert_eq!(std::fs::read(&d2).unwrap(), b"E2\n");
}

/// The other half: when every marker is restored but an event file is not,
/// the events stay (a repeated batch, never a lost one) and the id is gone so
/// the retry writes again.
#[test]
fn an_unrestorable_event_file_leaves_a_retryable_batch() {
    let tmp = tempdir();
    let d1 = tmp.path().join("a/audit-1.jsonl");
    let m1 = tmp.path().join("a/audit-1.jsonl.batches");
    let data = vec![(d1.clone(), b"E1\n".to_vec())];
    let markers = vec![(m1.clone(), b"id\n".to_vec())];
    let result = append_all_or_none(
        tmp.path(),
        &data,
        &markers,
        &mut Faults {
            before_write: Box::new(|i| {
                if i == 1 {
                    Err(std::io::Error::other("marker write failed"))
                } else {
                    Ok(())
                }
            }),
            trace: Box::new(|_| {}),
            before_rollback: Box::new(|i| {
                if i == 0 {
                    Err(std::io::Error::other("rollback failed"))
                } else {
                    Ok(())
                }
            }),
        },
    );
    assert!(result.is_err());
    assert_eq!(std::fs::read(&m1).unwrap(), b"", "no id: the retry writes");
    assert_eq!(std::fs::read(&d1).unwrap(), b"E1\n");
}

/// Every directory the write created, the parent of the topmost, and the
/// directory of each file are synced.
#[test]
fn new_folders_and_the_root_they_hang_from_are_synced() {
    let root = std::path::PathBuf::from("/archive");
    let created = vec![
        root.join("2026"),
        root.join("2026/05"),
        root.join("2026/05/19"),
    ];
    let file = root.join("2026/05/19/audit-2026-05-19.jsonl");
    let dirs = dirs_to_sync(&root, &created, &[file.as_path()]);
    for want in [
        "/archive",
        "/archive/2026",
        "/archive/2026/05",
        "/archive/2026/05/19",
    ] {
        assert!(
            dirs.contains(std::path::Path::new(want)),
            "{want} not synced: {dirs:?}"
        );
    }
    assert_eq!(dirs.len(), 4);
}

/// `create_dir_all_tracked` reports exactly the directories it made.
#[test]
fn tracked_creation_names_only_what_it_created() {
    let tmp = tempdir();
    std::fs::create_dir_all(tmp.path().join("2026")).unwrap();
    let made = create_dir_all_tracked(&tmp.path().join("2026/05/19")).unwrap();
    assert_eq!(
        made,
        vec![tmp.path().join("2026/05"), tmp.path().join("2026/05/19")]
    );
    assert!(
        create_dir_all_tracked(&tmp.path().join("2026/05/19"))
            .unwrap()
            .is_empty()
    );
}

/// A real archive run syncs without error, including through new folders.
#[tokio::test]
async fn archiving_into_new_folders_succeeds_end_to_end() {
    let tmp = tempdir();
    let archiver = FilesystemAuditArchiver::new(tmp.path().join("fresh/root"));
    archiver
        .archive_batch(&bid("x"), &[make_event(2027, 1, 2)])
        .await
        .unwrap();
    assert!(archiver.root().join(".archive.lock").exists());
}

/// The marker check finds a marker in a large sidecar, and reads the file once.
#[test]
fn recorded_finds_an_id_in_a_large_sidecar_with_one_read() {
    let tmp = tempdir();
    let path = tmp.path().join("audit.jsonl.batches");
    let mut text = String::new();
    for i in 0..50_000 {
        text.push_str(&format!("{i:064} digest\n"));
    }
    std::fs::write(&path, text).unwrap();
    let mut cache = sidecar::SidecarCache::default();
    let marker = |n: u32| format!("{n:064} digest");
    assert!(cache.recorded(&path, &marker(3)).unwrap());
    assert!(cache.recorded(&path, &marker(49_999)).unwrap());
    assert!(!cache.recorded(&path, &marker(50_000)).unwrap());
    assert!(!cache.recorded(&tmp.path().join("missing"), "x y").unwrap());
    assert_eq!(cache.loads(), 1, "one read for four questions");
}

/// A cache whose day table is cleared between the check and the record of
/// one batch (a batch over two days, the second day's read at the cap) still
/// knows the sidecar's earlier lines afterwards: the record rebuilds the
/// entry from the file, not from the one marker it just wrote.
#[test]
fn a_marker_noted_after_a_cache_clear_keeps_the_sidecars_earlier_lines() {
    let tmp = tempdir();
    let first = tmp.path().join("audit-2026-05-19.jsonl.batches");
    let second = tmp.path().join("audit-2026-05-20.jsonl.batches");
    std::fs::write(&first, "old digest-old\n").unwrap();
    std::fs::write(&second, "other digest-other\n").unwrap();
    let mut cache = sidecar::SidecarCache::with_max_days(1);
    assert!(cache.recorded(&first, "old digest-old").unwrap());
    assert!(!cache.recorded(&first, "new digest-new").unwrap());
    // The second day's read is at the cap and clears the table.
    assert!(!cache.recorded(&second, "new digest-new").unwrap());
    // The batch is appended to both sidecars and recorded.
    for path in [&first, &second] {
        use std::io::Write as _;
        let mut f = std::fs::OpenOptions::new().append(true).open(path).unwrap();
        f.write_all(b"new digest-new\n").unwrap();
        cache.note_appended(path, "new digest-new");
    }
    assert!(
        cache.recorded(&first, "old digest-old").unwrap(),
        "the first day's earlier batch is forgotten, so it would be archived again"
    );
    assert!(cache.recorded(&first, "new digest-new").unwrap());
    assert!(cache.recorded(&second, "other digest-other").unwrap());
}

/// A call that created no folder and wrote no file syncs none. Taking the
/// root's lock asks this on every batch, a skipped repeat included.
#[test]
fn nothing_created_and_nothing_written_leaves_nothing_to_sync() {
    let dirs = dirs_to_sync(std::path::Path::new("/archive"), &[], &[]);
    assert!(dirs.is_empty(), "{dirs:?}");
}

/// Syncing a folder opens it: one that cannot be opened is an error, which
/// fails the batch and keeps its rows on the hot table, and is not taken for
/// a folder made durable.
#[cfg(unix)]
#[test]
fn a_folder_that_cannot_be_opened_is_not_reported_as_synced() {
    let tmp = tempdir();
    sync_dir(tmp.path()).expect("a folder that exists is synced");
    let missing = sync_dir(&tmp.path().join("missing")).expect_err("nothing was synced");
    assert_eq!(missing.kind(), std::io::ErrorKind::NotFound);
}

/// A new root given as a bare name hangs from the working directory, whose
/// path is not the empty one: no folder without a name is asked to sync.
#[test]
fn a_new_relative_root_asks_for_no_folder_without_a_name() {
    let root = std::path::Path::new("audit");
    let dirs = dirs_to_sync(root, &[root.to_path_buf()], &[]);
    assert!(dirs.iter().all(|d| !d.as_os_str().is_empty()), "{dirs:?}");
}
