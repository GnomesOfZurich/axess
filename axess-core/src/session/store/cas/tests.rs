//! The compare-and-swap driver against a row whose answers a test scripts.

use super::*;
use crate::session::id::{SessionId, SessionKey};
use std::sync::Mutex;

/// A row that answers reads with the revisions queued in `reads` and
/// conditional writes with the outcomes queued in `writes`, recording which
/// write steps ran.
struct Scripted {
    reads: Mutex<Vec<Option<u64>>>,
    writes: Mutex<Vec<CasWrite>>,
    ran: Mutex<Vec<&'static str>>,
}

impl Scripted {
    fn new(reads: Vec<Option<u64>>, writes: Vec<CasWrite>) -> Self {
        Self {
            reads: Mutex::new(reads),
            writes: Mutex::new(writes),
            ran: Mutex::new(Vec::new()),
        }
    }

    fn next_write(&self, step: &'static str) -> CasWrite {
        self.ran.lock().unwrap().push(step);
        self.writes.lock().unwrap().remove(0)
    }
}

impl CasRow for Scripted {
    type Seen = ();
    type Error = std::convert::Infallible;

    async fn read(&self, _: &SessionKey) -> Result<Option<(u64, ())>, Self::Error> {
        Ok(self.reads.lock().unwrap().remove(0).map(|r| (r, ())))
    }

    async fn delete_if(&self, _: &SessionKey, _: &()) -> Result<CasWrite, Self::Error> {
        Ok(self.next_write("delete"))
    }

    async fn replace_if(
        &self,
        _: &SessionKey,
        _: &(),
        _: &SessionData,
        _: Duration,
    ) -> Result<CasWrite, Self::Error> {
        Ok(self.next_write("replace"))
    }

    async fn move_if(
        &self,
        _: &SessionKey,
        _: &(),
        _: &SessionKey,
        _: &SessionData,
        _: Duration,
    ) -> Result<CasWrite, Self::Error> {
        Ok(self.next_write("move"))
    }
}

const TTL: Duration = Duration::from_secs(60);

fn id() -> SessionKey {
    SessionKey::of(&SessionId::new(&crate::testing::mock_random::MockRng::new(
        1,
    )))
}

async fn run(row: &Scripted, ttl: Duration) -> ConditionalUpdate {
    let Ok(outcome) = cas_by_revision(row, &id(), 4, &SessionData::default(), ttl).await;
    outcome
}

#[tokio::test]
async fn a_row_still_at_the_revision_is_replaced() {
    let row = Scripted::new(vec![Some(4)], vec![CasWrite::Done]);
    assert_eq!(run(&row, TTL).await, ConditionalUpdate::Written);
    assert_eq!(*row.ran.lock().unwrap(), ["replace"]);
}

#[tokio::test]
async fn a_row_at_another_revision_is_a_conflict_and_is_not_written() {
    let row = Scripted::new(vec![Some(5)], vec![]);
    assert_eq!(run(&row, TTL).await, ConditionalUpdate::Conflict);
    assert!(row.ran.lock().unwrap().is_empty());
}

#[tokio::test]
async fn no_row_is_gone() {
    let row = Scripted::new(vec![None], vec![]);
    assert_eq!(run(&row, TTL).await, ConditionalUpdate::Gone);
}

/// A re-seal changes the bytes and keeps the revision: the second read sees
/// the same revision and the write lands.
#[tokio::test]
async fn a_miss_under_the_same_revision_is_read_again_and_written() {
    let row = Scripted::new(
        vec![Some(4), Some(4)],
        vec![CasWrite::Missed, CasWrite::Done],
    );
    assert_eq!(run(&row, TTL).await, ConditionalUpdate::Written);
}

/// A writer moves the revision: the second read answers a conflict.
#[tokio::test]
async fn a_miss_that_a_writer_caused_is_a_conflict() {
    let row = Scripted::new(vec![Some(4), Some(5)], vec![CasWrite::Missed]);
    assert_eq!(run(&row, TTL).await, ConditionalUpdate::Conflict);
}

#[tokio::test]
async fn two_misses_are_a_conflict() {
    let row = Scripted::new(
        vec![Some(4), Some(4)],
        vec![CasWrite::Missed, CasWrite::Missed],
    );
    assert_eq!(run(&row, TTL).await, ConditionalUpdate::Conflict);
    assert_eq!(row.ran.lock().unwrap().len(), CAS_ATTEMPTS);
}

#[tokio::test]
async fn a_row_gone_under_the_write_is_gone() {
    let row = Scripted::new(vec![Some(4)], vec![CasWrite::Gone]);
    assert_eq!(run(&row, TTL).await, ConditionalUpdate::Gone);
}

/// A zero TTL stores nothing: the matched row is removed, never replaced,
/// and the session is reported gone.
#[tokio::test]
async fn a_zero_ttl_removes_the_matched_row_and_reports_it_gone() {
    let row = Scripted::new(vec![Some(4)], vec![CasWrite::Done]);
    assert_eq!(run(&row, Duration::ZERO).await, ConditionalUpdate::Gone);
    assert_eq!(*row.ran.lock().unwrap(), ["delete"]);
}

/// The memory store, whose conditional removal always comes too late, as if
/// another request had ended the session first. A rotation that removes the
/// row it is to replace is therefore told the session is gone.
#[derive(Clone)]
struct RemovesNothing(crate::session::store::MemorySessionStore);

impl SessionStore for RemovesNothing {
    type Error = std::convert::Infallible;

    fn is_unreadable_row(never: &Self::Error) -> bool {
        match *never {}
    }

    async fn load(&self, key: &SessionKey) -> Result<Option<SessionData>, Self::Error> {
        self.0.load(key).await
    }

    async fn save(
        &self,
        key: &SessionKey,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<(), Self::Error> {
        self.0.save(key, data, ttl).await
    }

    async fn delete(&self, key: &SessionKey) -> Result<(), Self::Error> {
        self.0.delete(key).await
    }

    async fn update(
        &self,
        key: &SessionKey,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<bool, Self::Error> {
        self.0.update(key, data, ttl).await
    }

    async fn update_if_revision(
        &self,
        key: &SessionKey,
        expected_revision: u64,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<ConditionalUpdate, Self::Error> {
        cas_by_revision(self, key, expected_revision, data, ttl).await
    }

    async fn cycle(
        &self,
        old: &SessionKey,
        new: &SessionKey,
        data: &SessionData,
        ttl: Duration,
        require_old: bool,
    ) -> Result<CycleOutcome, Self::Error> {
        self.0.cycle(old, new, data, ttl, require_old).await
    }

    async fn prune_expired(&self) -> Result<u64, Self::Error> {
        self.0.prune_expired().await
    }

    async fn find_sessions_for_user(
        &self,
        user_id: &crate::authn::ids::UserId,
        limit: usize,
    ) -> Result<Vec<(SessionKey, SessionData)>, Self::Error> {
        self.0.find_sessions_for_user(user_id, limit).await
    }
}

impl CasRow for RemovesNothing {
    type Seen = u64;
    type Error = std::convert::Infallible;

    async fn read(&self, key: &SessionKey) -> Result<Option<(u64, u64)>, Self::Error> {
        CasRow::read(&self.0, key).await
    }

    async fn delete_if(&self, _: &SessionKey, _: &u64) -> Result<CasWrite, Self::Error> {
        Ok(CasWrite::Gone)
    }

    async fn replace_if(
        &self,
        key: &SessionKey,
        seen: &u64,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<CasWrite, Self::Error> {
        CasRow::replace_if(&self.0, key, seen, data, ttl).await
    }

    async fn move_if(
        &self,
        _: &SessionKey,
        _: &u64,
        _: &SessionKey,
        _: &SessionData,
        _: Duration,
    ) -> Result<CasWrite, Self::Error> {
        Ok(CasWrite::Gone)
    }
}

/// A rotation to the key the row is under already replaces it in place: the
/// row is never removed first, so no other request finds the session missing
/// in between.
#[tokio::test]
async fn a_rotation_to_the_same_key_replaces_the_row_in_place() {
    let store = RemovesNothing(crate::session::store::MemorySessionStore::new());
    let key = id();
    let row = |revision| SessionData {
        revision,
        ..SessionData::default()
    };
    store.save(&key, &row(1), TTL).await.unwrap();

    assert_eq!(
        cycle_by_revision(&store, &key, &key, &row(2), TTL, true, 1)
            .await
            .unwrap(),
        CycleOutcome::Rotated
    );
    let stored = store.load(&key).await.unwrap().expect("the row is there");
    assert_eq!(stored.revision, 2);
}
