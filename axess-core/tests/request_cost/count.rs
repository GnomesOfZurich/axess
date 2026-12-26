//! What a request costs, counted: the blocks and bytes the thread that
//! serves it asks the allocator for, and the calls made to the session store
//! and the session registry.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axess_core::authn::ids::UserId;
use axess_core::session::store::{
    Admission, ConditionalUpdate, CutOff, CycleOutcome, MoveOutcome, RegisterOutcome,
    SessionRegistry, SessionStore, StandOutcome,
};
use axess_core::session::{SessionData, SessionKey};
use tokio::runtime::Runtime;

thread_local! {
    static BLOCKS: Cell<u64> = const { Cell::new(0) };
    static BYTES: Cell<u64> = const { Cell::new(0) };
}

struct Counting;

fn count(size: usize) {
    BLOCKS.with(|blocks| blocks.set(blocks.get() + 1));
    BYTES.with(|bytes| bytes.set(bytes.get() + size as u64));
}

// SAFETY: every call is passed to the system allocator as it came; the
// counters are thread-locals that need neither an allocation nor a
// destructor.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(layout.size());
        // SAFETY: the caller's layout is passed on as it came.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        count(layout.size());
        // SAFETY: the caller's layout is passed on as it came.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        count(size);
        // SAFETY: the caller's block, layout and size are passed on as they
        // came.
        unsafe { System.realloc(ptr, layout, size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the block came from this allocator, so from the system's,
        // with this layout.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// How often a scenario runs while it is counted. Each run is counted by
/// itself and the count is the median of them, so that what a process does
/// once, in whichever run it falls, is not taken for the cost of a request.
pub const RUNS: u64 = 16;

/// What one run of a scenario asks the allocator for on its own thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cost {
    pub blocks: u64,
    pub bytes: u64,
}

impl Cost {
    /// The cost is at most `blocks` blocks and `bytes` bytes. `name` says
    /// what was counted; the counts are printed for a run with
    /// `--nocapture`.
    pub fn at_most(self, name: &str, blocks: u64, bytes: u64) {
        println!(
            "{name}: {} blocks, {} bytes (at most {blocks} and {bytes})",
            self.blocks, self.bytes
        );
        assert!(
            self.blocks <= blocks && self.bytes <= bytes,
            "{name} costs {} blocks and {} bytes, more than the {blocks} and {bytes} it is held \
             to: take the added cost out, or raise the bound and say in the change what the \
             request gets for it",
            self.blocks,
            self.bytes
        );
    }
}

/// The part of a run that is counted, in a frame of its own: an instruction
/// counter told to count inside this function alone (`--toggle-collect`)
/// reads the same runs the allocator does.
#[inline(never)]
fn counted_section<T>(work: impl FnOnce() -> T) -> T {
    std::hint::black_box(work())
}

/// Run `prepared`, one future per run, and answer what one of them costs.
/// The futures are made before the counting starts, so that making the
/// request is not part of its cost.
pub fn cost_of<F: Future>(runtime: &Runtime, prepared: Vec<F>) -> Cost {
    assert_eq!(prepared.len() as u64, RUNS, "one future per run");
    let mut blocks = [0; RUNS as usize];
    let mut bytes = [0; RUNS as usize];
    counted_section(|| {
        runtime.block_on(async {
            for ((run, blocks), bytes) in prepared.into_iter().zip(&mut blocks).zip(&mut bytes) {
                let before = (BLOCKS.get(), BYTES.get());
                std::hint::black_box(run.await);
                *blocks = BLOCKS.get() - before.0;
                *bytes = BYTES.get() - before.1;
            }
        });
    });
    Cost {
        blocks: median(blocks),
        bytes: median(bytes),
    }
}

/// The upper of the two middle counts.
fn median(mut counts: [u64; RUNS as usize]) -> u64 {
    counts.sort_unstable();
    counts[counts.len() / 2]
}

/// How often each kind of call reached a store or a registry.
#[derive(Clone, Default)]
pub struct Calls {
    reads: Arc<AtomicUsize>,
    writes: Arc<AtomicUsize>,
}

impl Calls {
    fn read(&self) {
        self.reads.fetch_add(1, Ordering::Relaxed);
    }

    fn write(&self) {
        self.writes.fetch_add(1, Ordering::Relaxed);
    }

    /// The reads and the writes since the last call of this function.
    pub fn take(&self) -> (usize, usize) {
        (
            self.reads.swap(0, Ordering::Relaxed),
            self.writes.swap(0, Ordering::Relaxed),
        )
    }
}

/// A session store or registry that counts the calls it passes on.
#[derive(Clone)]
pub struct Counted<S> {
    inner: S,
    calls: Calls,
}

impl<S> Counted<S> {
    pub fn new(inner: S) -> (Self, Calls) {
        let calls = Calls::default();
        let counted = Self {
            inner,
            calls: calls.clone(),
        };
        (counted, calls)
    }
}

impl<S: SessionStore> SessionStore for Counted<S> {
    type Error = S::Error;

    fn is_unreadable_row(error: &Self::Error) -> bool {
        S::is_unreadable_row(error)
    }

    fn max_row_bytes(&self) -> Option<usize> {
        self.inner.max_row_bytes()
    }

    async fn load(&self, key: &SessionKey) -> Result<Option<SessionData>, S::Error> {
        self.calls.read();
        self.inner.load(key).await
    }

    async fn save(
        &self,
        key: &SessionKey,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<(), S::Error> {
        self.calls.write();
        self.inner.save(key, data, ttl).await
    }

    async fn delete(&self, key: &SessionKey) -> Result<(), S::Error> {
        self.calls.write();
        self.inner.delete(key).await
    }

    async fn update(
        &self,
        key: &SessionKey,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<bool, S::Error> {
        self.calls.write();
        self.inner.update(key, data, ttl).await
    }

    async fn update_if_revision(
        &self,
        key: &SessionKey,
        expected_revision: u64,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<ConditionalUpdate, S::Error> {
        self.calls.write();
        self.inner
            .update_if_revision(key, expected_revision, data, ttl)
            .await
    }

    async fn cycle(
        &self,
        old: &SessionKey,
        new: &SessionKey,
        data: &SessionData,
        ttl: Duration,
        require_old: bool,
    ) -> Result<CycleOutcome, S::Error> {
        self.calls.write();
        self.inner.cycle(old, new, data, ttl, require_old).await
    }

    async fn cycle_if_revision(
        &self,
        old: &SessionKey,
        new: &SessionKey,
        data: &SessionData,
        ttl: Duration,
        require_old: bool,
        expected_revision: u64,
    ) -> Result<CycleOutcome, S::Error> {
        self.calls.write();
        self.inner
            .cycle_if_revision(old, new, data, ttl, require_old, expected_revision)
            .await
    }

    async fn prune_expired(&self) -> Result<u64, S::Error> {
        self.calls.write();
        self.inner.prune_expired().await
    }

    async fn find_sessions_for_user(
        &self,
        user_id: &UserId,
        limit: usize,
    ) -> Result<Vec<(SessionKey, SessionData)>, S::Error> {
        self.calls.read();
        self.inner.find_sessions_for_user(user_id, limit).await
    }
}

impl<S: SessionRegistry> SessionRegistry for Counted<S> {
    type Error = S::Error;

    async fn register(
        &self,
        user_id: &UserId,
        session: &SessionKey,
        admission: Admission,
    ) -> Result<RegisterOutcome, S::Error> {
        self.calls.write();
        self.inner.register(user_id, session, admission).await
    }

    async fn register_pending(
        &self,
        user_id: &UserId,
        session: &SessionKey,
        admission: Admission,
    ) -> Result<RegisterOutcome, S::Error> {
        self.calls.write();
        self.inner
            .register_pending(user_id, session, admission)
            .await
    }

    async fn stand(
        &self,
        user_id: &UserId,
        session: &SessionKey,
    ) -> Result<StandOutcome, S::Error> {
        self.calls.write();
        self.inner.stand(user_id, session).await
    }

    async fn is_valid(&self, user_id: &UserId, session: &SessionKey) -> Result<bool, S::Error> {
        self.calls.read();
        self.inner.is_valid(user_id, session).await
    }

    async fn invalidate_user(&self, user_id: &UserId) -> Result<(), S::Error> {
        self.calls.write();
        self.inner.invalidate_user(user_id).await
    }

    async fn invalidate_session(
        &self,
        user_id: &UserId,
        session: &SessionKey,
    ) -> Result<Option<SessionKey>, S::Error> {
        self.calls.write();
        self.inner.invalidate_session(user_id, session).await
    }

    async fn invalidate_other_sessions(
        &self,
        user_id: &UserId,
        keep: &SessionKey,
    ) -> Result<CutOff, S::Error> {
        self.calls.write();
        self.inner.invalidate_other_sessions(user_id, keep).await
    }

    async fn move_session(
        &self,
        user_id: &UserId,
        old: &SessionKey,
        new: &SessionKey,
    ) -> Result<MoveOutcome, S::Error> {
        self.calls.write();
        self.inner.move_session(user_id, old, new).await
    }

    async fn current_key(
        &self,
        user_id: &UserId,
        session: &SessionKey,
    ) -> Result<Option<SessionKey>, S::Error> {
        self.calls.read();
        self.inner.current_key(user_id, session).await
    }

    async fn active_sessions(&self, user_id: &UserId) -> Result<Vec<SessionKey>, S::Error> {
        self.calls.read();
        self.inner.active_sessions(user_id).await
    }

    async fn watch_revocation(&self, user_id: &UserId, session: &SessionKey) {
        self.inner.watch_revocation(user_id, session).await;
    }
}
