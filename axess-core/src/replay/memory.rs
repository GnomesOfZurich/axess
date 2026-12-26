//! The replay store in one process.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axess_clock::Clock;
use axess_clock::Timestamp;
use axess_factors::jwt::verifier::{JtiReplayError, JtiReplayStore};
use sha2::{Digest, Sha256};

#[cfg(test)]
mod tests;

/// Live records a [`MemoryJtiReplayStore`] holds by default: two senders'
/// shares. A record is a 32-byte digest, a time and the digest of its
/// sender whatever the `jti`'s length, so the bound is a bound in bytes too.
pub const DEFAULT_MEMORY_JTI_CAPACITY: usize = DEFAULT_MEMORY_JTI_SENDER_CAPACITY * SENDER_SHARES;

/// Live records one sender may hold in a [`MemoryJtiReplayStore`] of the
/// default capacity: half of it. A verifier that sees one sender, such as a
/// JWT verifier of one issuer, has this much room in all.
pub const DEFAULT_MEMORY_JTI_SENDER_CAPACITY: usize = 262_144;

/// What a store's capacity is divided by for one sender's share, unless
/// [`MemoryJtiReplayStore::with_sender_capacity`] sets the share.
const SENDER_SHARES: usize = 2;

/// A [`JtiReplayStore`] in one process, for a single node, a test or a
/// development server.
///
/// It records what it is handed, so a `jti` is accepted once for as long as
/// its `ttl` runs on the store's clock. It protects the process it lives
/// in: of several nodes each keeps its own, and a token one node accepted is
/// accepted once more by every other, so a fleet uses a store every node
/// reaches (`ValkeyJtiReplayStore`).
///
/// A record is its sender and its `jti` together, kept as their SHA-256
/// digest: the sender chose the `jti`, and a record has one size whatever it
/// sent. The store holds at most [`DEFAULT_MEMORY_JTI_CAPACITY`] live
/// records ([`with_capacity`](Self::with_capacity) changes it), and of them
/// at most a share for one sender: half the capacity, or what
/// [`with_sender_capacity`](Self::with_sender_capacity) sets. The verifiers
/// of axess name the sender by the token's issuer, a DPoP proof's key, and a
/// device-key request proof's key (no tenant is named).
///
/// A share keeps apart only senders whose name the presenter cannot pick.
/// One issuer, or one registered device, that floods the store is refused
/// alone and every other still records. A verifier of one issuer records
/// every token as that one sender's, so its share is all the room it has.
/// A DPoP proof's key is the client's own, and it may sign each proof with
/// a new one: the share bounds what one key records, not what one client
/// does, so a client that changes keys can still fill the store, and
/// against it the capacity is the bound.
///
/// A record leaves at its expiry, in expiry order, so making room costs the
/// records that have expired and never a pass over the live ones. A sender
/// at its share is refused with [`JtiReplayError::SenderFull`], and a store
/// at its capacity with [`JtiReplayError::Backend`], a store that cannot
/// answer. Neither forgets a live record to make room: the cost of a flood
/// is availability for the length of the replay window, not a replay. Each such refusal is
/// counted ([`capacity_refusals`](Self::capacity_refusals)).
#[derive(Clone)]
pub struct MemoryJtiReplayStore {
    live: Arc<Mutex<Records>>,
    capacity: usize,
    sender_capacity: Option<usize>,
    refusals: Arc<AtomicU64>,
    clock: Arc<dyn Clock>,
}

/// SHA-256 of a record or of a sender.
type Digest32 = [u8; 32];

/// The live records, the same records ordered by expiry, and how many each
/// sender holds.
///
/// Every live record has exactly one entry in `by_expiry`: a record is
/// inserted only when absent, an expired one leaves before any insert, and
/// its entry in the order leaves with it.
#[derive(Default)]
struct Records {
    live: HashMap<Digest32, Held>,
    by_expiry: BinaryHeap<Reverse<(Timestamp, Digest32)>>,
    per_sender: HashMap<Digest32, usize>,
}

/// One live record: when it expires, and whose it is.
struct Held {
    until: Timestamp,
    sender: Digest32,
}

impl Records {
    /// Drop every record whose expiry is at or before `now`; how many were
    /// dropped. A record is live until its expiry and gone at it.
    fn sweep(&mut self, now: Timestamp) -> usize {
        let mut dropped = 0;
        while let Some(Reverse((until, _))) = self.by_expiry.peek() {
            if *until > now {
                break;
            }
            let Some(Reverse((until, record))) = self.by_expiry.pop() else {
                break;
            };
            dropped += 1;
            if self
                .live
                .get(&record)
                .is_some_and(|held| held.until == until)
                && let Some(held) = self.live.remove(&record)
            {
                self.release(&held.sender);
            }
        }
        dropped
    }

    /// One record of `sender` is gone.
    fn release(&mut self, sender: &Digest32) {
        if let Some(count) = self.per_sender.get_mut(sender) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.per_sender.remove(sender);
            }
        }
    }

    /// How many live records `sender` holds.
    fn held_by(&self, sender: &Digest32) -> usize {
        self.per_sender.get(sender).copied().unwrap_or(0)
    }

    /// How many records are live.
    fn len(&self) -> usize {
        self.live.len()
    }

    fn insert(&mut self, record: Digest32, sender: Digest32, until: Timestamp) {
        self.live.insert(record, Held { until, sender });
        self.by_expiry.push(Reverse((until, record)));
        *self.per_sender.entry(sender).or_insert(0) += 1;
    }
}

impl Default for MemoryJtiReplayStore {
    fn default() -> Self {
        Self {
            live: Arc::new(Mutex::new(Records::default())),
            capacity: DEFAULT_MEMORY_JTI_CAPACITY,
            sender_capacity: None,
            refusals: Arc::new(AtomicU64::new(0)),
            clock: Arc::new(axess_clock::SystemClock),
        }
    }
}

impl MemoryJtiReplayStore {
    /// An empty store on the system clock.
    pub fn new() -> Self {
        Self::default()
    }

    /// Use `clock` to decide when a record has expired. Give it the clock
    /// the verifier runs on.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Bound the number of live records. Size it above what legitimate
    /// clients present inside one replay window. Unless
    /// [`with_sender_capacity`](Self::with_sender_capacity) sets it, one
    /// sender's share is half of this, and at least one record.
    #[must_use]
    pub fn with_capacity(mut self, capacity: usize) -> Self {
        self.capacity = capacity;
        self
    }

    /// Bound the number of live records one sender may hold, at most the
    /// capacity. Size it above what one legitimate issuer or device presents
    /// inside one replay window, and below the capacity, so that one sender
    /// cannot fill the store for every other. A verifier of one issuer
    /// records all its tokens as one sender's, so for it this is the room
    /// it has.
    #[must_use]
    pub fn with_sender_capacity(mut self, sender_capacity: usize) -> Self {
        self.sender_capacity = Some(sender_capacity);
        self
    }

    /// How many records were refused because their sender held its share
    /// or the store was at its capacity, over this store and its clones.
    pub fn capacity_refusals(&self) -> u64 {
        self.refusals.load(Ordering::Relaxed)
    }

    /// The live records one sender may hold.
    fn sender_share(&self) -> usize {
        self.sender_capacity
            .unwrap_or_else(|| (self.capacity / SENDER_SHARES).max(1))
            .min(self.capacity)
    }

    /// `refusal`, for want of room, counted.
    fn no_room(&self, refusal: JtiReplayError) -> JtiReplayError {
        self.refusals.fetch_add(1, Ordering::Relaxed);
        refusal
    }
}

impl std::fmt::Debug for MemoryJtiReplayStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryJtiReplayStore")
            .field("capacity", &self.capacity)
            .field("sender_capacity", &self.sender_share())
            .finish_non_exhaustive()
    }
}

impl JtiReplayStore for MemoryJtiReplayStore {
    async fn check_and_record(
        &self,
        sender: &str,
        jti: &str,
        ttl: Duration,
    ) -> Result<(), JtiReplayError> {
        let now = self.clock.now();
        let expires_at = axess_clock::SignedDuration::try_from(ttl)
            .ok()
            .and_then(|ttl| now.checked_add(ttl))
            .ok_or_else(|| JtiReplayError::Backend("replay window does not fit a date".into()))?;
        // The record is the sender and the `jti` joined, as a store with one
        // key per record keys it.
        let record: Digest32 = Sha256::new()
            .chain_update(sender.as_bytes())
            .chain_update(jti.as_bytes())
            .finalize()
            .into();
        let from: Digest32 = Sha256::digest(sender.as_bytes()).into();
        let mut records = self
            .live
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        records.sweep(now);
        if records.live.contains_key(&record) {
            // The sender's `jti` is not echoed.
            return Err(JtiReplayError::already_used(
                "a jti this store already holds",
            ));
        }
        if records.held_by(&from) >= self.sender_share() {
            return Err(self.no_room(JtiReplayError::SenderFull));
        }
        if records.len() >= self.capacity {
            return Err(self.no_room(JtiReplayError::Backend(
                "the in-process replay store is at its capacity".to_owned(),
            )));
        }
        records.insert(record, from, expires_at);
        Ok(())
    }
}
