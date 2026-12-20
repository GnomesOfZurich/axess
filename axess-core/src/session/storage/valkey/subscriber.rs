//! One subscriber connection shared by every revocation watcher of a
//! [`ValkeySessionRegistry`](super::ValkeySessionRegistry).
//!
//! The connection is opened by the first watcher, subscribes once to the
//! pattern of every revocation channel under the registry's prefix, and is
//! closed when the last watcher is gone. A single dispatcher task owns the
//! connection's message receiver and routes each message to the watchers of
//! that message's channel only: every watcher registers one wake-up slot
//! under its user channel and its session channel, so N watchers cost one
//! connection and one receiver, and a revocation for somebody else wakes
//! none of them.
//!
//! A burst larger than the receiver's buffer drops messages, and a dropped
//! message may have been a watcher's. The dispatcher then flags every watcher
//! for a recheck; each one asks the registry after its own delay (the
//! registry draws it from its injected random source), so the checks do not
//! land on the server in one instant.
//!
//! A connection that has died is not reused. Losing a connection, whether the
//! dispatcher saw it close or a join found it dead, tells every waiting
//! watcher at once and records that publications may have been missed. The
//! next join that subscribes a new connection flags the waiting watchers for
//! a recheck and clears the record, so a loss is never forgotten between the
//! dispatcher noticing it and a successful reconnect.
//!
//! The connection carries a name on the server: `axess-revocations:` and the
//! registry's prefix (`connection_name`). It is set before the connection
//! subscribes and again after the client reconnects by itself, so an
//! operator reading `CLIENT LIST` sees which registry each pub/sub
//! connection belongs to.

use fred::prelude::*;
use fred::types::{ClusterHash, CustomCommand, Message};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

/// Quit `client` on the current runtime, if there is one. Used from `Drop`,
/// where nothing can be awaited; with no runtime the client's tasks are gone
/// with it.
fn quit_in_background(client: Client) {
    if let Ok(runtime) = tokio::runtime::Handle::try_current() {
        runtime.spawn(async move {
            let _ = client.quit().await;
        });
    }
}

/// A client that is quit when this guard drops, unless it is taken out first.
/// Covers a watcher aborted while the connection is still being set up.
struct QuitOnDrop(Option<Client>);

impl Drop for QuitOnDrop {
    fn drop(&mut self) {
        if let Some(client) = self.0.take() {
            quit_in_background(client);
        }
    }
}

/// What the dispatcher tells one watcher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Event {
    /// A revocation for one of the watcher's channels arrived.
    Revoked,
    /// Messages were dropped, so the registry has to be asked.
    Recheck,
    /// The connection ended; the watcher keeps waiting for a replacement.
    Closed,
}

/// One watcher's wake-up slot: the dispatcher sets a flag and notifies, the
/// watcher reads the flag. `Notify` keeps one permit, so a notification sent
/// before the watcher waits is not lost.
#[derive(Default)]
pub(super) struct Slot {
    notify: Notify,
    revoked: AtomicBool,
    recheck: AtomicBool,
    closed: AtomicBool,
    /// Times the dispatcher woke this slot (tests only).
    #[cfg(test)]
    pub(super) wakeups: std::sync::atomic::AtomicUsize,
}

impl Slot {
    fn wake(&self, flag: &AtomicBool) {
        flag.store(true, Ordering::SeqCst);
        #[cfg(test)]
        self.wakeups.fetch_add(1, Ordering::SeqCst);
        self.notify.notify_one();
    }

    /// Wait for the next event for this watcher.
    pub(super) async fn next(&self) -> Event {
        loop {
            if self.revoked.swap(false, Ordering::SeqCst) {
                return Event::Revoked;
            }
            // A loss is reported before the recheck that follows it, so a
            // watcher that was flagged for both ends up waiting on the
            // replacement, not polling beside it.
            if self.closed.swap(false, Ordering::SeqCst) {
                return Event::Closed;
            }
            if self.recheck.swap(false, Ordering::SeqCst) {
                return Event::Recheck;
            }
            self.notify.notified().await;
        }
    }
}

struct Connection {
    client: Client,
    dispatcher: JoinHandle<()>,
    /// Resubscribes after the client reconnects by itself.
    reconnector: JoinHandle<()>,
    /// Which connection this is, so a joiner that saw one fail can tell a
    /// replacement made meanwhile from the one it probed.
    generation: u64,
}

/// How long opening and subscribing a connection may each take.
const SETUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// The digits a byte of the prefix is written with after `%`.
const HEX: &[u8; 16] = b"0123456789ABCDEF";

/// What a registry's subscriber connection is called on the server, the
/// name `CLIENT LIST` shows for it: `axess-revocations:` and the registry's
/// key prefix. A client name holds printable ASCII with no space, so every
/// other byte of the prefix, and `%` itself, is written as `%` and two hex
/// digits: two prefixes never share a name.
pub(super) fn connection_name(prefix: &str) -> String {
    let mut name = String::from("axess-revocations:");
    for byte in prefix.bytes() {
        if byte.is_ascii_graphic() && byte != b'%' {
            name.push(char::from(byte));
        } else {
            name.push('%');
            name.push(char::from(HEX[usize::from(byte >> 4)]));
            name.push(char::from(HEX[usize::from(byte & 0x0F)]));
        }
    }
    name
}

/// Give the pub/sub connection of `client` its `name`. Sent before the
/// connection subscribes, since a subscribed connection takes no other
/// command. On a cluster the command goes where fred sends this client's
/// pub/sub commands: to the owner of the slot of the client's id.
///
/// The name is a label and nothing reads it back. A server that refuses the
/// command (an ACL without `CLIENT SETNAME`), or does not answer within
/// [`SETUP_TIMEOUT`], leaves the connection unnamed and the watchers served.
async fn name_connection(client: &Client, name: &str) {
    let slot = fred::util::redis_keyslot(client.id().as_bytes());
    let command = CustomCommand::new_static("CLIENT", ClusterHash::Custom(slot), false);
    let named: Result<Result<(), Error>, _> =
        tokio::time::timeout(SETUP_TIMEOUT, client.custom(command, vec!["SETNAME", name])).await;
    if !matches!(named, Ok(Ok(()))) {
        tracing::debug!("the revocation subscriber connection could not be named");
    }
}

/// Spacing of reconnection attempts after failures: it doubles from the
/// first interval up to the last.
const BACKOFF_FIRST_SECS: u64 = 1;
const BACKOFF_MAX_SECS: u64 = 30;

/// Failure backoff, measured on the monotonic clock: the spacing is an
/// amount of time to wait, and the wall clock (the registry's injected
/// clock) can be stepped or frozen without the next attempt ever being due.
#[derive(Default, Debug, Clone, Copy)]
struct Backoff {
    failures: u32,
    retry_at: Option<tokio::time::Instant>,
}

impl Backoff {
    /// Record a failed attempt now and set the earliest next attempt.
    fn failed(&mut self) {
        self.failures = self.failures.saturating_add(1);
        let shift = self.failures.saturating_sub(1).min(16);
        let secs = (BACKOFF_FIRST_SECS << shift).min(BACKOFF_MAX_SECS);
        self.retry_at = Some(tokio::time::Instant::now() + std::time::Duration::from_secs(secs));
    }

    /// Whether an attempt may be made now.
    fn ready(&self) -> bool {
        self.retry_at
            .is_none_or(|until| tokio::time::Instant::now() >= until)
    }
}

/// How long a subscriber connection gets to answer a `PING` before it is
/// taken for dead.
const PING_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

/// True when `client` answers a `PING`. A killed or half-open connection can
/// keep reporting a connected state while it answers nothing, so the
/// state flag alone is not evidence of a live connection.
async fn answers_ping(client: &Client) -> bool {
    client.is_connected()
        && matches!(
            tokio::time::timeout(PING_TIMEOUT, client.ping::<Value>(None)).await,
            Ok(Ok(_))
        )
}

impl Connection {
    fn shut_down(self) {
        self.dispatcher.abort();
        self.reconnector.abort();
        quit_in_background(self.client);
    }
}

#[derive(Default)]
struct State {
    /// Watchers currently holding a [`Hold`], including one still
    /// connecting.
    watchers: usize,
    /// The shared connection, once it is subscribed.
    connection: Option<Connection>,
    /// Every watcher's slot, under the user and session channel it watches.
    routes: HashMap<String, Vec<Arc<Slot>>>,
    /// Publications may have been missed since the last connection ended:
    /// set when a connection is lost, cleared when a new one is subscribed
    /// and the waiting watchers have been flagged for a recheck.
    lost: bool,
    /// Generation of the current connection.
    generation: u64,
    /// Holds off reconnection after failures.
    backoff: Backoff,
}

/// The shared subscriber of one registry and its clones.
pub(super) struct SharedSubscriber {
    state: Mutex<State>,
    /// Serialises connection setup so concurrent first watchers open one
    /// connection.
    connecting: tokio::sync::Mutex<()>,
}

/// A watcher's hold on the shared connection, and its wake-up slot. Dropping
/// it, including when the watching future is aborted, removes its slot from
/// the routes and releases the hold; the last one out shuts the connection
/// down.
pub(super) struct Hold {
    shared: Arc<SharedSubscriber>,
    /// The watcher's wake-up slot.
    pub(super) slot: Arc<Slot>,
    channels: [String; 2],
}

impl Drop for Hold {
    fn drop(&mut self) {
        let last = {
            let mut state = self
                .shared
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for channel in &self.channels {
                if let Some(slots) = state.routes.get_mut(channel) {
                    slots.retain(|s| !Arc::ptr_eq(s, &self.slot));
                    if slots.is_empty() {
                        state.routes.remove(channel);
                    }
                }
            }
            state.watchers = state.watchers.saturating_sub(1);
            if state.watchers == 0 {
                state.connection.take()
            } else {
                None
            }
        };
        if let Some(connection) = last {
            connection.shut_down();
        }
    }
}

/// Escape the glob metacharacters of a channel-pattern fragment.
fn escape_glob(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if matches!(c, '*' | '?' | '[' | ']' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

impl SharedSubscriber {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State::default()),
            connecting: tokio::sync::Mutex::new(()),
        })
    }

    /// Number of watchers holding the connection.
    #[cfg(test)]
    pub(super) fn watcher_count(&self) -> usize {
        self.lock().watchers
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Add a watcher for `channels` and return its hold, without touching
    /// the connection. The hold exists before anything is awaited, so an
    /// abort during setup releases it.
    fn register(self: &Arc<Self>, channels: [String; 2]) -> Hold {
        let slot = Arc::new(Slot::default());
        let mut state = self.lock();
        state.watchers += 1;
        for channel in &channels {
            state
                .routes
                .entry(channel.clone())
                .or_default()
                .push(slot.clone());
        }
        Hold {
            shared: self.clone(),
            slot,
            channels,
        }
    }

    /// Wake the watchers of `channel` with a revocation.
    fn dispatch_message(&self, channel: &str) {
        let slots = self.lock().routes.get(channel).cloned().unwrap_or_default();
        for slot in slots {
            slot.wake(&slot.revoked);
        }
    }

    /// Every watcher, once: a slot sits under two channels.
    fn all_slots(&self) -> Vec<Arc<Slot>> {
        each_slot_once(&self.lock())
    }

    /// Messages were dropped: every watcher asks the registry.
    fn dispatch_lag(&self) {
        for slot in self.all_slots() {
            slot.wake(&slot.recheck);
        }
    }

    /// The connection of `generation` was lost, unless a newer one has been
    /// subscribed since: then nothing is done and the answer is `false`, for
    /// a dispatcher or reconnector of an older connection that reports late
    /// must leave the newer connection and its watchers alone. Otherwise the
    /// loss is recorded and every watcher is told, and the answer is `true`.
    ///
    /// The check, the record and the wake are one hold of the lock: a join
    /// that installs a newer connection lands before them, and is seen, or
    /// after them, and finishes its reconnect over the loss recorded here.
    fn lose_if_current(&self, generation: u64) -> bool {
        let mut state = self.lock();
        if state.generation > generation {
            return false;
        }
        state.lost = true;
        for slot in each_slot_once(&state) {
            slot.wake(&slot.closed);
        }
        true
    }

    /// The connection of `generation` ended: tell every watcher, and forget
    /// the connection so the next watcher opens a new one. A call from a
    /// connection that has been replaced since does nothing: the connection
    /// now held is alive, and its watchers have not lost anything.
    ///
    /// The check, the removal, the record of the loss and the wake are one
    /// hold of the lock, as in [`lose_if_current`](Self::lose_if_current).
    fn dispatch_closed(&self, generation: u64) {
        let dead = {
            let mut state = self.lock();
            if state.generation > generation {
                return;
            }
            let dead = state.connection.take();
            state.lost = true;
            for slot in each_slot_once(&state) {
                slot.wake(&slot.closed);
            }
            dead
        };
        if let Some(connection) = dead {
            connection.dispatcher.abort();
            connection.reconnector.abort();
            quit_in_background(connection.client);
        }
    }

    /// Join the shared connection, opening and subscribing it first if no
    /// watcher has or if the one that exists no longer answers. `base`
    /// is the registry's client, cloned for the new connection; `prefix` is
    /// the registry prefix whose `revoked-session:` and `revoked-user:`
    /// channels are subscribed; `channels` are this watcher's user and
    /// session channels.
    ///
    /// The health probe of an existing connection runs outside the setup
    /// mutex, so joins onto a healthy connection do not queue behind each
    /// other. `None` when the connection cannot be opened or subscribed (each
    /// step is bounded by [`SETUP_TIMEOUT`], and a failure holds off the next
    /// attempt for a growing interval); the waiting watchers have then been
    /// told the connection is gone, and the caller falls back to polling the
    /// registry.
    pub(super) async fn join(
        self: &Arc<Self>,
        base: &Client,
        prefix: &str,
        channels: [String; 2],
    ) -> Option<Hold> {
        let hold = self.register(channels);

        // The existing connection is reused only if its dispatcher still runs
        // and the connection answers.
        let existing = self.current_connection();
        if let Some((client, _)) = &existing
            && answers_ping(client).await
        {
            return Some(hold);
        }

        let connecting = self.connecting.lock().await;
        // Another joiner may have replaced the connection while this one was
        // probing or waiting; trust a connection that is not the one that
        // failed the probe.
        if let Some((_, generation)) = self.current_connection()
            && existing
                .as_ref()
                .is_none_or(|(_, seen)| *seen != generation)
        {
            return Some(hold);
        }
        if !self.lock().backoff.ready() {
            return None;
        }

        let replaced = self.lock().connection.take();
        if let Some(dead) = replaced {
            dead.shut_down();
            self.connection_lost();
        }

        // Setup is serialised by `connecting`, so no other join takes this
        // number meanwhile.
        let generation = self.lock().generation + 1;
        let joined = match self.open(base, prefix, generation).await {
            Some(connection) => {
                {
                    let mut state = self.lock();
                    state.generation = generation;
                    state.backoff = Backoff::default();
                    state.connection = Some(connection);
                }
                self.finish_reconnect();
                Some(hold)
            }
            None => {
                self.lock().backoff.failed();
                // Whatever was published while there is no connection is
                // missed, so the next successful connection rechecks.
                self.connection_lost();
                None
            }
        };
        // Setup ends once the new connection is in place and the waiting
        // watchers are told, or the failure is recorded.
        drop(connecting);
        joined
    }

    /// The live connection's client and generation, if its dispatcher runs.
    fn current_connection(&self) -> Option<(Client, u64)> {
        self.lock()
            .connection
            .as_ref()
            .filter(|c| !c.dispatcher.is_finished())
            .map(|c| (c.client.clone(), c.generation))
    }

    /// Open a subscriber connection and subscribe it, each step bounded.
    async fn open(
        self: &Arc<Self>,
        base: &Client,
        prefix: &str,
        generation: u64,
    ) -> Option<Connection> {
        let subscriber = base.clone_new();
        let mut pending = QuitOnDrop(Some(subscriber.clone()));
        tokio::time::timeout(SETUP_TIMEOUT, subscriber.init())
            .await
            .ok()?
            .ok()?;
        let name = connection_name(prefix);
        name_connection(&subscriber, &name).await;
        let messages = subscriber.message_rx();
        let reconnects = subscriber.reconnect_rx();
        let escaped = escape_glob(prefix);
        let patterns = vec![
            format!("{escaped}:revoked-session:*"),
            format!("{escaped}:revoked-user:*"),
        ];
        tokio::time::timeout(SETUP_TIMEOUT, subscriber.psubscribe(patterns.clone()))
            .await
            .ok()?
            .ok()?;
        let dispatcher = tokio::spawn(dispatch(messages, Arc::downgrade(self), generation));
        let reconnector = tokio::spawn(resubscribe_on_reconnect(
            reconnects,
            subscriber.clone(),
            name,
            patterns,
            Arc::downgrade(self),
            generation,
        ));
        pending.0 = None;
        Some(Connection {
            client: subscriber,
            dispatcher,
            reconnector,
            generation,
        })
    }

    /// A connection existed and is gone, or could not be replaced: remember
    /// that publications were missed, and tell every watcher now so none
    /// stays blocked on a connection that will not come back.
    fn connection_lost(&self) {
        self.lock().lost = true;
        for slot in self.all_slots() {
            slot.wake(&slot.closed);
        }
    }

    /// A connection is subscribed again. If publications were missed while
    /// there was none, every waiting watcher is flagged for a recheck, once.
    fn finish_reconnect(&self) {
        let lost = std::mem::take(&mut self.lock().lost);
        if lost {
            self.dispatch_lag();
        }
    }
}

/// Every slot under `state`'s routes, once: a slot sits under two channels.
fn each_slot_once(state: &State) -> Vec<Arc<Slot>> {
    let mut slots: Vec<Arc<Slot>> = Vec::new();
    for slot in state.routes.values().flatten() {
        if !slots.iter().any(|s| Arc::ptr_eq(s, slot)) {
            slots.push(slot.clone());
        }
    }
    slots
}

/// Route the messages of the connection of `generation` until it ends or the
/// subscriber is gone.
async fn dispatch(
    mut messages: tokio::sync::broadcast::Receiver<Message>,
    shared: Weak<SharedSubscriber>,
    generation: u64,
) {
    use tokio::sync::broadcast::error::RecvError;
    loop {
        let received = messages.recv().await;
        let Some(shared) = shared.upgrade() else {
            return;
        };
        match received {
            Ok(message) => shared.dispatch_message(&message.channel),
            Err(RecvError::Lagged(_)) => shared.dispatch_lag(),
            Err(RecvError::Closed) => {
                shared.dispatch_closed(generation);
                return;
            }
        }
    }
}

/// The client reconnects by itself under the registry client's reconnect
/// policy, and what was published while it was away is lost: the receiver
/// neither closed nor lagged, so nothing else says so. Each reconnect is
/// treated as a loss: the watchers are told, the connection is named and the
/// patterns are subscribed again (a new connection has neither), and the
/// watchers recheck the registry.
/// When the patterns cannot be subscribed the connection is given up, so the
/// next join opens a replacement. It acts for the connection of `generation`
/// only: once that has been replaced, a reconnect it reports is not news to
/// the watchers of the newer connection.
async fn resubscribe_on_reconnect(
    mut reconnects: tokio::sync::broadcast::Receiver<Server>,
    client: Client,
    name: String,
    patterns: Vec<String>,
    shared: Weak<SharedSubscriber>,
    generation: u64,
) {
    use tokio::sync::broadcast::error::RecvError;
    loop {
        match reconnects.recv().await {
            Ok(_) | Err(RecvError::Lagged(_)) => {}
            Err(RecvError::Closed) => return,
        }
        let Some(shared) = shared.upgrade() else {
            return;
        };
        if !on_reconnect(&shared, generation) {
            return;
        }
        name_connection(&client, &name).await;
        let subscribed =
            tokio::time::timeout(SETUP_TIMEOUT, client.psubscribe(patterns.clone())).await;
        if matches!(subscribed, Ok(Ok(()))) {
            shared.finish_reconnect();
        } else {
            shared.dispatch_closed(generation);
            return;
        }
    }
}

/// One reconnect reported for the connection of `generation`, up to the
/// point where the patterns are subscribed again. A reconnect of a
/// connection that has since been replaced is not news to the watchers of
/// the newer one: nothing is done and `false` says the reconnector is done.
/// For the current connection the watchers are told the connection was
/// lost, and `true` says the patterns are to be subscribed again.
fn on_reconnect(shared: &SharedSubscriber, generation: u64) -> bool {
    shared.lose_if_current(generation)
}

#[cfg(test)]
mod tests;
