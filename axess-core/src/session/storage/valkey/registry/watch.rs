//! How a [`ValkeySessionRegistry`] tells a long-lived connection that its
//! session was revoked: one shared subscriber connection, a check of the
//! registry that reads and never slides, and the polling a watcher falls
//! back to while there is no connection.

use super::super::internal::{
    ValkeyStoreError, Watch, after_check, after_degraded_poll, degraded_poll_delay,
    registry_member_ttl_ms, revocation_session_channel, revocation_user_channel, user_keys,
};
use super::super::subscriber::{Event, Slot};
use super::ValkeySessionRegistry;
use crate::authn::ids::UserId;
use crate::session::id::SessionKey;
use std::time::Duration;

/// Upper bound of the delay before a watcher's recheck, in milliseconds.
const RECHECK_JITTER_MAX_MS: u64 = 250;

impl ValkeySessionRegistry {
    /// The delay before one watcher's recheck: uniform over
    /// `0..=RECHECK_JITTER_MAX_MS` milliseconds, so the watchers of one burst
    /// spread their registry reads over that window instead of issuing them
    /// together.
    pub(in crate::session::storage::valkey) fn recheck_delay(&self) -> Duration {
        Duration::from_millis(self.draw() % (RECHECK_JITTER_MAX_MS + 1))
    }

    /// The wait before a degraded watcher's next poll of the registry, after
    /// `failed_polls` consecutive polls the registry did not answer: see
    /// [`degraded_poll_delay`].
    pub(in crate::session::storage::valkey) fn degraded_poll_delay(
        &self,
        failed_polls: u32,
    ) -> Duration {
        degraded_poll_delay(failed_polls, self.draw())
    }

    /// When a watcher in `state` asks the registry next; read only while it
    /// polls.
    fn next_poll(&self, state: Watch) -> tokio::time::Instant {
        let failed_polls = match state {
            Watch::Polling(failed_polls) => failed_polls,
            Watch::Ended | Watch::Waiting => 0,
        };
        tokio::time::Instant::now() + self.degraded_poll_delay(failed_polls)
    }

    /// One draw from the injected random source.
    fn draw(&self) -> u64 {
        let mut bytes = [0u8; 4];
        self.rng.fill_bytes(&mut bytes);
        u64::from(u32::from_le_bytes(bytes))
    }

    /// Whether the member is a session of the user's still, by reading it and nothing
    /// else: no slide of the score, no prune. The revocation watchers use
    /// this, so their own polling never counts as the session's activity and
    /// an idle session still lapses after its last request.
    async fn is_live(
        &self,
        user_id: &UserId,
        session: &SessionKey,
    ) -> Result<bool, ValkeyStoreError> {
        let keys = user_keys(&self.prefix, user_id)?;
        let (held, ended) = self.read_member(&keys, &session.to_string()).await?;
        let now_ms = self.now_ms(&keys).await?;
        Ok(held.stands(ended, now_ms, registry_member_ttl_ms(self.ttl)))
    }

    /// The body of [`SessionRegistry::watch_revocation`](crate::session::store::SessionRegistry::watch_revocation).
    pub(super) async fn watch(&self, user_id: &UserId, session: &SessionKey) {
        // A prefix under which this user's keys would lie in different slots
        // fails every read of the registry, so the watch could never learn
        // the session is live: it ends at once, as for a revoked session,
        // rather than wait on answers that cannot come.
        if user_keys(&self.prefix, user_id).is_err() {
            return;
        }
        // Every watcher of this registry (and its clones) shares one
        // subscriber connection, opened by the first and closed with the
        // last; each takes its own receiver from the connection's local
        // broadcast and keeps the messages for its two channels.
        let user_channel = revocation_user_channel(&self.prefix, user_id.to_string().as_str());
        let session_channel = revocation_session_channel(&self.prefix, &session.to_string());

        let watch = self.subscriber.register([user_channel, session_channel]);
        tokio::select! {
            () = self.follow(user_id, session, &watch.slot) => {}
            never = self.subscriber.keep_open(&self.client, &self.prefix) => match never {},
        }
    }

    /// Wait on `slot` until the session is revoked, polling the registry
    /// while there is no subscriber connection.
    async fn follow(&self, user_id: &UserId, session: &SessionKey, slot: &Slot) {
        let connected = self.subscriber.connect(&self.client, &self.prefix).await;
        // Race-free: the watcher's slot exists BEFORE the post-subscribe
        // is_valid check, so a revocation arriving after the check still
        // wakes us. The session may also have been invalidated between
        // session resolution and joining; if so, return immediately.
        // Without a connection, after one is lost, or after a check the
        // registry did not answer, the watcher polls the registry on a timer,
        // until a poll finds the session live beside a connection that is
        // subscribed, or the end of a loss flags the watcher for a recheck.
        // `state` says which, and holds the count of consecutive polls the
        // registry did not answer, which each wait backs off on.
        let mut state = if connected {
            after_check(self.is_live(user_id, session).await)
        } else {
            tracing::warn!(
                target: "axess::session::valkey",
                "revocation subscriber unavailable; polling the registry"
            );
            Watch::Polling(0)
        };
        // When a watcher that polls asks next. It outlasts what wakes the
        // watcher meanwhile: each failed attempt at a connection reports one
        // more loss, and a wait begun anew at each would never end.
        let mut next_poll = self.next_poll(state);
        loop {
            let event = match state {
                Watch::Ended => return,
                Watch::Polling(failed_polls) => tokio::select! {
                    event = slot.next() => event,
                    () = tokio::time::sleep_until(next_poll) => {
                        // Read before the registry is asked: what is revoked
                        // after its answer is then pushed to `slot`, and a
                        // connection lost meanwhile is told there.
                        let heard = self.subscriber.is_subscribed();
                        let answer = self.is_live(user_id, session).await;
                        state = after_degraded_poll(answer, failed_polls, heard);
                        next_poll = self.next_poll(state);
                        continue;
                    }
                },
                Watch::Waiting => slot.next().await,
            };
            match event {
                Event::Revoked => return,
                // Messages were dropped for a slow receiver: one of them may
                // have been ours, so the registry decides, after a delay of
                // its own so a burst does not turn into one instant of
                // checks from every watcher.
                Event::Recheck => {
                    tokio::time::sleep(self.recheck_delay()).await;
                    state = after_check(self.is_live(user_id, session).await);
                    next_poll = self.next_poll(state);
                }
                // The connection is gone: poll the registry. One that polls
                // already goes on as it was.
                Event::Closed if matches!(state, Watch::Polling(_)) => {}
                Event::Closed => {
                    state = Watch::Polling(0);
                    next_poll = self.next_poll(state);
                }
            }
        }
    }
}
