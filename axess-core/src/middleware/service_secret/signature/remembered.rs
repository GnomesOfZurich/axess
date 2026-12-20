//! The signatures a signed route accepted, as its own process remembers
//! them.

use std::collections::HashMap;

/// The accepted signatures, by the stamp each was signed with.
#[derive(Default)]
pub(super) struct Remembered {
    /// Counted against `max_remembered`.
    pub(super) live: HashMap<[u8; 32], i64>,
    /// Stamped further ahead of the clock than the tolerance when a sweep
    /// ran: the clock stepped back after they were accepted. Not counted
    /// while the clock is behind them, so the step does not fill the cache;
    /// still refused as replays, and counted again once a sweep finds the
    /// clock within the tolerance of them.
    pub(super) ahead: HashMap<[u8; 32], i64>,
    /// The newest stamp ever forgotten for age.
    pub(super) forgotten_through: Option<i64>,
}

impl Remembered {
    /// Forget what is older than `window` behind `now`, raising the mark, set
    /// aside what is further than `window` ahead of it, and count again what
    /// was set aside and is now within the window.
    pub(super) fn sweep(&mut self, now: i64, window: u64) {
        let mut mark = self.forgotten_through;
        let mut aged = |at: i64| {
            let old = at < now && now.abs_diff(at) > window;
            if old {
                mark = Some(mark.map_or(at, |m| m.max(at)));
            }
            old
        };
        let mut back = Vec::new();
        self.ahead.retain(|tag, at| {
            if aged(*at) {
                false
            } else if *at > now && at.abs_diff(now) > window {
                true
            } else {
                back.push((*tag, *at));
                false
            }
        });
        self.live.extend(back);
        let mut set_aside = Vec::new();
        self.live.retain(|tag, at| {
            if aged(*at) {
                false
            } else if *at > now && at.abs_diff(now) > window {
                set_aside.push((*tag, *at));
                false
            } else {
                true
            }
        });
        self.ahead.extend(set_aside);
        self.forgotten_through = mark;
    }
}
