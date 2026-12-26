//! Bookkeeping of the rows an archive sink keeps refusing, so the retention
//! selection can step past them for a while.

/// How many refusals of one row, with nothing else taken in the same tick,
/// it takes before the row is set aside.
const STRIKES_BEFORE_SKIP: u32 = 3;

/// How long a row the sink keeps refusing is left out of the selection the
/// first time. Each time it is set aside again the time doubles, up to
/// [`MAX_SKIP`]: were it the same each time, a run of refused rows as long as
/// a drain can set aside would be on offer again at every hourly wake, and
/// the rows behind it never reached.
const FIRST_SKIP: std::time::Duration = std::time::Duration::from_secs(60 * 60);

/// The longest a refused row is left out of the selection: a week.
const MAX_SKIP: std::time::Duration = std::time::Duration::from_secs(7 * 24 * 60 * 60);

/// The most rows tracked at once; past it a refused row is retried every tick
/// as before rather than growing the record without bound.
const MAX_TRACKED_ROWS: usize = 10_000;

/// The rows the sink refused, by their id as text: how often, and until when
/// the selection leaves a row out.
#[derive(Default)]
pub(super) struct Skipped {
    rows: std::collections::HashMap<String, RowRefusals>,
}

struct RowRefusals {
    strikes: u32,
    until: Option<axess_clock::Until>,
    /// How long the row is left out when it is next set aside.
    next_skip: std::time::Duration,
}

impl Skipped {
    /// Forget skips that ran out, keeping their strikes so one more refusal
    /// sets the row aside again.
    pub(super) fn expire(&mut self, now: axess_clock::Timestamp) {
        for row in self.rows.values_mut() {
            if row
                .until
                .is_some_and(|until| until <= axess_clock::Until::At(now))
            {
                row.until = None;
            }
        }
    }

    pub(super) fn held(&self) -> usize {
        self.rows.values().filter(|r| r.until.is_some()).count()
    }

    pub(super) fn is_held(&self, id: &str) -> bool {
        self.rows.get(id).is_some_and(|r| r.until.is_some())
    }

    /// Note a refusal of `id`; `certain` when the sink took another row in
    /// the same tick, which shows the row itself is what it refuses.
    pub(super) fn refused(&mut self, id: String, certain: bool, now: axess_clock::Timestamp) {
        if !self.rows.contains_key(&id) && self.rows.len() >= MAX_TRACKED_ROWS {
            return;
        }
        let row = self.rows.entry(id).or_insert(RowRefusals {
            strikes: 0,
            until: None,
            next_skip: FIRST_SKIP,
        });
        row.strikes += 1;
        if certain || row.strikes >= STRIKES_BEFORE_SKIP {
            row.strikes = STRIKES_BEFORE_SKIP - 1;
            row.until = Some(axess_clock::Until::after(now, row.next_skip));
            row.next_skip = (row.next_skip * 2).min(MAX_SKIP);
        }
    }

    pub(super) fn taken(&mut self, id: &str) {
        self.rows.remove(id);
    }
}

#[cfg(test)]
mod tests;
