//! What a store's sweep over its rows in an earlier form reports.
//!
//! Every session and device store that seals its rows has a
//! `reseal_earlier_rows`, which reads each row and writes the ones that are
//! not at rest in the current form back in it, each on the condition that
//! the row still holds what was read. A read of a store re-seals a row that
//! only the previous key opened, and refuses one 0.20.0 sealed; the sweep
//! carries both over, and reaches the rows nothing reads.

/// What one run of a store's `reseal_earlier_rows` found and did.
///
/// The rows are all carried over when a run ends without an error,
/// [`resealed`](Self::resealed) and [`changed`](Self::changed) are zero, and
/// [`refused`](Self::refused) counts only rows you mean to leave. Until then
/// run it again: a row already moved is counted as
/// [`current`](Self::current) and is not written again. No run moves a
/// refused row, so look into the ones the warnings name: give the store the
/// key they are sealed under, delete them, or leave them where the refusal
/// is what you want, as for a revoked device with an empty `bindings`.
///
/// A key can be dropped from the store's configuration when
/// [`legacy`](Self::legacy) is zero as well: the run does not say which key
/// a row counted there is sealed under.
///
/// The counts can add up to more than there are rows on Valkey, which may
/// name a key twice in one walk: that row is counted at both visits, the
/// second time as [`current`](Self::current) when the first re-sealed it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RowResealReport {
    /// Rows written back in the current form under the current key.
    pub resealed: u64,
    /// Rows that were in the current form under the current key already.
    pub current: u64,
    /// Rows that changed between the read and the write, or were gone by
    /// then, and were left as the other writer put them.
    pub changed: u64,
    /// Device rows read only because the store's
    /// [`LegacyBlobs`](crate::session::legacy_blobs::LegacyBlobs) policy
    /// reads them, whose blob, or empty column, does not prove which row it
    /// belongs to. They are left for the next write of the device's
    /// bindings. Until then they are read as before, as long as the key they
    /// are sealed under stays configured.
    pub legacy: u64,
    /// Rows that could not be read in any form, each named in a warning
    /// with the reason, and left as they are.
    pub refused: u64,
    /// Session rows whose id is no session key, left as they are: no load
    /// asks for one. A release before 0.20.0 stored a session under the
    /// session's id, and such a row stays until it expires.
    pub skipped: u64,
}

/// What became of one row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RowTurn {
    /// See [`RowResealReport::resealed`].
    Resealed,
    /// See [`RowResealReport::current`].
    Current,
    /// See [`RowResealReport::changed`].
    Changed,
    /// See [`RowResealReport::legacy`].
    #[cfg(all(
        feature = "device",
        any(
            feature = "sqlite",
            feature = "sqlite-unbundled",
            feature = "postgres",
            feature = "mysql"
        )
    ))]
    Legacy,
    /// See [`RowResealReport::refused`].
    Refused,
}

impl RowResealReport {
    /// Count one row's turn.
    pub(crate) fn count(&mut self, turn: RowTurn) {
        let counter = match turn {
            RowTurn::Resealed => &mut self.resealed,
            RowTurn::Current => &mut self.current,
            RowTurn::Changed => &mut self.changed,
            #[cfg(all(
                feature = "device",
                any(
                    feature = "sqlite",
                    feature = "sqlite-unbundled",
                    feature = "postgres",
                    feature = "mysql"
                )
            ))]
            RowTurn::Legacy => &mut self.legacy,
            RowTurn::Refused => &mut self.refused,
        };
        *counter += 1;
    }

    /// Assert that a run over a live Valkey met the rows `there`, some of
    /// them perhaps twice. A row is moved once however often it is met, and
    /// a second visit adds no kind of row that is not there.
    #[cfg(all(test, feature = "valkey"))]
    #[track_caller]
    pub(crate) fn assert_met(&self, there: Self) {
        assert_eq!(
            (self.resealed, self.changed),
            (there.resealed, there.changed),
            "{self:?}, not {there:?}"
        );
        for (met, there, can_repeat) in [
            (self.current, there.current, there.current + there.resealed),
            (self.legacy, there.legacy, there.legacy),
            (self.refused, there.refused, there.refused),
            (self.skipped, there.skipped, there.skipped),
        ] {
            assert!(
                met == there || met > there && can_repeat > 0,
                "{met} for {there} in {self:?}"
            );
        }
    }

    /// Log a finished run over the rows of `store`.
    pub(crate) fn log(&self, store: &'static str) {
        tracing::info!(
            store,
            resealed = self.resealed,
            current = self.current,
            changed = self.changed,
            legacy = self.legacy,
            refused = self.refused,
            skipped = self.skipped,
            "rows in an earlier form re-sealed in the current one"
        );
    }
}
