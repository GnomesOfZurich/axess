//! What a source holds for later.

use axess_clock::Timestamp;

/// What the agent sent that is not valid yet by the clock.
pub(super) struct Held<T> {
    pub(super) item: T,
    /// When the agent last sent it, which is when it confirmed what the item
    /// carries.
    pub(super) sent_at: Timestamp,
    /// The length of the run of failures then, its own report included: a
    /// longer run when the item is taken is the agent's.
    pub(super) failures: u32,
}
