//! What lets a write that the server ran twice answer as it did the first
//! time.
//!
//! A client built with a reconnect policy sends a call again when the
//! connection is lost before the answer, though the server may have run it.
//! A write that only sets something may run twice. One whose answer says what
//! it found or removed finds the first run's work the second time: it carries
//! a mark no other call has, or keeps its answer for a while, so that the
//! second run answers what the first one did.

use axess_rng::SecureRng;

/// How long the answer of a write is kept for the same call sent again, in
/// seconds: longer than a client waits to connect again.
pub(crate) const ANSWER_KEPT_SECS: &str = "600";

/// A text that names one call: 32 hexadecimal characters.
pub(crate) fn call_mark(rng: &dyn SecureRng) -> String {
    let mut bytes = [0u8; 16];
    rng.fill_bytes(&mut bytes);
    axess_rng::hex::encode(bytes)
}
