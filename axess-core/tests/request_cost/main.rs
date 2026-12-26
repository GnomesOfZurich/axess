//! What a request costs, held to a bound by counting and never by the
//! clock: the blocks and bytes its thread allocates, and the calls it makes
//! to the session store and the registry. The counts of a run are the same
//! on every machine, so a change that adds a copy, a second parse or a
//! second read fails here, whatever the machine's load. A `std` mutex would
//! part them: its first lock allocates on macOS and not on Linux, so none of
//! these requests makes one and locks it.
//!
//! The bound on the blocks is the count itself, and the one on the bytes
//! leaves a tenth for the sizes of futures, which are the compiler's; both
//! hold in a debug and in a release build. SQLite and Valkey answer from a
//! thread of their own, so a wait more or less moves a count by a few
//! blocks, and their bounds leave four. A change that lowers a count lowers
//! its bound with it. The instructions, which hashing, sealing and signature
//! checks show in, are held in `instructions`, on request: they need valgrind
//! and a release build.

#![cfg(all(
    feature = "authz",
    feature = "bearer",
    feature = "device-keys",
    feature = "local-idp",
    feature = "memory",
    feature = "sqlite",
    feature = "testing",
    feature = "valkey"
))]

mod client;
mod count;
mod custom;
mod device;
mod instructions;
mod policies;
mod requests;
mod tokens;
mod world;
