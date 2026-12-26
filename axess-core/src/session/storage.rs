//! Storage backends for [`SessionStore`](super::store::SessionStore) and
//! [`SessionRegistry`](super::store::SessionRegistry).

#[cfg(any(test, feature = "testing"))]
pub mod in_memory_backend;

#[cfg(any(
    feature = "sqlite",
    feature = "sqlite-unbundled",
    feature = "postgres",
    feature = "mysql",
    feature = "valkey"
))]
pub(crate) mod row_reseal;

#[cfg(any(
    feature = "sqlite",
    feature = "sqlite-unbundled",
    feature = "postgres",
    feature = "mysql",
    feature = "valkey"
))]
pub mod session_codec;

#[cfg(any(
    feature = "sqlite",
    feature = "sqlite-unbundled",
    feature = "postgres",
    feature = "mysql"
))]
pub(crate) mod sql_helpers;

#[cfg(any(feature = "sqlite", feature = "sqlite-unbundled"))]
pub mod sqlite;

#[cfg(feature = "postgres")]
pub mod postgres;

#[cfg(feature = "mysql")]
pub mod mysql;

#[cfg(feature = "valkey")]
pub mod valkey;

/// The size of the row and the largest the store takes, when `error`, or an
/// error it carries, is a store's refusal of a session for its size.
pub(crate) fn row_too_large(error: &(dyn std::error::Error + 'static)) -> Option<(usize, usize)> {
    std::iter::successors(Some(error), |error| error.source()).find_map(refused_size)
}

#[cfg(any(
    feature = "sqlite",
    feature = "sqlite-unbundled",
    feature = "postgres",
    feature = "mysql",
    feature = "valkey"
))]
fn refused_size(error: &(dyn std::error::Error + 'static)) -> Option<(usize, usize)> {
    #[cfg(feature = "valkey")]
    if let Some(valkey::ValkeyStoreError::PayloadTooLarge { size, max }) = error.downcast_ref() {
        return Some((*size, *max));
    }
    match error.downcast_ref() {
        Some(session_codec::SqlStoreError::PayloadTooLarge { size, max }) => Some((*size, *max)),
        _ => None,
    }
}

/// A build with none of the shipped stores has no such refusal to know.
#[cfg(not(any(
    feature = "sqlite",
    feature = "sqlite-unbundled",
    feature = "postgres",
    feature = "mysql",
    feature = "valkey"
)))]
const fn refused_size(_: &(dyn std::error::Error + 'static)) -> Option<(usize, usize)> {
    None
}

#[cfg(test)]
mod storable_tests;
