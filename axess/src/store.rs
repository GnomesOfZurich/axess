//! The key/value surface with a time to live that the session stores share.
//! Re-exports [`axess_core::store`].

#[cfg(feature = "memory")]
#[cfg_attr(docsrs, doc(cfg(feature = "memory")))]
pub use axess_core::store::MemoryStore;
pub use axess_core::store::{Store, StoreError};
