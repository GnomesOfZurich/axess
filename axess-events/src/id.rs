//! Typed ids of the event envelope, re-exported from
//! [`axess-identity`](https://docs.rs/axess-identity):
//! `axess_events::TenantId` is `axess_identity::TenantId`.
//!
//! Each wraps a [`uuid::Uuid`]. Serde writes the hyphenated string, rkyv
//! the 16 bytes.

pub use axess_identity::{
    DeviceId, EventId, SESSION_KEY_DOMAIN, SessionId, SessionKey, SessionKeyError,
    SessionKeyPrefix, TenantId, UserId,
};
