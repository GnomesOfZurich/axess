//! Sessions: a tower layer with HMAC-signed cookies and typed session data,
//! applied around a session assembly of the stack.
//!
//! # Overview
//!
//! - `Sessions`: what a session assembly's `sessions(..)` applies, signed
//!   with a [`SigningKey`].
//! - `AuthSession`: the extractor handlers use to read and write the
//!   session; `ReadOnlySession`, the one that reads it, in the guarded
//!   assembly's slot too.
//! - [`SessionData`] / [`AuthState`]: the typed payload stored in the session store.
//! - `SessionId`: a 16-byte stack-only session identifier.
//! - [`SessionStore`] / [`SessionRegistry`]: the traits storage backends implement.
#![cfg_attr(
    feature = "memory",
    doc = "- [`MemorySessionStore`] / [`MemorySessionRegistry`]:"
)]
#![cfg_attr(
    not(feature = "memory"),
    doc = "- `MemorySessionStore` / `MemorySessionRegistry`:"
)]
//! in-memory implementations for tests.

pub(crate) mod age;
pub mod binding;
pub mod config;
pub mod cookies;
#[cfg(any(
    feature = "sqlite",
    feature = "sqlite-unbundled",
    feature = "postgres",
    feature = "mysql",
    feature = "valkey",
    feature = "delegated-stored-encrypted"
))]
pub mod crypto;
pub mod data;
pub mod extractor;
// The login redirect a gate built with `redirect_to` answers with.
pub(crate) mod gate;
pub mod hmac;
pub mod id;
pub mod layer;
pub mod legacy_blobs;
pub mod refresh;
pub mod store;
mod unchecked;
pub mod weak_key;

pub mod storage;

pub use binding::{BindingRequest, SessionBinding, UserAgentBinding};
pub use config::{SameSite, SessionConfig, SessionConfigBuilder};
#[cfg(any(
    feature = "sqlite",
    feature = "sqlite-unbundled",
    feature = "postgres",
    feature = "mysql",
    feature = "valkey",
    feature = "delegated-stored-encrypted"
))]
pub use crypto::{CryptoError, SessionCrypto};
pub use data::{
    AuthFlow, AuthState, EndingClaim, Impersonation, SessionData, WorkflowKind, WorkflowState,
};
pub use extractor::{AuthSession, ReadOnlySession, SessionMissing};
pub use id::{SESSION_KEY_DOMAIN, SessionId, SessionKey, SessionKeyError, SessionKeyPrefix};
#[cfg(feature = "device")]
pub use layer::Devices;
pub use layer::{
    LayerSessionEnded, NoDevices, PreviousSigningKeyError, SessionEndAudit, SessionEndReason,
    Sessions, SigningKey, SigningKeyError, UnknownLiveness, UnrecordedSessionEnds,
};
pub use legacy_blobs::LegacyBlobs;
pub use refresh::{
    DeviceTokenRevocation, IssueRequest, PreviousPepper, RefreshError, RefreshToken,
    RefreshTokenConfig, RefreshTokenStore, RotationOutcome,
};
#[cfg(any(
    feature = "sqlite",
    feature = "sqlite-unbundled",
    feature = "postgres",
    feature = "mysql",
    feature = "valkey"
))]
pub use storage::row_reseal::RowResealReport;
pub use store::{
    Admission, ConditionalUpdate, CutOff, CycleOutcome, MAX_MOVE_RECORDS_PER_USER, MissedNotice,
    MoveOutcome, RegisterOutcome, RevocationError, SessionLiveness, SessionRegistry,
    SessionRegistryAdapter, SessionRegistryHandle, SessionRevoker, SessionStore, StandOutcome,
};
#[cfg(any(test, feature = "memory"))]
pub use store::{MemoryRegistryError, MemorySessionRegistry, MemorySessionStore, MemoryStoreError};
pub use unchecked::UncheckedSession;
pub use weak_key::{WeakKeyError, is_constant_key};
