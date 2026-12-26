//! Device identity: the [`Device`] record, its trust levels (`Unknown`,
//! `Seen`, `Trusted`, and the terminal `Revoked`), fingerprints, the
//! lifecycle service, PII tokens, a cache, refresh-family revocation, the
//! retention sweep, and SQL and Valkey stores.
//!
//! Everything here needs the `device` feature; each store also needs its
//! backend's feature (`sqlite`, `postgres`, `mysql` or `valkey`). The
//! design is in
//! [`docs/identity/device.md`](https://github.com/GnomesOfZurich/axess/blob/main/docs/identity/device.md).
//!
//! # Wiring
//!
//! Each store takes a connection pool by value, so the session and device
//! stores can share one pool:
//!
#![cfg_attr(all(feature = "sqlite", feature = "testing"), doc = "```")]
#![cfg_attr(not(all(feature = "sqlite", feature = "testing")), doc = "```ignore")]
//! use axess_core::device::{
//!     CachedDeviceStore, DefaultFingerprintExtractor, DeviceLifecycleService,
//!     LifecycleDeviceResolver, TenantSource,
//! };
//! use axess_core::session::SessionCrypto;
//! use axess_core::{SessionPrincipals, SqliteDeviceStore, SqliteSessionStore};
//! use sqlx::SqlitePool;
//!
//! # use axess_core::{AuthStack, authn::AuthnService};
//! # #[tokio::main]
//! # async fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # let (db_url, envelope_key) = ("sqlite::memory:", axess_core::testing::test_key(1));
//! # let (ttl, capacity) = (std::time::Duration::from_secs(30), 4096);
//! # let clock = axess_core::MockClock::at_reference();
//! # let per_tenant_pepper: axess_core::device::TenantPepperResolver =
//! #     std::sync::Arc::new(|_| axess_core::testing::test_key(2));
//! # let authn = AuthnService::builder_from_backend(axess_core::InMemoryBackend::new())
//! #     .with_registry(axess_core::MemorySessionRegistry::new())
//! #     .build();
//! # let signing_key = axess_core::testing::test_signing_key(3);
//! # let csrf = axess_core::testing::test_csrf();
//! # let stack = AuthStack::new((), axess_core::testing::test_edge());
//! # let routes = axum::Router::new();
//! // 1. shared persistence
//! let pool = SqlitePool::connect(db_url).await?;
//! let crypto = SessionCrypto::new(envelope_key);
//!
//! // 2. session + device stores on the same pool
//! let sessions = SqliteSessionStore::new(pool.clone(), crypto.clone());
//! let devices = SqliteDeviceStore::new(pool, crypto);
//! sessions.init_schema().await?;
//! devices.init_schema().await?;
//!
//! // 3. opt-in: hot-path cache decorator
//! let cached_devices = CachedDeviceStore::new(devices)
//!     .with_ttl(ttl)
//!     .with_capacity(capacity);
//!
//! // 4. lifecycle service (ensure-or-create + promote-on-authn);
//! //    audit events are opt-in through `with_event_sink`
//! let lifecycle = DeviceLifecycleService::new(cached_devices);
//!
//! // 5. opt-in: resolver that finds or mints the device per request, in
//! //    the tenant the session runs in
//! let extractor = DefaultFingerprintExtractor::new(per_tenant_pepper);
//! let resolver =
//!     LifecycleDeviceResolver::new(extractor, lifecycle, clock, TenantSource::Session);
//!
//! // 6. hand the resolver to the sessions, and those to the stack's assembly
//! let sessions = authn
//!     .sessions(sessions, signing_key)?
//!     .with_device_resolver(resolver);
//! let app = stack
//!     .guarded(routes)
//!     .csrf(csrf)
//!     .sessions(sessions, SessionPrincipals::session())?;
//! # let _: axum::Router = stack
//! #     .edge(app)
//! #     .serve()
//! #     .into_test_router(std::net::SocketAddr::from(([127, 0, 0, 1], 40_000)));
//! # Ok(())
//! # }
//! ```

pub mod cache;
pub mod cascade;
pub mod cascade_store;
pub mod events;
pub mod fingerprint;
pub mod lifecycle;
pub mod lifecycle_resolver;
pub mod pii;
pub mod proof;
pub mod resolver;
pub mod storage;
pub mod store;
pub mod types;

pub use cache::CachedDeviceStore;
pub use cascade::{
    RevokeDeviceError, cascade_revoke_by_refresh_family_and_tokens, cascade_revoke_devices,
    cascade_revoke_devices_and_tokens, revoke_device,
};
pub use cascade_store::CascadingRefreshStore;
pub use events::{DeviceEventSink, NoopDeviceEventSink};
pub use fingerprint::{
    DefaultFingerprintExtractor, DeviceFingerprintExtractor, TenantPepperResolver,
};
pub use lifecycle::{
    DEFAULT_MAX_UNKNOWN_DEVICES_PER_USER, DeviceLifecycleService, DeviceRequest, ResolvedDevice,
    ResolvedOrKept,
};
pub use lifecycle_resolver::{
    LifecycleDeviceResolver, LifecycleResolveError, TenantLookup, TenantSource,
};
pub use pii::{
    DevicePiiCategory, DevicePiiMapping, DevicePiiResolver, DevicePiiStore, MemoryDevicePiiStore,
    MemoryDevicePiiStoreError, PiiToken, REDACTED_PLACEHOLDER, RedactedResolver,
};
pub use proof::{
    DeviceCookieConfig, DeviceToken, MAX_DEVICE_COOKIE_ENTRIES, PresentedDevice, ProvenDevice,
    UserDevice, cookie_value,
};
pub use resolver::{BoundDevice, DeviceResolver, NoopDeviceResolver, ResolveContext};
pub use store::{
    BindingsUpdate, DeviceStore, MemoryDeviceStore, MemoryDeviceStoreError, OWN_DEVICE_SCAN_LIMIT,
    OwnerClaim, SweepConfig, SweepConfigBuilder, SweepConfigError, SweepCounts, TrustTransition,
};
pub use types::{AttestationClass, Device, DeviceBinding, DeviceTrustLevel, FingerprintHash};

// `DeviceId` is intentionally defined in `crate::authn::ids` (alongside
// `UserId` / `TenantId`) rather than here, because `SessionData` carries
// `Option<DeviceId>` ungated and must not change shape based on whether
// the `device` feature is enabled. Re-exported here for ergonomic access.
pub use crate::authn::ids::DeviceId;

/// A fixed instant for tests that write device rows and do not depend on
/// when the write happens.
#[cfg(test)]
pub(crate) fn test_now() -> axess_clock::Timestamp {
    use axess_clock::Timestamp;
    Timestamp::from_utc(2031, 3, 1, 12, 0, 0).unwrap()
}
