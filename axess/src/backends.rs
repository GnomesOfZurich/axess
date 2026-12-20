//! Storage backends grouped by data store. Each backend module exposes
//! the per-store types under their unprefixed names so adopters write
//! `use axess::backends::sqlite::{SessionStore, DeviceStore};` in place
//! of the prefixed names `SqliteSessionStore`, `SqliteDeviceStore`,
//! `SqlStoreError` and `SqlDeviceStoreError`.

/// SQLite-backed stores. Requires the `sqlite` feature, or
/// `sqlite-unbundled` for the same stores linked to the system's SQLite
/// library; device-store types additionally require the `device`
/// feature. The
/// `SessionStoreError` here is the codec-level error shared with
/// PostgreSQL, gated on either feature.
#[cfg(any(feature = "sqlite", feature = "sqlite-unbundled"))]
pub mod sqlite {
    pub use axess_core::SqliteSessionStore as SessionStore;
    #[cfg(any(feature = "sqlite", feature = "sqlite-unbundled", feature = "postgres"))]
    pub use axess_core::session::storage::session_codec::SqlStoreError as SessionStoreError;

    #[cfg(feature = "device")]
    pub use axess_core::SqlDeviceStoreError as DeviceStoreError;
    #[cfg(feature = "device")]
    pub use axess_core::SqliteDeviceStore as DeviceStore;
}

/// PostgreSQL-backed stores. Requires the `postgres` feature;
/// device-store types additionally require the `device` feature.
#[cfg(feature = "postgres")]
pub mod postgres {
    pub use axess_core::PostgresSessionStore as SessionStore;
    pub use axess_core::PostgresStoreError as SessionStoreError;

    #[cfg(feature = "device")]
    pub use axess_core::PostgresDeviceStore as DeviceStore;
    #[cfg(feature = "device")]
    pub use axess_core::SqlDeviceStoreError as DeviceStoreError;
}

/// MySQL- and MariaDB-backed stores. Requires the `mysql` feature;
/// device-store types additionally require the `device` feature.
/// Tested against MySQL 8.x and MariaDB 10.5+; MySQL 5.7 works for
/// sessions but is not validated for devices.
#[cfg(feature = "mysql")]
pub mod mysql {
    pub use axess_core::MysqlSessionStore as SessionStore;
    pub use axess_core::MysqlStoreError as SessionStoreError;

    #[cfg(feature = "device")]
    pub use axess_core::MysqlDeviceStore as DeviceStore;
    #[cfg(feature = "device")]
    pub use axess_core::SqlDeviceStoreError as DeviceStoreError;
}

/// Valkey/Redis-backed stores. Requires the `valkey` feature;
/// device-store types additionally require the `device` feature.
#[cfg(feature = "valkey")]
pub mod valkey {
    pub use axess_core::ValkeySessionRegistry as SessionRegistry;
    pub use axess_core::ValkeySessionStore as SessionStore;
    pub use axess_core::ValkeyStoreError as SessionStoreError;

    #[cfg(feature = "device")]
    pub use axess_core::ValkeyDeviceStore as DeviceStore;
    #[cfg(feature = "device")]
    pub use axess_core::ValkeyDeviceStoreError as DeviceStoreError;

    /// Why a replay store's server is not known to keep its records
    /// (`JtiReplayStore::new`).
    #[cfg(any(
        feature = "jwt",
        feature = "oauth",
        feature = "outbound-oauth",
        feature = "local-idp",
        feature = "device-keys"
    ))]
    pub use axess_core::replay::EvictionPolicyError as JtiReplayEvictionError;
    /// A `jti` replay store every node shares, for the JWT and DPoP
    /// verifiers.
    #[cfg(any(
        feature = "jwt",
        feature = "oauth",
        feature = "outbound-oauth",
        feature = "local-idp",
        feature = "device-keys"
    ))]
    pub use axess_core::replay::ValkeyJtiReplayStore as JtiReplayStore;
}

/// In-memory stores. The session store and registry require `memory`;
/// the refresh-token store is a test double and requires `testing`;
/// device-store types additionally require `device`. For prototypes,
/// tests and single-process deployments only, not for production.
#[cfg(any(feature = "memory", feature = "testing"))]
pub mod memory {
    #[cfg(feature = "testing")]
    pub use axess_core::MemoryRefreshStoreError as RefreshStoreError;
    #[cfg(feature = "testing")]
    pub use axess_core::MemoryRefreshTokenStore as RefreshTokenStore;
    #[cfg(feature = "memory")]
    pub use axess_core::MemorySessionRegistry as SessionRegistry;
    #[cfg(feature = "memory")]
    pub use axess_core::MemorySessionStore as SessionStore;
    /// A `jti` replay store in one process, for the JWT and DPoP
    /// verifiers and for device-key request proofs on a single node.
    #[cfg(all(
        feature = "memory",
        any(
            feature = "jwt",
            feature = "oauth",
            feature = "outbound-oauth",
            feature = "local-idp",
            feature = "device-keys"
        )
    ))]
    pub use axess_core::replay::MemoryJtiReplayStore as JtiReplayStore;

    #[cfg(feature = "device")]
    pub use axess_core::MemoryDevicePiiStore as DevicePiiStore;
    #[cfg(feature = "device")]
    pub use axess_core::MemoryDevicePiiStoreError as DevicePiiStoreError;
    #[cfg(feature = "device")]
    pub use axess_core::MemoryDeviceStore as DeviceStore;
    #[cfg(feature = "device")]
    pub use axess_core::MemoryDeviceStoreError as DeviceStoreError;
}
