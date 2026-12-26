//! A SQLite table of users, the methods of `IdentityLookup` a block names in
//! words, and the check of the listed identity traits.

use std::error::Error;

use axess::Timestamp;
use axess::authn::{EntityState, TenantId, User, UserId};
use axess::testing::{MockClock, tenant, user};
use sqlx::Row;
use sqlx::sqlite::{SqlitePool, SqlitePoolOptions, SqliteRow};

/// Holds the identity traits a chapter lists to the library's:
/// `IdentityLookup`, `IdentityAuthnLog` and `IdentityPasswordReset` whole,
/// `IdentityAdmin` for the methods it lists, and `IdentityStore` as what
/// every implementor of the library's is.
#[macro_export]
macro_rules! same_identity_traits {
    () => {
        struct Held<S>(S);
        $crate::same_trait!(axess::authn::IdentityLookup => IdentityLookup as Held {
            type Error;
            fn lockout_policy_for_tenant(tenant_id: &TenantId) -> LockoutPolicy;
            async fn find_user(
                identifier: &str,
                tenant_id: &TenantId,
            ) -> Result<Option<User>, Self::Error>;
            async fn get_user(user_id: &UserId) -> Result<Option<User>, Self::Error>;
            async fn get_tenant(tenant_id: &TenantId) -> Result<Option<Tenant>, Self::Error>;
            async fn find_tenant(identifier: &str) -> Result<Option<Tenant>, Self::Error>;
            async fn account_status(user_id: &UserId) -> Result<EntityState, Self::Error>;
            async fn default_tenant() -> Result<Tenant, Self::Error>;
            async fn password_rules_for_tenant(
                tenant_id: &TenantId,
            ) -> Result<PasswordRules, Self::Error>;
            async fn ip_policy_for_tenant(tenant_id: &TenantId) -> Result<IpPolicy, Self::Error>;
        });
        $crate::same_trait!(axess::authn::IdentityAuthnLog => IdentityAuthnLog as Held {
            async fn record_event(event: AuthEvent) -> Result<AuditOutcome, Self::Error>;
            async fn record_failed_attempt(
                user_id: &UserId,
                policy: &LockoutPolicy,
            ) -> Result<u32, Self::Error>;
            async fn failed_attempts(
                user_id: &UserId,
                policy: &LockoutPolicy,
            ) -> Result<(u32, Option<Timestamp>), Self::Error>;
            async fn reserve_attempt(
                user_id: &UserId,
                policy: &LockoutPolicy,
            ) -> Result<Option<u32>, Self::Error>;
            async fn release_attempt(user_id: &UserId) -> Result<(), Self::Error>;
            async fn reset_failed_attempts(user_id: &UserId) -> Result<(), Self::Error>;
            async fn throttle_state(
                key: &ThrottleSubject,
            ) -> Result<Option<ThrottleState>, Self::Error>;
            async fn record_throttle_failure(
                key: &ThrottleSubject,
                throttle: &Throttle,
            ) -> Result<(), Self::Error>;
            async fn clear_throttle(key: &ThrottleSubject) -> Result<(), Self::Error>;
            async fn record_last_login(user_id: &UserId, at: Timestamp) -> Result<(), Self::Error>;
        });
        $crate::same_trait!(axess::authn::IdentityAdmin => .. IdentityAdmin {
            async fn create_tenant(tenant: Tenant) -> Result<(), Self::Error>;
            async fn create_user(user: User) -> Result<(), Self::Error>;
            async fn activate_user(user_id: &UserId) -> Result<(), Self::Error>;
            async fn suspend_user(
                user_id: &UserId,
                detail: StatusDetail,
            ) -> Result<(), Self::Error>;
            async fn delete_user(user_id: &UserId) -> Result<(), Self::Error>;
        });
        $crate::same_trait!(axess::authn::IdentityPasswordReset => IdentityPasswordReset as Held {
            async fn store_reset_token(
                user_id: &UserId,
                token_hash: &str,
                expires_at: Timestamp,
                now: Timestamp,
                max_live: usize,
            ) -> Result<bool, Self::Error>;
            async fn verify_reset_token(
                user_id: &UserId,
                token_hash: &str,
                now: Timestamp,
            ) -> Result<bool, Self::Error>;
            async fn check_reset_token(
                user_id: &UserId,
                token_hash: &str,
                now: Timestamp,
            ) -> Result<bool, Self::Error>;
        });
        const _: () = {
            const fn listed<S: IdentityStore>() {}
            const fn library<S: axess::authn::IdentityStore>() {
                listed::<S>();
            }
            library::<axess::InMemoryBackend>();
        };
    };
}

/// The methods of `IdentityLookup` a block names in words, for a store that
/// is asked for its users alone: it holds no tenant, and its tenants'
/// policies are the defaults.
#[macro_export]
macro_rules! rest_of_identity_lookup {
    () => {
        async fn get_tenant(
            &self,
            _: &axess::authn::TenantId,
        ) -> Result<Option<axess::authn::Tenant>, Self::Error> {
            Ok(None)
        }

        async fn find_tenant(&self, _: &str) -> Result<Option<axess::authn::Tenant>, Self::Error> {
            Ok(None)
        }

        async fn default_tenant(&self) -> Result<axess::authn::Tenant, Self::Error> {
            Err($crate::setup::identity::store::BackendError::Row(
                "no default tenant",
            ))
        }

        async fn account_status(
            &self,
            user_id: &axess::authn::UserId,
        ) -> Result<axess::authn::EntityState, Self::Error> {
            let user = self.get_user(user_id).await?;
            user.map(|user| user.status)
                .ok_or($crate::setup::identity::store::BackendError::Row(
                    "no such user",
                ))
        }

        fn lockout_policy_for_tenant(
            &self,
            _: &axess::authn::TenantId,
        ) -> axess::authn::LockoutPolicy {
            axess::authn::LockoutPolicy::default()
        }

        async fn password_rules_for_tenant(
            &self,
            _: &axess::authn::TenantId,
        ) -> Result<axess::authn::PasswordRules, Self::Error> {
            Ok(axess::authn::PasswordRules::default())
        }

        async fn ip_policy_for_tenant(
            &self,
            _: &axess::authn::TenantId,
        ) -> Result<axess::authn::IpPolicy, Self::Error> {
            Ok(axess::authn::IpPolicy::default())
        }
    };
}

/// Why [`users_table`]'s store failed.
#[derive(Debug)]
pub enum BackendError {
    /// A statement failed.
    Database(sqlx::Error),
    /// A row does not read as what it should.
    Row(&'static str),
}

impl std::fmt::Display for BackendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Database(error) => write!(f, "database: {error}"),
            Self::Row(what) => f.write_str(what),
        }
    }
}

impl Error for BackendError {}

impl From<sqlx::Error> for BackendError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}

/// A database in memory with a `users` table: `alice` in the tenant `acme`,
/// with a WebAuthn user handle.
pub async fn users_table() -> Result<SqlitePool, sqlx::Error> {
    // One connection: each opens a database of its own.
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .idle_timeout(None)
        .connect("sqlite::memory:")
        .await?;
    sqlx::query(
        "CREATE TABLE users (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL,
             identifier TEXT NOT NULL, display_name TEXT NOT NULL, status TEXT NOT NULL,
             status_cause TEXT, failed_attempts INTEGER NOT NULL DEFAULT 0, locked_until TEXT,
             webauthn_id TEXT, created_by TEXT NOT NULL, created_at TEXT NOT NULL,
             updated_by TEXT NOT NULL, updated_at TEXT NOT NULL,
             UNIQUE (tenant_id, identifier))",
    )
    .execute(&pool)
    .await?;
    let now = MockClock::reference_time().to_string();
    sqlx::query(
        "INSERT INTO users (id, tenant_id, identifier, display_name, status, webauthn_id,
             created_by, created_at, updated_by, updated_at)
         VALUES (?1, ?2, 'alice', 'Alice', 'active', ?3, ?1, ?4, ?1, ?4)",
    )
    .bind(user("alice").to_string())
    .bind(tenant("acme").to_string())
    .bind("00000000-0000-4000-8000-000000000001")
    .bind(now)
    .execute(&pool)
    .await?;
    Ok(pool)
}

/// Decodes a row of [`users_table`], whose users are all active.
pub fn user_from_row(row: &SqliteRow) -> Result<User, BackendError> {
    let user_id = |column: &str| -> Result<UserId, BackendError> {
        let text: String = row.try_get(column)?;
        UserId::try_new(text).map_err(|_| BackendError::Row("not a user id"))
    };
    let time = |column: &str| -> Result<Timestamp, BackendError> {
        let text: String = row.try_get(column)?;
        Timestamp::parse_rfc3339(&text).map_err(|_| BackendError::Row("not a time"))
    };
    let tenant_id: String = row.try_get("tenant_id")?;
    let status: String = row.try_get("status")?;
    if status != "active" {
        return Err(BackendError::Row("not a status"));
    }
    let webauthn_id: Option<String> = row.try_get("webauthn_id")?;
    Ok(User {
        id: user_id("id")?,
        tenant_id: TenantId::try_new(tenant_id)
            .map_err(|_| BackendError::Row("not a tenant id"))?,
        identifier: row.try_get::<String, _>("identifier")?.into(),
        display_name: row.try_get::<String, _>("display_name")?.into(),
        status: EntityState::Active,
        webauthn_id: webauthn_id
            .map(|handle| handle.parse())
            .transpose()
            .map_err(|_| BackendError::Row("not a user handle"))?,
        created_by: user_id("created_by")?,
        created_at: time("created_at")?,
        updated_by: user_id("updated_by")?,
        updated_at: time("updated_at")?,
    })
}
