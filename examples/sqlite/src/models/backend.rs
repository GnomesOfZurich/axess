//! `OurBackend`; implements both [`IdentityStore`](axess::authn::IdentityStore) and [`FactorStore`](axess::authn::FactorStore) against SQLite.
//!
//! This is the only application-specific type needed for authentication.
//! All identity and factor data live in the same SQLite pool. Each trait
//! group is split into its own sub-module to keep the surface readable:
//!
//! - `identity` ; `IdentityLookup`, `IdentityAuthnLog`, `IdentityAdmin`
//! - `factors`  ; `FactorStore`
//! - `audit`    ; `AuditQuery`, answering the events read and the count of
//!   the rows it could not read
//! - `refresh`  ; `RefreshTokenStore`
//! - [`seed`]     ; first-boot data: a default tenant + alice/bob test users

use axess::authn::{EntityState, StatusCause, StatusDetail, Tenant, TenantId, User, UserId};
use axess::{Clock, SystemClock};
use axess::{Timestamp, Until};
use sqlx::{Row, SqlitePool};
use std::sync::Arc;

mod audit;
mod factors;
mod identity;
mod refresh;
mod seed;

pub use seed::{SEED_PASSWORD, seed, seed_enabled};

// ── OurBackend ────────────────────────────────────────────────────────────────

/// SQLite-backed identity and factor store.
///
/// Implements both [`IdentityStore`](axess::authn::IdentityStore) and [`FactorStore`](axess::authn::FactorStore). Pass `backend.clone()` for
/// both type parameters when constructing `AuthnService`.
#[derive(Clone)]
pub struct OurBackend {
    pool: SqlitePool,
    // Source of `now` for audit timestamps, lock-expiry checks, and every
    // other time-of-write decision in the trait impls. Defaults to
    // `SystemClock`; swap in a `MockClock` to run DST tests against this
    // backend without touching the system clock.
    clock: Arc<dyn Clock>,
}

impl OurBackend {
    /// Default ctor; uses wall-clock time via `SystemClock`.
    pub fn new(pool: SqlitePool) -> Self {
        Self {
            pool,
            clock: Arc::new(SystemClock),
        }
    }

    /// Swap the clock. Tests pin time by passing a `MockClock`; production
    /// keeps the default `SystemClock` from [`Self::new`].
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Return a reference to the underlying connection pool.
    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    /// Borrow the injected clock so handlers can mint timestamps that route
    /// through the same DST surface as the backend's internal writes
    /// (lock checks, audit `created_at`, etc.).
    pub fn clock(&self) -> &dyn Clock {
        &*self.clock
    }
}

/// How long this check waits for the database, as the session store's own
/// does. `/healthz` runs one after the other, so set the probe's timeout above
/// their sum. Without a limit an exhausted pool holds it for 30 seconds.
pub const HEALTH_CHECK_LIMIT: std::time::Duration = std::time::Duration::from_secs(2);

/// Readiness of the identity store: one round trip, within
/// [`HEALTH_CHECK_LIMIT`]. The error text goes to the log by the caller, not
/// to the probe's response.
impl axess::HealthCheck for OurBackend {
    fn check(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = axess::HealthStatus> + Send + '_>> {
        Box::pin(async move {
            let probe = sqlx::query("SELECT 1").execute(&self.pool);
            match tokio::time::timeout(HEALTH_CHECK_LIMIT, probe).await {
                Ok(Ok(_)) => axess::HealthStatus::Healthy,
                Ok(Err(e)) => axess::HealthStatus::Unhealthy(e.to_string()),
                Err(_) => axess::HealthStatus::Unhealthy(format!(
                    "no answer within {HEALTH_CHECK_LIMIT:?}"
                )),
            }
        })
    }
}

// ── Error type ────────────────────────────────────────────────────────────────

#[derive(Debug, thiserror::Error)]
pub enum BackendError {
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),

    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),

    /// `FactorStore::save_method` / `remove_method` / `set_method_enabled`
    /// do not accept [`AuthnScope::System`](axess::authn::AuthnScope::System);
    /// methods must be materialised per tenant (see `docs/identity/tenancy.md`).
    #[error("auth methods cannot be stored at system scope")]
    InvalidSystemMethod,

    /// `IdentityAdmin::create_user` refuses an id the platform reserves.
    #[error("the account was not created: {0}")]
    ReservedId(#[from] axess::authn::IdError),

    /// A row read from storage carries a malformed `tenant_id` /
    /// `user_id` / other schema-invariant field that cannot be decoded
    /// back to a typed identifier. Distinct from [`Self::Db`] (SQL
    /// error) and [`Self::Json`] (JSON parse): this is a semantic
    /// integrity failure on data axess assumes valid.
    #[error("backend integrity: {0}")]
    Backend(String),
}

// ── Shared row codecs ────────────────────────────────────────────────────────
//
// Used by both `identity` (User/Tenant rows) and `refresh` (`db_datetime`
// on issued_at/expires_at). Kept here so a future submodule can pick them up
// without re-deriving the parsing rules.

/// Name the column in the error of a typed identifier decode.
fn id_column<T, E: std::fmt::Display>(
    table_column: &str,
    parsed: Result<T, E>,
) -> Result<T, BackendError> {
    parsed.map_err(|e| BackendError::Backend(format!("{table_column} is not valid: {e}")))
}

/// Decode a `users` row. The schema enforces NOT NULL and non-empty values
/// through CHECK constraints; a value they let through that is not a valid
/// identifier or timestamp is a [`BackendError::Backend`] integrity error,
/// never a panic and never a default that reads as a working account.
pub(super) fn user_from_row(
    clock: &dyn Clock,
    row: &sqlx::sqlite::SqliteRow,
) -> Result<User, BackendError> {
    let id: String = row.get("id");
    let tenant_id: String = row.get("tenant_id");
    let identifier: String = row.get("identifier");
    let display_name: String = row.get("display_name");
    let status: String = row.get("status");
    let status_cause: Option<String> = row.get("status_cause");
    let locked_until: Option<String> = row.get("locked_until");
    let webauthn_id: Option<String> = row.get("webauthn_id");
    let created_by: String = row.get("created_by");
    let created_at: String = row.get("created_at");
    let updated_by: String = row.get("updated_by");
    let updated_at: String = row.get("updated_at");

    Ok(User {
        id: id_column("users.id", UserId::try_new(id.as_str()))?,
        tenant_id: id_column("users.tenant_id", TenantId::try_new(tenant_id.as_str()))?,
        identifier: Arc::from(identifier.as_str()),
        display_name: Arc::from(display_name.as_str()),
        status: entity_state_from_db(
            clock,
            &status,
            status_cause.as_deref(),
            locked_until.as_deref(),
        )?,
        webauthn_id: webauthn_id
            .map(|handle| id_column("users.webauthn_id", uuid::Uuid::parse_str(&handle)))
            .transpose()?,
        created_by: id_column("users.created_by", UserId::try_new(created_by.as_str()))?,
        created_at: db_datetime("users.created_at", &created_at)?,
        updated_by: id_column("users.updated_by", UserId::try_new(updated_by.as_str()))?,
        updated_at: db_datetime("users.updated_at", &updated_at)?,
    })
}

/// Decode a `tenants` row; see [`user_from_row`] for the error contract.
pub(super) fn tenant_from_row(
    clock: &dyn Clock,
    row: &sqlx::sqlite::SqliteRow,
) -> Result<Tenant, BackendError> {
    let id: String = row.get("id");
    let identifier: String = row.get("identifier");
    let name: String = row.get("name");
    let status: String = row.get("status");
    let created_by: String = row.get("created_by");
    let created_at: String = row.get("created_at");
    let updated_by: String = row.get("updated_by");
    let updated_at: String = row.get("updated_at");

    Ok(Tenant {
        id: id_column("tenants.id", TenantId::try_new(id.as_str()))?,
        identifier: Arc::from(identifier.as_str()),
        display_name: Arc::from(name.as_str()),
        status: entity_state_from_db(clock, &status, None, None)?,
        created_by: id_column("tenants.created_by", UserId::try_new(created_by.as_str()))?,
        created_at: db_datetime("tenants.created_at", &created_at)?,
        updated_by: id_column("tenants.updated_by", UserId::try_new(updated_by.as_str()))?,
        updated_at: db_datetime("tenants.updated_at", &updated_at)?,
    })
}

/// Read a timestamp column that must be valid.
///
/// SQLite's default uses `YYYY-MM-DD HH:MM:SS` (no timezone). Rows inserted
/// by the application use RFC 3339. Either is accepted. Any other text is an
/// integrity error that names the column, never the current time: a row
/// dated "now" on every read never ages.
pub(super) fn db_datetime(table_column: &str, value: &str) -> Result<Timestamp, BackendError> {
    Timestamp::parse_rfc3339(value)
        .ok()
        .or_else(|| sqlite_default_datetime(value))
        .ok_or_else(|| BackendError::Backend(format!("{table_column} is not a timestamp")))
}

/// SQLite's default timestamp text, `YYYY-MM-DD HH:MM:SS`, which is in UTC
/// and names no zone: 19 characters with a space after the date. With a `Z`
/// for the zone it is text the RFC 3339 reader takes.
pub(super) fn sqlite_default_datetime(s: &str) -> Option<Timestamp> {
    if s.len() != 19 || s.as_bytes().get(10) != Some(&b' ') {
        return None;
    }
    Timestamp::parse_rfc3339(&format!("{s}Z")).ok()
}

/// Map the DB status string (and optional `locked_until` datetime) to [`EntityState`].
///
/// A `locked_until` that is not an RFC 3339 timestamp is an error: the lock
/// may still be in force, so reading the row as unlocked would open an
/// account the application closed. A status the example does not write is an
/// error too, not a guest, and so is a `status_cause` that does not decode.
///
/// The cause is the one `suspend_user` wrote. A row with none (written
/// before the column existed) reads by its status: a suspension as
/// [`StatusCause::unspecified`], which no eligibility check admits; a
/// pending row as [`StatusCause::Verification`]; a terminated or archived
/// row as [`StatusCause::Closure`].
pub(super) fn entity_state_from_db(
    clock: &dyn Clock,
    status: &str,
    status_cause: Option<&str>,
    locked_until: Option<&str>,
) -> Result<EntityState, BackendError> {
    let now = clock.now();
    let stored_cause = status_cause
        .map(|text| {
            serde_json::from_str::<StatusCause>(text).map_err(|e| {
                BackendError::Backend(format!("users.status_cause does not decode: {e}"))
            })
        })
        .transpose()?;
    let cause = |by_status: StatusCause| stored_cause.clone().unwrap_or(by_status);

    // A locked_until in the future takes priority over the status column.
    if let Some(until_str) = locked_until {
        // The column holds the reading an end is stored as; the latest
        // reading stands for an end that never comes.
        let until = Until::from_timestamp(Timestamp::parse_rfc3339(until_str).map_err(|e| {
            BackendError::Backend(format!(
                "users.locked_until is not an RFC 3339 timestamp: {e}"
            ))
        })?);
        if until > Until::At(now) {
            // `locked_until` is written by `suspend_user` alone: a timed
            // suspension, with the cause the caller gave.
            return Ok(EntityState::Suspended(StatusDetail {
                cause: cause(StatusCause::unspecified()),
                reason: "account suspended".into(),
                since: now,
                until: Some(until),
            }));
        }
        // A timed suspension (`suspend_user` with an end time) keeps its
        // status; once the end has passed it no longer holds.
        if status == "suspended" {
            return Ok(EntityState::Active);
        }
    }

    Ok(match status {
        "active" => EntityState::Active,
        "candidate" => EntityState::Candidate,
        "pending" => EntityState::Pending(StatusDetail {
            cause: cause(StatusCause::Verification),
            reason: "account pending activation".into(),
            since: now,
            until: None,
        }),
        "suspended" => EntityState::Suspended(StatusDetail {
            cause: cause(StatusCause::unspecified()),
            reason: "account suspended".into(),
            since: now,
            until: None,
        }),
        "terminated" => EntityState::Terminated(StatusDetail {
            cause: cause(StatusCause::Closure),
            reason: "account terminated".into(),
            since: now,
            until: None,
        }),
        "archived" => EntityState::Archived(StatusDetail {
            cause: cause(StatusCause::Closure),
            reason: "account archived".into(),
            since: now,
            until: None,
        }),
        "guest" => EntityState::Guest,
        other => {
            return Err(BackendError::Backend(format!(
                "users.status is not a known status: {other:?}"
            )));
        }
    })
}
