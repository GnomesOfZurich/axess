//! Identity-tier trait impls: `IdentityLookup`, `IdentityAuthnLog`,
//! `IdentityAdmin`.

use axess::Timestamp;
use axess::authn::{
    AuditOutcome, AuthEvent, EntityState, IpPolicy, LockoutPolicy, PasswordRules, StatusDetail,
    Tenant, TenantId, Throttle, ThrottleState, ThrottleSubject, User, UserId,
    ensure_user_id_not_reserved,
};
use sqlx::Row;
use tracing::debug;
use uuid::Uuid;

use super::{BackendError, OurBackend, entity_state_from_db, tenant_from_row, user_from_row};

impl OurBackend {
    /// The lockout policy of every tenant: five failures, then fifteen
    /// minutes, with the strict profile's throttle, which the service built
    /// under that profile holds on this policy anyway. The counter
    /// statements below read it too, since a failure is counted by user,
    /// not by tenant.
    pub fn lockout_policy(&self) -> LockoutPolicy {
        axess::profile::SecurityProfile::Strict
            .values()
            .lockout_policy(LockoutPolicy {
                max_attempts: 5,
                duration: Some(std::time::Duration::from_secs(15 * 60)),
                ..LockoutPolicy::default()
            })
    }
}

impl axess::authn::IdentityLookup for OurBackend {
    type Error = BackendError;

    async fn find_user(
        &self,
        identifier: &str,
        tenant_id: &TenantId,
    ) -> Result<Option<User>, Self::Error> {
        let row = sqlx::query(
            "SELECT id, tenant_id, identifier, display_name, status, status_cause, failed_attempts,
                    locked_until, webauthn_id, created_by, created_at, updated_by, updated_at
             FROM users
             WHERE tenant_id = ?1 AND identifier = ?2",
        )
        .bind(tenant_id.to_string())
        .bind(identifier)
        .fetch_optional(self.pool())
        .await?;

        row.map(|r| user_from_row(self.clock(), &r)).transpose()
    }

    async fn get_user(&self, user_id: &UserId) -> Result<Option<User>, Self::Error> {
        let row = sqlx::query(
            "SELECT id, tenant_id, identifier, display_name, status, status_cause, failed_attempts,
                    locked_until, webauthn_id, created_by, created_at, updated_by, updated_at
             FROM users
             WHERE id = ?1",
        )
        .bind(user_id.to_string())
        .fetch_optional(self.pool())
        .await?;

        row.map(|r| user_from_row(self.clock(), &r)).transpose()
    }

    async fn get_tenant(&self, tenant_id: &TenantId) -> Result<Option<Tenant>, Self::Error> {
        let row = sqlx::query(
            "SELECT id, identifier, name, status,
                    created_by, created_at, updated_by, updated_at
             FROM tenants WHERE id = ?1",
        )
        .bind(tenant_id.to_string())
        .fetch_optional(self.pool())
        .await?;

        row.map(|r| tenant_from_row(self.clock(), &r)).transpose()
    }

    async fn get_user_tenant(&self, user_id: &UserId) -> Result<Option<TenantId>, Self::Error> {
        // Only the tenant column: the session validator asks on every request
        // and needs nothing else about the user.
        let tenant: Option<String> =
            sqlx::query_scalar("SELECT tenant_id FROM users WHERE id = ?1")
                .bind(user_id.to_string())
                .fetch_optional(self.pool())
                .await?;
        tenant
            .map(|t| {
                TenantId::try_new(t.as_str()).map_err(|e| {
                    BackendError::Backend(format!("users.tenant_id is not a valid TenantId: {e}"))
                })
            })
            .transpose()
    }

    async fn find_tenant(&self, identifier: &str) -> Result<Option<Tenant>, Self::Error> {
        let row = sqlx::query(
            "SELECT id, identifier, name, status,
                    created_by, created_at, updated_by, updated_at
             FROM tenants WHERE identifier = ?1",
        )
        .bind(identifier)
        .fetch_optional(self.pool())
        .await?;

        row.map(|r| tenant_from_row(self.clock(), &r)).transpose()
    }

    async fn default_tenant(&self) -> Result<Tenant, Self::Error> {
        let row = sqlx::query(
            "SELECT id, identifier, name, status,
                    created_by, created_at, updated_by, updated_at
             FROM tenants WHERE id <> ?1 ORDER BY rowid LIMIT 1",
        )
        // The schema inserts the reserved system tenant first.
        .bind(TenantId::SYSTEM_STR)
        .fetch_one(self.pool())
        .await?;

        tenant_from_row(self.clock(), &row)
    }

    async fn account_status(&self, user_id: &UserId) -> Result<EntityState, Self::Error> {
        let row = sqlx::query("SELECT status, status_cause, locked_until FROM users WHERE id = ?1")
            .bind(user_id.to_string())
            .fetch_optional(self.pool())
            .await?;

        Ok(match row {
            None => EntityState::Guest,
            Some(r) => {
                let status: String = r.get("status");
                let status_cause: Option<String> = r.get("status_cause");
                let locked_until: Option<String> = r.get("locked_until");
                entity_state_from_db(
                    self.clock(),
                    &status,
                    status_cause.as_deref(),
                    locked_until.as_deref(),
                )?
            }
        })
    }

    // One policy for every tenant; a multi-tenant deployment reads its
    // tenant table here.
    fn lockout_policy_for_tenant(&self, _: &TenantId) -> LockoutPolicy {
        self.lockout_policy()
    }

    async fn password_rules_for_tenant(&self, _: &TenantId) -> Result<PasswordRules, Self::Error> {
        Ok(PasswordRules::default())
    }

    async fn ip_policy_for_tenant(&self, _: &TenantId) -> Result<IpPolicy, Self::Error> {
        Ok(IpPolicy::default())
    }
}

/// The SQL condition under which a stored failure count is fresh, that is
/// replaced by one on the next failure, in terms of the bind parameters
/// [`FreshBounds`] supplies: `?3` the start of the attempt window, `?4` the
/// limit, `?5` the time a timed lockout started by must have ended (NULL when
/// the policy's lockout is indefinite).
///
/// A count under the limit is fresh once its last failure is older than the
/// window. A count at the limit is fresh only when a timed lockout has run
/// out: the window bounds how long failures accumulate and must not end a
/// lockout that is indefinite or longer than the window.
///
/// A macro rather than a `const` so the statements that use it stay string
/// literals, which is what `sqlx::query` accepts without an audit marker.
macro_rules! fresh_count {
    () => {
        "(last_failed_at IS NULL
          OR (last_failed_at < ?3 AND failed_attempts < ?4)
          OR (failed_attempts >= ?4 AND ?5 IS NOT NULL AND last_failed_at <= ?5))"
    };
}

/// The bind values behind `fresh_count!`, computed once per statement from
/// the clock and the policy in force.
struct FreshBounds {
    now: Timestamp,
    /// `?3`: a failure before this is outside the attempt window.
    window_start: String,
    /// `?4`: the policy's effective limit.
    max_attempts: i64,
    /// `?5`: a lockout whose last failure is at or before this has ended;
    /// `None` for an indefinite lockout.
    lock_ended_by: Option<String>,
}

impl FreshBounds {
    fn at(now: Timestamp, policy: &axess::authn::LockoutPolicy) -> Self {
        // A span too long for a date gets the reading its length asks for:
        // no failure is older than such a window, and no lockout of such a
        // duration has ended. The window then starts at the earliest
        // instant and the lockout is indefinite, instead of a panic or a
        // bound of one hour the policy never asked for.
        let back = |d: std::time::Duration| {
            axess::SignedDuration::try_from(d)
                .ok()
                .and_then(|d| now.checked_sub(d))
        };
        Self {
            now,
            window_start: failure_time(back(policy.attempt_window).unwrap_or(Timestamp::MIN)),
            max_attempts: i64::from(policy.effective_max_attempts()),
            lock_ended_by: policy.duration.and_then(back).map(failure_time),
        }
    }
}

// ANCHOR: authn_log
impl axess::authn::IdentityAuthnLog for OurBackend {
    async fn record_event(&self, event: AuthEvent) -> Result<AuditOutcome, Self::Error> {
        let event_id = Uuid::new_v4().to_string();
        // Unresolved attribution (pre-auth failures, malformed OAuth claims)
        // persists as NULL so audit queries can distinguish "we don't know"
        // from a real principal. The schema's `user_id` / `tenant_id`
        // columns allow NULL for this reason.
        let user_id: Option<String> = event.user_id.as_ref().map(|u| u.to_string());
        let tenant_id: Option<String> = event.tenant_id.as_ref().map(|t| t.to_string());
        // The session's key, 64 hexadecimal characters: the name the session
        // table and the registry give the session, not the cookie's value.
        let session_id = event.session_key.map(|key| key.to_string());
        let event_type = event.event_type.to_string();
        let event_status = event.event_status.to_string();
        let event_time = Timestamp::from_unix_micros(event.event_time)
            .expect("event_time micros in range")
            .to_rfc3339_numeric_offset();
        let factor_kind = event.factor_kind.as_ref().map(|k| k.as_str().to_string());
        let ip_address = event.ip_address.map(|ip| ip.to_string());
        let ip_source = event.ip_source.as_str();
        let user_agent = event.user_agent.as_deref().map(|s| s.to_string());
        let request_id = event.request_id.as_deref().map(|s| s.to_string());
        let trace_id = event.trace_id.as_deref().map(|s| s.to_string());
        let geo_country = event.geo_country.as_deref().map(|s| s.to_string());
        let error = event.error.as_ref().map(|r| r.as_str().to_string());

        sqlx::query(
            "INSERT INTO auth_events
             (id, user_id, tenant_id, session_id, event_type, event_status, event_time,
              factor_kind, ip_address, ip_source, user_agent, request_id, trace_id,
              geo_country, error)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        )
        .bind(&event_id)
        .bind(&user_id)
        .bind(&tenant_id)
        .bind(&session_id)
        .bind(&event_type)
        .bind(&event_status)
        .bind(&event_time)
        .bind(&factor_kind)
        .bind(&ip_address)
        .bind(ip_source)
        .bind(&user_agent)
        .bind(&request_id)
        .bind(&trace_id)
        .bind(&geo_country)
        .bind(&error)
        .execute(self.pool())
        .await?;

        debug!(
            event_type = %event_type,
            event_status = %event_status,
            user_id = user_id.as_deref().unwrap_or("<unattributed>"),
            "auth event recorded"
        );
        // This example writes every event. A sink that needs to protect
        // its storage under a flood of unauthenticated login attempts
        // returns `AuditOutcome::Shed` instead, on a criterion that does
        // not depend on the identifier.
        Ok(AuditOutcome::Recorded)
    }

    async fn record_failed_attempt(
        &self,
        user_id: &UserId,
        policy: &LockoutPolicy,
    ) -> Result<u32, Self::Error> {
        // One statement: the increment and the read cannot be separated by
        // a concurrent failure. A failure older than the policy's window
        // starts the count again instead of adding to it, unless the count
        // is at the limit: then only an ended timed lockout starts it over.
        let bounds = FreshBounds::at(self.clock().now(), policy);
        let row = sqlx::query(concat!(
            "UPDATE users
             SET failed_attempts = CASE WHEN ",
            fresh_count!(),
            " THEN 1 ELSE failed_attempts + 1 END,
                 last_failed_at = ?2
             WHERE id = ?1
             RETURNING failed_attempts"
        ))
        .bind(user_id.to_string())
        .bind(failure_time(bounds.now))
        .bind(bounds.window_start)
        .bind(bounds.max_attempts)
        .bind(bounds.lock_ended_by)
        .fetch_one(self.pool())
        .await?;

        let count: i64 = row.get("failed_attempts");
        Ok(count as u32)
    }

    async fn reserve_attempt(
        &self,
        user_id: &UserId,
        policy: &axess::authn::LockoutPolicy,
    ) -> Result<Option<u32>, Self::Error> {
        // The test and the increment are one statement. The count is fresh
        // (replaced by one) when there is no failure, the last is older than
        // the attempt window and the count is under the limit, or a timed
        // lockout has run out; otherwise the guess is granted while the
        // count is under the limit. When no row is updated the account is at
        // its limit and the guess is refused, so parallel guesses cannot
        // pass it, and the window alone never frees it: an indefinite
        // lockout, or one longer than the window, outlives the window.
        let bounds = FreshBounds::at(self.clock().now(), policy);
        let row = sqlx::query(concat!(
            "UPDATE users
             SET failed_attempts = CASE WHEN ",
            fresh_count!(),
            " THEN 1 ELSE failed_attempts + 1 END,
                 last_failed_at = ?2
             WHERE id = ?1
               AND (",
            fresh_count!(),
            " OR failed_attempts < ?4)
             RETURNING failed_attempts"
        ))
        .bind(user_id.to_string())
        .bind(failure_time(bounds.now))
        .bind(bounds.window_start)
        .bind(bounds.max_attempts)
        .bind(bounds.lock_ended_by)
        .fetch_optional(self.pool())
        .await?;
        Ok(row.map(|row| row.get::<i64, _>("failed_attempts") as u32))
    }

    async fn release_attempt(&self, user_id: &UserId) -> Result<(), Self::Error> {
        sqlx::query(
            "UPDATE users
             SET last_failed_at = CASE WHEN failed_attempts <= 1 THEN NULL ELSE last_failed_at END,
                 failed_attempts = MAX(failed_attempts - 1, 0)
             WHERE id = ?1",
        )
        .bind(user_id.to_string())
        .execute(self.pool())
        .await?;
        Ok(())
    }

    async fn failed_attempts(
        &self,
        user_id: &UserId,
        policy: &LockoutPolicy,
    ) -> Result<(u32, Option<Timestamp>), Self::Error> {
        let row = sqlx::query("SELECT failed_attempts, last_failed_at FROM users WHERE id = ?1")
            .bind(user_id.to_string())
            .fetch_optional(self.pool())
            .await?;
        let Some(row) = row else {
            return Ok((0, None));
        };
        let count: i64 = row.get("failed_attempts");
        let last: Option<String> = row.get("last_failed_at");
        let last = last
            .as_deref()
            .and_then(|s| Timestamp::parse_rfc3339(s).ok());
        // Failures older than the window have expired, as in the increment,
        // while the count is under the limit. At the limit the raw count and
        // time are returned so the library derives the lockout's end from
        // the policy's duration rather than from the window.
        // A window too long for a date is one no failure is older than.
        let now = self.clock().now();
        let expired = |t: Timestamp| {
            axess::SignedDuration::try_from(policy.attempt_window)
                .is_ok_and(|window| now.since(t) > window)
        };
        let count = u32::try_from(count).unwrap_or(u32::MAX);
        let under_limit = count < policy.effective_max_attempts();
        if under_limit && last.is_some_and(expired) {
            return Ok((0, None));
        }
        Ok((count, last))
    }

    async fn throttle_state(
        &self,
        key: &ThrottleSubject,
    ) -> Result<Option<ThrottleState>, Self::Error> {
        let row = sqlx::query(
            "SELECT failures, last_failure_at FROM login_throttle
             WHERE tenant_id = ?1 AND user_id = ?2 AND address = ?3",
        )
        .bind(key.tenant_id.to_string())
        .bind(key.user_id.to_string())
        .bind(throttle_address(key))
        .fetch_optional(self.pool())
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let failures: i64 = row.get("failures");
        let last: String = row.get("last_failure_at");
        let last_failure_at = Timestamp::parse_rfc3339(&last)
            .map_err(|e| BackendError::Backend(format!("login_throttle.last_failure_at: {e}")))?;
        Ok(Some(ThrottleState {
            failures: u32::try_from(failures).unwrap_or(u32::MAX),
            last_failure_at,
        }))
    }

    async fn record_throttle_failure(
        &self,
        key: &ThrottleSubject,
        throttle: &Throttle,
    ) -> Result<(), Self::Error> {
        let now = self.clock().now();
        // Rows older than twice the longest delay throttle nothing; sweeping
        // them on every record keeps the table at the size of the keys that
        // still matter, with no job to run. A bound too long for a date is
        // one no row is older than, as the library reads it: nothing is
        // swept and no key starts over, where a bound of one hour would
        // have let a guesser wait it out.
        let forget_before = axess::SignedDuration::try_from(throttle.forget_after())
            .ok()
            .and_then(|keep| now.checked_sub(keep));
        if let Some(bound) = forget_before {
            sqlx::query("DELETE FROM login_throttle WHERE last_failure_at < ?1")
                .bind(failure_time(bound))
                .execute(self.pool())
                .await?;
        }
        let forget_before = failure_time(forget_before.unwrap_or(Timestamp::MIN));
        // One statement: the read and the increment cannot be separated by a
        // concurrent failure, so parallel guesses all count. A row the sweep
        // just missed (older than the bound by less than a tick) starts over
        // at one by the same bound.
        sqlx::query(
            "INSERT INTO login_throttle (tenant_id, user_id, address, failures, last_failure_at)
             VALUES (?1, ?2, ?3, 1, ?4)
             ON CONFLICT (tenant_id, user_id, address) DO UPDATE SET
                 failures = CASE WHEN login_throttle.last_failure_at < ?5
                                 THEN 1 ELSE login_throttle.failures + 1 END,
                 last_failure_at = ?4",
        )
        .bind(key.tenant_id.to_string())
        .bind(key.user_id.to_string())
        .bind(throttle_address(key))
        .bind(failure_time(now))
        .bind(&forget_before)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    async fn clear_throttle(&self, key: &ThrottleSubject) -> Result<(), Self::Error> {
        sqlx::query(
            "DELETE FROM login_throttle WHERE tenant_id = ?1 AND user_id = ?2 AND address = ?3",
        )
        .bind(key.tenant_id.to_string())
        .bind(key.user_id.to_string())
        .bind(throttle_address(key))
        .execute(self.pool())
        .await?;
        Ok(())
    }

    async fn reset_failed_attempts(&self, user_id: &UserId) -> Result<(), Self::Error> {
        sqlx::query("UPDATE users SET failed_attempts = 0, last_failed_at = NULL WHERE id = ?1")
            .bind(user_id.to_string())
            .execute(self.pool())
            .await?;
        Ok(())
    }

    // The example schema keeps no last-login column.
    async fn record_last_login(&self, _: &UserId, _: Timestamp) -> Result<(), Self::Error> {
        Ok(())
    }
}
// ANCHOR_END: authn_log

impl axess::authn::IdentityAdmin for OurBackend {
    async fn create_user(&self, user: User) -> Result<(), Self::Error> {
        // Every form that makes a user ends here, so no sign-up can take an
        // id the platform reserves.
        ensure_user_id_not_reserved(&user.id, &user.tenant_id)?;
        sqlx::query(
            "INSERT INTO users
                 (id, tenant_id, identifier, display_name, status, webauthn_id,
                  created_by, created_at, updated_by, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        )
        .bind(user.id.to_string())
        .bind(user.tenant_id.to_string())
        .bind(user.identifier.as_ref())
        .bind(user.display_name.as_ref())
        .bind(status_to_db(&user.status))
        .bind(user.webauthn_id.map(|handle| handle.to_string()))
        .bind(user.created_by.to_string())
        .bind(user.created_at.to_rfc3339_numeric_offset())
        .bind(user.updated_by.to_string())
        .bind(user.updated_at.to_rfc3339_numeric_offset())
        .execute(self.pool())
        .await?;
        Ok(())
    }

    async fn create_tenant(&self, tenant: Tenant) -> Result<(), Self::Error> {
        sqlx::query(
            "INSERT INTO tenants
                 (id, identifier, name, status,
                  created_by, created_at, updated_by, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )
        .bind(tenant.id.to_string())
        .bind(tenant.identifier.as_ref())
        .bind(tenant.display_name.as_ref())
        .bind(status_to_db(&tenant.status))
        .bind(tenant.created_by.to_string())
        .bind(tenant.created_at.to_rfc3339_numeric_offset())
        .bind(tenant.updated_by.to_string())
        .bind(tenant.updated_at.to_rfc3339_numeric_offset())
        .execute(self.pool())
        .await?;
        Ok(())
    }

    async fn activate_user(&self, user_id: &UserId) -> Result<(), Self::Error> {
        // A timed suspension is `locked_until` and its cause is
        // `status_cause`, and the lockout reads the failed-attempt count and
        // time; all of them go, or the account stays locked, locks again on
        // its next failure, or reads a cause it no longer has.
        sqlx::query(
            "UPDATE users
             SET status = 'active', status_cause = NULL, locked_until = NULL,
                 failed_attempts = 0, last_failed_at = NULL
             WHERE id = ?1",
        )
        .bind(user_id.to_string())
        .execute(self.pool())
        .await?;
        Ok(())
    }

    async fn suspend_user(
        &self,
        user_id: &UserId,
        detail: StatusDetail,
    ) -> Result<(), Self::Error> {
        // The cause is written beside the status so it reads back as it was
        // given: a lockout a caller materialises stays a lockout, an
        // operator's hold stays an operator's.
        // An end is stored as a reading: one that never comes as the latest
        // reading, which reads back as never.
        let until = detail
            .until
            .map(|u| u.to_timestamp().to_rfc3339_numeric_offset());
        let cause = serde_json::to_string(&detail.cause)
            .map_err(|e| BackendError::Backend(format!("status cause does not encode: {e}")))?;
        sqlx::query(
            "UPDATE users SET status = 'suspended', status_cause = ?2, locked_until = ?3
             WHERE id = ?1",
        )
        .bind(user_id.to_string())
        .bind(cause)
        .bind(until)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Erase the user in one transaction: factor configs, passkey
    /// credential-id claims, auth methods, password history, the pending
    /// reset token and refresh tokens are deleted, audit rows keep their
    /// place with the user column cleared
    /// (the log outlives the account but no longer names it), and the user
    /// row goes last. A missing user is `RowNotFound`.
    ///
    /// Sessions are not touched here: the example's session store keeps
    /// them encrypted under a key this backend does not hold, with no user
    /// column to select on. They are ended by the caller that owns the
    /// registry: `RequestAuthnService::delete_user` ends the user's
    /// registered sessions and revokes their refresh tokens, then calls
    /// this, then writes the audit row. Call that, not this, to erase an
    /// account; this method alone leaves a signed-in session valid until
    /// its TTL.
    async fn delete_user(&self, user_id: &UserId) -> Result<(), Self::Error> {
        let id = user_id.to_string();
        let mut tx = self.pool().begin().await?;
        let found = sqlx::query("SELECT 1 FROM users WHERE id = ?1")
            .bind(&id)
            .fetch_optional(&mut *tx)
            .await?;
        if found.is_none() {
            return Err(sqlx::Error::RowNotFound.into());
        }
        for statement in [
            "DELETE FROM factor_configs WHERE user_id = ?1",
            "DELETE FROM fido2_credential_claims WHERE user_id = ?1",
            "DELETE FROM auth_methods WHERE user_id = ?1",
            "DELETE FROM password_history WHERE user_id = ?1",
            "DELETE FROM password_reset_tokens WHERE user_id = ?1",
            "DELETE FROM refresh_tokens WHERE user_id = ?1",
        ] {
            sqlx::query(statement).bind(&id).execute(&mut *tx).await?;
        }
        sqlx::query("UPDATE auth_events SET user_id = NULL WHERE user_id = ?1")
            .bind(&id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM users WHERE id = ?1")
            .bind(&id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// The oldest candidates first. The age is compared on the parsed
    /// timestamp, not the stored text, whose sub-second digits vary.
    async fn delete_candidates_created_before(
        &self,
        before: Timestamp,
        limit: usize,
    ) -> Result<Vec<User>, Self::Error> {
        let rows = sqlx::query(
            "SELECT id, tenant_id, identifier, display_name, status, status_cause, failed_attempts,
                    locked_until, webauthn_id, created_by, created_at, updated_by, updated_at
             FROM users
             WHERE status = 'candidate'",
        )
        .fetch_all(self.pool())
        .await?;
        let mut expired = Vec::new();
        for row in &rows {
            let user = user_from_row(self.clock(), row)?;
            if user.created_at < before {
                expired.push(user);
            }
        }
        expired.sort_by_key(|u| u.created_at);
        expired.truncate(limit);
        for user in &expired {
            self.delete_user(&user.id).await?;
        }
        Ok(expired)
    }

    // Every passkey of a user carries one handle, so a stored handle is never
    // replaced: the update writes only where there is none, and the read
    // answers what the user holds after it, whichever registration stored it.
    async fn assign_webauthn_id(
        &self,
        user_id: &UserId,
        minted: uuid::Uuid,
    ) -> Result<Option<uuid::Uuid>, Self::Error> {
        sqlx::query("UPDATE users SET webauthn_id = ?2 WHERE id = ?1 AND webauthn_id IS NULL")
            .bind(user_id.to_string())
            .bind(minted.to_string())
            .execute(self.pool())
            .await?;
        let user = axess::authn::IdentityLookup::get_user(self, user_id).await?;
        Ok(user.and_then(|user| user.webauthn_id))
    }
}

fn status_to_db(status: &EntityState) -> &'static str {
    match status {
        EntityState::Active => "active",
        EntityState::Candidate => "candidate",
        EntityState::Pending(_) => "pending",
        EntityState::Suspended(_) => "suspended",
        EntityState::Terminated(_) => "terminated",
        EntityState::Archived(_) => "archived",
        EntityState::Guest => "guest",
    }
}

impl axess::authn::IdentityPasswordReset for OurBackend {
    async fn store_reset_token(
        &self,
        user_id: &UserId,
        token_hash: &str,
        expires_at: Timestamp,
        now: Timestamp,
        max_live: usize,
    ) -> Result<bool, Self::Error> {
        // One transaction: drop the user's expired tokens, count the live
        // ones, insert unless they are full. A new request never replaces a
        // live token. `IMMEDIATE` takes the write lock before the count, so a
        // second request waits for the first; a transaction that reads first
        // answers "database is locked" to one of the two.
        let mut tx = self.pool().begin_with("BEGIN IMMEDIATE").await?;
        let rows = sqlx::query(
            "SELECT token_hash, expires_at FROM password_reset_tokens WHERE user_id = ?1",
        )
        .bind(user_id.to_string())
        .fetch_all(&mut *tx)
        .await?;
        let mut live = 0usize;
        let mut present = false;
        for row in &rows {
            let hash: String = row.get("token_hash");
            let text: String = row.get("expires_at");
            let is_live = Timestamp::parse_rfc3339(&text).is_ok_and(|at| at > now);
            if is_live {
                live += 1;
                present |= hash == token_hash;
            } else {
                sqlx::query(
                    "DELETE FROM password_reset_tokens WHERE user_id = ?1 AND token_hash = ?2",
                )
                .bind(user_id.to_string())
                .bind(&hash)
                .execute(&mut *tx)
                .await?;
            }
        }
        if present {
            tx.commit().await?;
            return Ok(true);
        }
        if live >= max_live {
            tx.commit().await?;
            return Ok(false);
        }
        sqlx::query(
            "INSERT INTO password_reset_tokens (user_id, token_hash, expires_at)
             VALUES (?1, ?2, ?3)",
        )
        .bind(user_id.to_string())
        .bind(token_hash)
        .bind(expires_at.to_rfc3339_numeric_offset())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn verify_reset_token(
        &self,
        user_id: &UserId,
        token_hash: &str,
        now: Timestamp,
    ) -> Result<bool, Self::Error> {
        // One transaction: compare against each live token in constant time,
        // and on a match delete every token of the user. `IMMEDIATE` as in
        // `store_reset_token`: of two requests with one token the second
        // looks after the first has deleted it.
        let mut tx = self.pool().begin_with("BEGIN IMMEDIATE").await?;
        let matched = Self::any_live_match(&mut tx, user_id, token_hash, now).await?;
        if matched {
            sqlx::query("DELETE FROM password_reset_tokens WHERE user_id = ?1")
                .bind(user_id.to_string())
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(matched)
    }

    async fn check_reset_token(
        &self,
        user_id: &UserId,
        token_hash: &str,
        now: Timestamp,
    ) -> Result<bool, Self::Error> {
        let mut tx = self.pool().begin().await?;
        let matched = Self::any_live_match(&mut tx, user_id, token_hash, now).await?;
        tx.commit().await?;
        Ok(matched)
    }
}

impl OurBackend {
    /// Whether any live token of the user equals `token_hash`; every row is
    /// compared, in constant time each.
    async fn any_live_match(
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        user_id: &UserId,
        token_hash: &str,
        now: Timestamp,
    ) -> Result<bool, BackendError> {
        use subtle::ConstantTimeEq;
        let rows = sqlx::query(
            "SELECT token_hash, expires_at FROM password_reset_tokens WHERE user_id = ?1",
        )
        .bind(user_id.to_string())
        .fetch_all(&mut **tx)
        .await?;
        let mut found = subtle::Choice::from(0);
        for row in &rows {
            let stored: String = row.get("token_hash");
            let text: String = row.get("expires_at");
            let live = Timestamp::parse_rfc3339(&text).is_ok_and(|at| at > now);
            if live {
                found |= stored.as_bytes().ct_eq(token_hash.as_bytes());
            }
        }
        Ok(bool::from(found))
    }
}

/// Password-reuse prevention, a capability trait of its own beside
/// `IdentityAdmin`.
///
/// A backend with no reuse policy simply does not implement this trait;
/// the password-change flow is then unavailable to it at compile time,
/// rather than panicking on the first change a user makes.
impl axess::authn::IdentityPasswordHistory for OurBackend {
    async fn record_password_hash(&self, user_id: &UserId, hash: &str) -> Result<(), Self::Error> {
        // Idempotent on (user_id, hash): a re-recorded hash leaves the
        // earlier created_at untouched, which is fine for reuse-check
        // semantics (most-recent-N is a high-water mark, not a strict
        // ordering of unique insertions).
        sqlx::query(
            "INSERT INTO password_history (user_id, hash, created_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(user_id, hash) DO NOTHING",
        )
        .bind(user_id.to_string())
        .bind(hash)
        .bind(self.clock().now().to_rfc3339_numeric_offset())
        .execute(self.pool())
        .await?;
        Ok(())
    }

    async fn password_history(
        &self,
        user_id: &UserId,
        count: usize,
    ) -> Result<Vec<String>, Self::Error> {
        let rows = sqlx::query(
            "SELECT hash FROM password_history
              WHERE user_id = ?1
              ORDER BY created_at DESC
              LIMIT ?2",
        )
        .bind(user_id.to_string())
        .bind(count as i64)
        .fetch_all(self.pool())
        .await?;
        Ok(rows.into_iter().map(|r| r.get("hash")).collect())
    }
}

/// A failure time in the one fixed-width form the window comparison in
/// SQL sorts correctly as text.
fn failure_time(t: Timestamp) -> String {
    // Six digits of fraction at every reading, where the library's own text
    // writes the fewest that hold the value.
    let (date, hour, minute, second, nanos) = t.to_utc();
    format!(
        "{date}T{hour:02}:{minute:02}:{second:02}.{:06}Z",
        nanos / 1_000
    )
}

/// The `address` column of a throttle key: the address, or the empty string
/// for the account-only key, so it can take part in the primary key (SQLite
/// treats two NULLs as distinct there).
fn throttle_address(key: &ThrottleSubject) -> String {
    key.address.map(|ip| ip.to_string()).unwrap_or_default()
}
