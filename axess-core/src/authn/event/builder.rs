//! [`AuthEventBuilder`]: ergonomic construction of [`super::AuthEvent`].
//!
//! Pulled sideways from `event.rs` because the builder is ~280 lines of
//! its own, bigger than every other concern in the event surface
//! combined. Kept inside the `event` module so `pub use` at the parent
//! re-export site preserves the existing
//! `axess_core::authn::event::AuthEventBuilder` import path.

use super::{AuditContext, AuthEvent, AuthEventStatus, AuthEventType, AuthFailureReason};
use crate::authn::factor::FactorKind;
use crate::authn::ids::{DeviceId, TenantId, UserId};
use crate::session::id::SessionKey;
use axess_clock::Timestamp;
use std::net::IpAddr;

/// Builder for constructing [`AuthEvent`] records ergonomically.
///
/// # Example
///
/// ```
/// use axess_core::authn::event::{AuthEventBuilder, AuthEventType};
/// use axess_identity::testing::{tenant, user};
///
/// let event = AuthEventBuilder::success(AuthEventType::Authenticated)
///     .attributed_to(&user("alice"), &tenant("acme"))
///     .with_ip("203.0.113.7".parse().unwrap())
///     .with_user_agent("Mozilla/5.0")
///     .with_request_id("req-7f3a")
///     .build();
///
/// // `event` is now an `AuthEvent` ready to hand to an audit sink.
/// # assert_eq!(event.event_type, AuthEventType::Authenticated);
/// ```
pub struct AuthEventBuilder {
    user_id: Option<UserId>,
    tenant_id: Option<TenantId>,
    event_type: AuthEventType,
    event_status: AuthEventStatus,
    session_key: Option<SessionKey>,
    factor_kind: Option<FactorKind>,
    ip_address: Option<IpAddr>,
    ip_source: super::IpSource,
    trace_id: Option<String>,
    user_agent: Option<String>,
    request_id: Option<String>,
    geo_country: Option<String>,
    error: Option<AuthFailureReason>,
    actor_id: Option<UserId>,
    device_id: Option<DeviceId>,
    factors_completed: Vec<(FactorKind, i64)>,
}

impl AuthEventBuilder {
    /// Create a builder accepting optional attribution.
    ///
    /// Most call sites want [`attributed`](Self::attributed) (user + tenant
    /// known) or [`unattributed`](Self::unattributed) (pre-auth failure
    /// with no resolved principal). Use `new` when attribution is
    /// conditional: e.g. a session may or may not have resolved its
    /// tenant and you want to pass what you have.
    pub fn new(
        user_id: Option<UserId>,
        tenant_id: Option<TenantId>,
        event_type: AuthEventType,
        event_status: AuthEventStatus,
    ) -> Self {
        Self {
            user_id,
            tenant_id,
            event_type,
            event_status,
            session_key: None,
            factor_kind: None,
            ip_address: None,
            ip_source: super::IpSource::Unknown,
            trace_id: None,
            user_agent: None,
            request_id: None,
            geo_country: None,
            error: None,
            actor_id: None,
            device_id: None,
            factors_completed: Vec::new(),
        }
    }

    /// Convenience constructor for events with known user + tenant.
    ///
    /// This is the common case: authenticated actions, logout of an
    /// established session, factor verification against a resolved user.
    pub fn attributed(
        user_id: UserId,
        tenant_id: TenantId,
        event_type: AuthEventType,
        event_status: AuthEventStatus,
    ) -> Self {
        Self::new(Some(user_id), Some(tenant_id), event_type, event_status)
    }

    /// Convenience constructor for events emitted before a principal is
    /// resolved: failed login for an unknown user, OAuth callback with a
    /// malformed subject, rate-limit denial on anonymous input, etc.
    ///
    /// The resulting audit row has no user or tenant attribution; the
    /// [`event_type`](AuthEventType) plus any error/context fields carry
    /// the diagnostic information.
    pub fn unattributed(event_type: AuthEventType, event_status: AuthEventStatus) -> Self {
        Self::new(None, None, event_type, event_status)
    }

    /// Start a `Failure`-status builder for `event_type`.
    ///
    /// Hoisting the status into the verb means it can no longer be
    /// silently swapped with `event_type`: a positional bug the older
    /// `attributed(user, tenant, type, status)` shape allowed. Pair
    /// with [`attributed_to`](Self::attributed_to) when both ids are
    /// available, or pipe directly to one of the [`with_*`](Self) setters.
    ///
    /// # Example
    /// ```
    /// # use axess_core::authn::event::{AuthEventBuilder, AuthEventType};
    /// # use axess_core::authn::ids::{UserId, TenantId};
    /// # let user_id = axess_identity::testing::user("u1");
    /// # let tenant_id = axess_identity::testing::tenant("t1");
    /// let event = AuthEventBuilder::failure(AuthEventType::FactorVerified)
    ///     .attributed_to(&user_id, &tenant_id);
    /// ```
    pub fn failure(event_type: AuthEventType) -> Self {
        Self::new(None, None, event_type, AuthEventStatus::Failure)
    }

    /// Start a `Success`-status builder for `event_type`.
    ///
    /// Mirrors [`failure`](Self::failure): the same anti-positional-swap
    /// motivation applies to success rows (an audit emitter that
    /// accidentally records `Success` on a failure path is, if anything,
    /// a more pernicious bug since it silently launders the failure into
    /// the SOC dashboard).
    pub fn success(event_type: AuthEventType) -> Self {
        Self::new(None, None, event_type, AuthEventStatus::Success)
    }

    /// Start a `Locked`-status builder for `event_type`.
    ///
    /// A lockout is not an ordinary failure. It is the outcome a SOC
    /// dashboard counts separately from a wrong password, because a run of
    /// them is the signature of a brute-force attempt rather than a user
    /// who mistyped, and because an account that is locked is in a state
    /// an operator may have to clear.
    ///
    /// The four call sites that record one used
    /// `failure(..).with_error("locked")`, which put the outcome in a free
    /// text field and left [`AuthEventStatus::Locked`] unreachable: the
    /// variant existed for exactly this and nothing ever set it. Querying
    /// it meant matching a string, and a string nothing enforced.
    pub fn locked(event_type: AuthEventType) -> Self {
        Self::new(None, None, event_type, AuthEventStatus::Locked)
    }

    /// Attach both user and tenant attribution in one call.
    ///
    /// Takes refs and clones internally so call sites avoid the
    /// `(user_id.clone(), tenant_id.clone())` boilerplate that the
    /// earlier `attributed(user, tenant, ...)` constructor required.
    /// Both ids are `Arc<str>`-backed so the clone is cheap; the win
    /// is purely about call-site noise.
    pub fn attributed_to(mut self, user_id: &UserId, tenant_id: &TenantId) -> Self {
        self.user_id = Some(*user_id);
        self.tenant_id = Some(*tenant_id);
        self
    }

    /// Attach optional user and tenant attribution.
    ///
    /// Companion to [`attributed_to`](Self::attributed_to) for sites
    /// where attribution is conditional: e.g. an OAuth callback's
    /// `subject` may or may not parse as a typed `UserId`, the local
    /// tenant may not be resolved yet, or a logout for a session
    /// missing its tenant attribution. Pass `None` for either field
    /// to leave it unset; pass `Some(&id)` to set it (cloned
    /// internally).
    ///
    /// Use [`attributed_to`](Self::attributed_to) when both ids are
    /// known. Reach for the lower-level [`new`](Self::new) /
    /// [`unattributed`](Self::unattributed) constructors only when
    /// the partial-attribution shape doesn't fit either chainable.
    pub fn maybe_attributed_to(
        mut self,
        user_id: Option<&UserId>,
        tenant_id: Option<&TenantId>,
    ) -> Self {
        self.user_id = user_id.cloned();
        self.tenant_id = tenant_id.cloned();
        self
    }

    /// Name the event's session by its key
    /// ([`ReadOnlySession::session_key`](crate::session::extractor::ReadOnlySession::session_key)).
    pub fn with_session(mut self, session: SessionKey) -> Self {
        self.session_key = Some(session);
        self
    }

    /// Attach the factor kind involved.
    pub fn with_factor(mut self, kind: FactorKind) -> Self {
        self.factor_kind = Some(kind);
        self
    }

    /// Attach the client IP address.
    ///
    /// Takes an [`IpAddr`] rather than a string: this field is offered as
    /// SOC 2 and PCI-DSS evidence, and an evidence field that accepts
    /// arbitrary text accepts a forged one. Resolve the address with
    /// [`TrustedProxies::resolve`](crate::client_address::TrustedProxies::resolve)
    /// against the peer your server accepted, and pass `None` by simply
    /// not calling this where you have nothing trustworthy. The row's
    /// source is [`IpSource::Supplied`](super::IpSource::Supplied).
    pub fn with_ip(mut self, ip: IpAddr) -> Self {
        self.ip_address = Some(ip);
        // Whatever the caller resolved, by means the library cannot see.
        // `with_request_audit` records the provenance the edge resolved
        // instead.
        self.ip_source = super::IpSource::Supplied;
        self
    }

    /// Attach the user agent string, capped at
    /// [`MAX_USER_AGENT_BYTES`](super::MAX_USER_AGENT_BYTES) bytes.
    pub fn with_user_agent(mut self, ua: impl Into<String>) -> Self {
        self.user_agent = Some(super::cap_user_agent(ua.into()));
        self
    }

    /// Attach a request ID for log correlation.
    pub fn with_request_id(mut self, id: impl Into<String>) -> Self {
        self.request_id = Some(id.into());
        self
    }

    /// Attach a geo-IP country code (ISO 3166-1 alpha-2).
    pub fn with_geo_country(mut self, country: impl Into<String>) -> Self {
        self.geo_country = Some(country.into());
        self
    }

    /// Attach an error description for failed events.
    /// Takes an [`AuthFailureReason`] rather than a string, because this
    /// is the field a SOC dashboard groups by.
    ///
    /// Deliberately not `impl Into<_>`: that would keep string literals
    /// compiling, and a typo would then land in
    /// [`Other`](AuthFailureReason::Other) silently, which is the defect
    /// this type removes. Free text is still available, by naming
    /// `AuthFailureReason::Other` where you mean it.
    pub fn with_error(mut self, reason: AuthFailureReason) -> Self {
        self.error = Some(reason);
        self
    }

    /// Attach the administrator identity that initiated the action on the
    /// subject's behalf. Use on impersonation, suspension, activation, and
    /// admin-initiated password / factor reset events. Leave unset for
    /// self-service actions.
    pub fn with_actor(mut self, actor: UserId) -> Self {
        self.actor_id = Some(actor);
        self
    }

    /// Attach the [`DeviceId`] that originated this event.
    ///
    /// Required on every `Device*` [`AuthEventType`] variant: emitting
    /// e.g. `DeviceFirstSeen` without a `device_id` is an integrity
    /// violation. Optional on the auth-flow types
    /// (`Authenticated` / `LoginAttempt` / etc.) where the device
    /// subsystem may or may not have resolved a row by event time.
    pub fn with_device(mut self, device: DeviceId) -> Self {
        self.device_id = Some(device);
        self
    }

    /// Append a verified factor, with the time it was verified, to the
    /// `factors_completed` list. Call once per factor that was verified to
    /// reach the authenticated state, in completion order. The library does
    /// this automatically for the `Authenticated` event emitted by
    /// `complete_factor_step`.
    pub fn with_factors_completed(
        mut self,
        kind: FactorKind,
        completed_at: axess_clock::Timestamp,
    ) -> Self {
        self.factors_completed
            .push((kind, completed_at.unix_micros()));
        self
    }

    /// Stamp the builder with the audit record of the request it records:
    /// the client address the edge resolved and how, the user agent, the
    /// request and trace ids, the session, and the administrator
    /// impersonating its user.
    ///
    /// This is the way to enrich an event a request writes: take the
    /// request's [`RequestAudit`](super::RequestAudit) once and pass it
    /// here. A record carrying an impersonator names them as the actor of an
    /// event that set none itself, so an action taken under impersonation
    /// is never recorded as the user's own.
    pub fn with_request_audit(self, audit: &super::RequestAudit) -> Self {
        self.with_recorded_context(audit.record())
    }

    /// Stamp the builder with a stored [`AuditContext`], as it was: to
    /// replay a record kept from an earlier request, or one read back from
    /// storage. Its address and its source are taken together, so a record
    /// with no address leaves the event's own (none, `unknown`, or what
    /// [`with_ip`](Self::with_ip) set) in place.
    ///
    /// A context carrying an impersonator names them as the actor of an
    /// event that set none itself, as
    /// [`with_request_audit`](Self::with_request_audit) does.
    pub fn with_recorded_context(mut self, ctx: &AuditContext) -> Self {
        if self.actor_id.is_none() {
            self.actor_id = ctx.impersonator;
        }
        if let Some(ip) = &ctx.ip_address {
            self.ip_address = Some(*ip);
            self.ip_source = ctx.ip_source;
        }
        if let Some(ua) = &ctx.user_agent {
            self.user_agent = Some(super::cap_user_agent(ua.clone()));
        }
        if let Some(tid) = &ctx.trace_id {
            self.trace_id = Some(tid.clone());
        }
        if let Some(rid) = &ctx.request_id {
            self.request_id = Some(rid.clone());
        }
        if let Some(geo) = &ctx.geo_country {
            self.geo_country = Some(geo.clone());
        }
        // A session the caller attached with `with_session` stands; the
        // context's fills the field otherwise. Both are keys, so nothing is
        // parsed and nothing can be dropped on the way.
        if self.session_key.is_none() {
            self.session_key = ctx.session_key;
        }
        self
    }

    /// Consume the builder and produce an [`AuthEvent`] timestamped with the
    /// system clock.
    ///
    /// Code that holds a [`Clock`](axess_clock::Clock) or a `now` calls
    /// [`build_at`](Self::build_at) instead, so the event time follows the
    /// injected time.
    pub fn build(self) -> AuthEvent {
        // A host clock outside the range of a reading reads as the nearer
        // end of the range.
        let now = Timestamp::from_system_time(std::time::SystemTime::now());
        self.build_at(now)
    }

    /// Consume the builder and produce an [`AuthEvent`] with a specific timestamp.
    ///
    /// Use this with an injectable [`Clock`](axess_clock::Clock) for DST.
    /// The `Timestamp` is converted to epoch microseconds at the
    /// boundary so the resulting event is rkyv-archivable.
    pub fn build_at(self, event_time: Timestamp) -> AuthEvent {
        AuthEvent {
            user_id: self.user_id,
            tenant_id: self.tenant_id,
            session_key: self.session_key,
            event_type: self.event_type,
            event_status: self.event_status,
            event_time: event_time.unix_micros(),
            factor_kind: self.factor_kind,
            ip_address: self.ip_address,
            ip_source: self.ip_source,
            trace_id: self.trace_id,
            user_agent: self.user_agent,
            request_id: self.request_id,
            geo_country: self.geo_country,
            error: self.error,
            actor_id: self.actor_id,
            device_id: self.device_id,
            factors_completed: self.factors_completed,
        }
    }
}
