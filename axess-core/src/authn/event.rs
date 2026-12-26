//! Authentication audit events.
//!
//! [`AuthEvent`] is emitted by the authentication service whenever a significant
//! action occurs. [`AuthEventBuilder`] provides ergonomic construction.
//! [`AuditContext`] enriches events with client metadata for compliance
//! (MiFID II record-keeping, GDPR).

use crate::{
    authn::{
        factor::FactorKind,
        ids::{DeviceId, TenantId, UserId},
    },
    session::id::SessionKey,
};
use serde::{Deserialize, Serialize};
use std::{fmt, net::IpAddr, str::FromStr};

// ── IpSource ──────────────────────────────────────────────────────────────────

/// How the client address of an audit row was arrived at: the stored form
/// of [`client_address::Source`](crate::client_address::Source), with the
/// value for a row that attributes no client.
///
/// Its four names are what audit rows hold, in a JSONL archive, a database
/// column and an rkyv archive, and they outlive the code: the variants keep
/// their order (rkyv numbers them by it), their serde names and their
/// default, so a row any release wrote reads back as the variant it was
/// written as. A rename here rewrites history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[serde(rename_all = "snake_case")]
pub enum IpSource {
    /// No client address is attributed to this row: a flow run through
    /// `AuthnService::without_client()` (axess's own: a session the session
    /// layer ends, an IdP back-channel logout, a provider change the
    /// follower made), a context built with `AuditContext::default()`, or a
    /// row a release before 0.21 wrote for a request that no address layer
    /// had resolved.
    #[default]
    Unknown,
    /// The peer the server accepted. See
    /// [`client_address::Source::Peer`](crate::client_address::Source::Peer).
    Peer,
    /// The forwarded chain. See
    /// [`client_address::Source::Forwarded`](crate::client_address::Source::Forwarded).
    Forwarded,
    /// The edge's own address source, or an address the application
    /// recorded itself. See
    /// [`client_address::Source::Supplied`](crate::client_address::Source::Supplied).
    Supplied,
}

impl IpSource {
    /// The wire string, for a database column or a log field: `unknown`,
    /// `peer`, `forwarded` or `supplied`, as the serde form writes it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Peer => "peer",
            Self::Forwarded => "forwarded",
            Self::Supplied => "supplied",
        }
    }
}

impl fmt::Display for IpSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<crate::client_address::Source> for IpSource {
    /// Each live source to its namesake.
    fn from(source: crate::client_address::Source) -> Self {
        match source {
            crate::client_address::Source::Peer => Self::Peer,
            crate::client_address::Source::Forwarded => Self::Forwarded,
            crate::client_address::Source::Supplied => Self::Supplied,
        }
    }
}

// ── AuditContext ──────────────────────────────────────────────────────────────

/// The most bytes of a `User-Agent` an audit row keeps. The header is set
/// by the client and reaches a database column, so it is bounded.
pub const MAX_USER_AGENT_BYTES: usize = 512;

/// `user_agent` limited to [`MAX_USER_AGENT_BYTES`] bytes, cut on a character
/// boundary, with `...` at the end, within the limit, when anything was cut
/// so a reader can tell a truncated value from a short one.
pub(crate) fn cap_user_agent(user_agent: String) -> String {
    const CUT: &str = "...";
    if user_agent.len() <= MAX_USER_AGENT_BYTES {
        return user_agent;
    }
    let mut end = MAX_USER_AGENT_BYTES - CUT.len();
    while !user_agent.is_char_boundary(end) {
        end -= 1;
    }
    let mut capped = user_agent;
    capped.truncate(end);
    capped.push_str(CUT);
    capped
}

/// Enriched context for audit events (compliance: MiFID II record-keeping, GDPR):
/// the stored record.
///
/// It is not an extractor. A request's record is the [`RequestAudit`] its
/// extractor builds from what the stack resolved, which
/// [`AuthnService::with_audit_context`](crate::authn::AuthnService::with_audit_context)
/// takes and [`AuthEventBuilder::with_request_audit`] stamps onto an event;
/// [`RequestAudit::record`] reads this stored form of it.
/// [`AuthEventBuilder::with_recorded_context`] replays a stored record as it
/// was. `AuditContext::default()` is the record of a row that attributes no
/// client: no address, and `ip_source` [`IpSource::Unknown`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuditContext {
    /// Client IP address, as the edge of the stack resolved it
    /// ([`client_address`](crate::client_address)). `None` where the row
    /// attributes no client.
    pub ip_address: Option<IpAddr>,
    /// How [`ip_address`](Self::ip_address) was arrived at.
    ///
    /// An address is not evidence on its own. This says whether it is the
    /// peer the server accepted, an entry walked out of a forwarded chain
    /// against a trusted peer, or a value an address source of the
    /// application's supplied
    /// ([`Edge::supplied`](crate::stack::Edge::supplied)), which axess
    /// cannot check. A row that says `supplied` where the rest say
    /// `forwarded` is worth a question. [`IpSource::Unknown`] says the row
    /// attributes no client, or was written before 0.7.0, which recorded no
    /// source.
    #[serde(default)]
    pub ip_source: IpSource,
    /// `User-Agent` header value, capped at [`MAX_USER_AGENT_BYTES`] bytes
    /// when read from a request.
    pub user_agent: Option<String>,
    /// Request ID for log correlation.
    ///
    /// Filled from the id the edge assigned
    #[cfg_attr(
        feature = "request-id",
        doc = "([`AssignedRequestId`](crate::middleware::request_id::AssignedRequestId))"
    )]
    #[cfg_attr(not(feature = "request-id"), doc = "(`AssignedRequestId`)")]
    /// under the `request-id` feature, and `None` without it or on an edge
    /// without request ids. The `X-Request-Id` header is not read directly:
    /// it is an ordinary request header that any caller can set, to any
    /// length, and this value goes into an audit row. To honour an id from
    /// an upstream proxy, enable `accept-client-id`, which validates the
    /// inbound value in the layer before it reaches here.
    pub request_id: Option<String>,
    /// W3C trace id, for correlating this event with a distributed trace.
    ///
    /// The request id ties an event to one service's logs; this ties it to
    /// the trace that crosses them, which is the thread an incident
    /// responder pulls. Filled from the edge's trace context
    #[cfg_attr(
        feature = "trace-context",
        doc = "([`Traceparent`](crate::middleware::trace_context::Traceparent))"
    )]
    #[cfg_attr(not(feature = "trace-context"), doc = "(`Traceparent`)")]
    /// under
    /// the `trace-context` feature, and `None` without it: the id lives inside
    /// a `traceparent` header that has to be parsed, and guessing at it
    /// would put a malformed value in a column meant for joining.
    pub trace_id: Option<String>,
    /// ISO 3166-1 alpha-2 country code derived from IP (if available).
    ///
    /// Requires an external geo-IP lookup; left as `None` when no resolver
    /// is configured.
    pub geo_country: Option<String>,
    /// The session the request ran under, by its key, for a session-scoped
    /// audit trail: the name the session table, the registry and the logs
    /// give the session, never the value its cookie carries.
    ///
    /// Stored as `session_id`, the field's name before 0.21. A context
    /// serialised by an earlier release holds the session id there; it reads
    /// as the key of that id ([`SessionKey::from_recorded`]).
    #[serde(
        rename = "session_id",
        default,
        deserialize_with = "SessionKey::deserialize_recorded_option"
    )]
    pub session_key: Option<SessionKey>,
    /// The administrator impersonating the session's user, when the request
    /// carries an impersonated session
    /// ([`ReadOnlySession::impersonator`](crate::session::extractor::ReadOnlySession::impersonator)).
    ///
    /// Every event built with this context names them as `actor_id` unless
    /// the event set an actor itself, so nothing done under impersonation
    /// is recorded as the user's own act.
    pub impersonator: Option<UserId>,
}

// ── AuthEventType ─────────────────────────────────────────────────────────────

/// Every authentication-related event name axess defines.
///
/// The enum is shared vocabulary, not a list of what axess emits. Axess
/// emits from its service layer, which is the part holding an
/// [`IdentityAuthnLog`](super::store::IdentityAuthnLog) to write through.
/// Three names are for glue the adopter implements and axess is not on the
/// call path for: `DeviceRevoked`, `DevicePurged` and
/// `DeviceFingerprintMismatch`. Four more axess emits on some paths and
/// leaves to the adopter on others: `MethodEnabled` and `MethodDisabled`
/// (axess writes them for the audited provider changes), `SessionExpired`
/// (axess writes it for the session layer's age caps) and
/// `DeviceTrustGranted` (`DeviceLifecycleService::grant_trust` writes it,
/// naming the user the device is trusted for, who claims a device that had
/// no owner; a level set through the store directly is the adopter's to
/// record).
/// They are declared here so every deployment spells them the same way and
/// a shared SIEM rule matches across adopters; each is marked below. See
/// `docs/production/audit-events.md`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub enum AuthEventType {
    /// Successful completion of all required authentication steps.
    Authenticated,
    /// Attempt to log in (may succeed or fail).
    LoginAttempt,
    /// Attempt to log out.
    LogoutAttempt,
    /// Successful verification of an authentication factor (e.g., password, TOTP).
    FactorVerified,
    /// Setup of a new authentication factor.
    FactorSetup,
    /// Enabling an authentication factor.
    FactorEnabled,
    /// Disabling an authentication factor.
    FactorDisabled,
    /// Enabling an authentication method. Emitted by the audited provider
    /// changes of the request-scoped authentication service (a reload that
    /// added or replaced a provider); any other method change is
    /// **adopter-emitted**.
    MethodEnabled,
    /// Disabling an authentication method. Emitted by the audited provider
    /// removals, and otherwise **adopter-emitted**, as
    /// [`MethodEnabled`](Self::MethodEnabled).
    MethodDisabled,
    /// A password reset was requested (token issued).
    PasswordResetRequested,
    /// A password reset was completed (new password set).
    PasswordReset,
    /// Session expired due to inactivity or policy. Emitted, with the
    /// status [`Expired`](AuthEventStatus::Expired), for a session the
    /// session layer ends because it outlived an absolute age cap, by the
    /// layer's audit sink
    /// ([`AuthnService::session_end_audit`](crate::authn::service::AuthnService::session_end_audit)).
    /// A session that idles out is **adopter-emitted:** its row's TTL
    /// removes it in the session store with no request on the call path,
    /// and `Refresh::run` takes no audit sink.
    SessionExpired,
    /// Session was explicitly invalidated (e.g., admin logout). Emitted by
    /// the `invalidate_session`, `invalidate_user_sessions` and
    /// `invalidate_other_sessions` methods of the request-scoped
    /// authentication service, which name the acting administrator (none
    /// for the system), by the back-channel logout handler's audit hook, and
    /// by the session layer's audit sink for a session the registry no
    /// longer holds or one it ends while its id rotates. A session ended by
    /// other means is the adopter's to record.
    SessionInvalidated,
    /// A signup was begun: its verification secret was minted and the
    /// account to create waits in the session, so no account is stored yet
    /// and a success row names the tenant and the session, not a user. A
    /// failure is a refused signup, its reason in the row.
    SignupStarted,
    /// A signup an earlier release began, whose `Candidate` account it
    /// created, was submitted again from the session that began it: a new
    /// secret was minted for that account and nothing was created.
    SignupResumed,
    /// A signup was completed: its account was created, already active (or,
    /// for a signup an earlier release began, activated), and the session
    /// authenticated.
    SignupCompleted,
    /// A user account was suspended by an admin or the system.
    AccountSuspended,
    /// A user account was activated (e.g., after suspension or signup verification).
    AccountActivated,
    /// A user account was erased by an administrator
    /// (`RequestAuthnService::delete_user`): the sessions and refresh tokens
    /// ended first, then the user and every row naming them.
    AccountDeleted,
    /// An admin assumed the identity of another user (impersonation).
    Impersonation,
    /// A request's fingerprint+cookie pair did not resolve to
    /// an existing `Device`; a new `Device` row was created at trust
    /// level `Unknown`. See [docs/production/audit-events.md](https://github.com/GnomesOfZurich/axess/blob/main/docs/production/audit-events.md#devicefirstseen-device_first_seen).
    DeviceFirstSeen,
    /// A `Device` transitioned from `Seen` → `Trusted` via a
    /// trust ceremony, user opt-in, or admin-driven assignment.
    /// Written by `DeviceLifecycleService::grant_trust`; a deployment that
    /// sets the level through the store writes the row itself.
    DeviceTrustGranted,
    /// A `Device` transitioned to `Revoked`. `error` carries
    /// the reason (`"user_action"`, `"refresh_family_revoked"`,
    /// `"admin"`, `"fingerprint_mismatch"`). **Adopter-emitted:**
    /// `revoke_device` and the refresh-family cascade take no audit sink.
    DeviceRevoked,
    /// A `Device` row was hard-deleted (retention sweep or
    /// Art 17 erasure). `device_id` is a tombstone; the row is gone.
    /// **Adopter-emitted:** the retention sweep is yours.
    DevicePurged,
    /// A new `DeviceBinding` was attached to a `Device`. Emitted by the
    /// device lifecycle when it adds a `WebAuthn` binding.
    DeviceBindingAdded,
    /// A request carried a valid `device_id` cookie but the
    /// recomputed `FingerprintHash` did not match. Always
    /// `Suspicious`: canonical cookie-replay signal. **Adopter-emitted:**
    /// it comes from your
    #[cfg_attr(
        feature = "device",
        doc = "[`DeviceResolver`](crate::device::DeviceResolver),"
    )]
    #[cfg_attr(not(feature = "device"), doc = "`DeviceResolver`,")]
    /// and axess never writes it.
    DeviceFingerprintMismatch,
    /// A device key was registered on a `Device` (`Success`), or a
    /// registration was refused (`Failure`, `error` carries the reason).
    DeviceKeyRegistered,
    /// A proof that says something about who sent it was refused. Always
    /// `Suspicious`: the caller holds what was copied from the device and
    /// not the key. Written when a proof answered the device's current
    /// challenge with a signature that is not its key's; when a keyed
    /// device's refresh token came with no proof, with one that is not a
    /// proof, or with one that is not the key's; when a request proof by
    /// the key came a second time; and when a request that held a session
    /// bound to the device carried a request proof by another key. A
    /// device that has no key writes none, whatever came with its token.
    DeviceKeyProofRefused,
    /// A session became bound to a device key: at a key registration, or at
    /// a factor verification on a request that proved the key.
    SessionKeyBound,
}

impl AuthEventType {
    /// Stable string representation for database storage.
    pub fn as_str(&self) -> &'static str {
        match self {
            AuthEventType::Authenticated => "authenticated",
            AuthEventType::LoginAttempt => "login_attempt",
            AuthEventType::LogoutAttempt => "logout_attempt",
            AuthEventType::FactorVerified => "factor_verified",
            AuthEventType::FactorSetup => "factor_setup",
            AuthEventType::FactorEnabled => "factor_enabled",
            AuthEventType::FactorDisabled => "factor_disabled",
            AuthEventType::MethodEnabled => "method_enabled",
            AuthEventType::MethodDisabled => "method_disabled",
            AuthEventType::PasswordResetRequested => "password_reset_requested",
            AuthEventType::PasswordReset => "password_reset",
            AuthEventType::SessionExpired => "session_expired",
            AuthEventType::SessionInvalidated => "session_invalidated",
            AuthEventType::SignupStarted => "signup_started",
            AuthEventType::SignupResumed => "signup_resumed",
            AuthEventType::SignupCompleted => "signup_completed",
            AuthEventType::AccountSuspended => "account_suspended",
            AuthEventType::AccountActivated => "account_activated",
            AuthEventType::AccountDeleted => "account_deleted",
            AuthEventType::Impersonation => "impersonation",
            AuthEventType::DeviceFirstSeen => "device_first_seen",
            AuthEventType::DeviceTrustGranted => "device_trust_granted",
            AuthEventType::DeviceRevoked => "device_revoked",
            AuthEventType::DevicePurged => "device_purged",
            AuthEventType::DeviceBindingAdded => "device_binding_added",
            AuthEventType::DeviceFingerprintMismatch => "device_fingerprint_mismatch",
            AuthEventType::DeviceKeyRegistered => "device_key_registered",
            AuthEventType::DeviceKeyProofRefused => "device_key_proof_refused",
            AuthEventType::SessionKeyBound => "session_key_bound",
        }
    }
}

impl FromStr for AuthEventType {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "authenticated" => Ok(AuthEventType::Authenticated),
            "login_attempt" => Ok(AuthEventType::LoginAttempt),
            "logout_attempt" => Ok(AuthEventType::LogoutAttempt),
            "factor_verified" => Ok(AuthEventType::FactorVerified),
            "factor_setup" => Ok(AuthEventType::FactorSetup),
            "factor_enabled" => Ok(AuthEventType::FactorEnabled),
            "factor_disabled" => Ok(AuthEventType::FactorDisabled),
            "method_enabled" => Ok(AuthEventType::MethodEnabled),
            "method_disabled" => Ok(AuthEventType::MethodDisabled),
            "password_reset_requested" => Ok(AuthEventType::PasswordResetRequested),
            "password_reset" => Ok(AuthEventType::PasswordReset),
            "session_expired" => Ok(AuthEventType::SessionExpired),
            "session_invalidated" => Ok(AuthEventType::SessionInvalidated),
            "signup_started" => Ok(AuthEventType::SignupStarted),
            "signup_resumed" => Ok(AuthEventType::SignupResumed),
            "signup_completed" => Ok(AuthEventType::SignupCompleted),
            "account_suspended" => Ok(AuthEventType::AccountSuspended),
            "account_activated" => Ok(AuthEventType::AccountActivated),
            "account_deleted" => Ok(AuthEventType::AccountDeleted),
            "impersonation" => Ok(AuthEventType::Impersonation),
            "device_first_seen" => Ok(AuthEventType::DeviceFirstSeen),
            "device_trust_granted" => Ok(AuthEventType::DeviceTrustGranted),
            "device_revoked" => Ok(AuthEventType::DeviceRevoked),
            "device_purged" => Ok(AuthEventType::DevicePurged),
            "device_binding_added" => Ok(AuthEventType::DeviceBindingAdded),
            "device_fingerprint_mismatch" => Ok(AuthEventType::DeviceFingerprintMismatch),
            "device_key_registered" => Ok(AuthEventType::DeviceKeyRegistered),
            "device_key_proof_refused" => Ok(AuthEventType::DeviceKeyProofRefused),
            "session_key_bound" => Ok(AuthEventType::SessionKeyBound),
            other => Err(format!("Unknown auth event type: {}", other)),
        }
    }
}

impl fmt::Display for AuthEventType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

// ── AuthEventStatus ───────────────────────────────────────────────────────────

/// Enumerates the possible outcomes for authentication events.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub enum AuthEventStatus {
    /// The event completed successfully.
    Success,
    /// The event failed (e.g., incorrect credentials).
    Failure,
    /// Blocked due to lockout.
    Locked,
    /// Failed due to expiry. Set by axess on the
    /// [`SessionExpired`](AuthEventType::SessionExpired) row of a session
    /// the session layer ended at an age cap; otherwise **adopter-set:**
    /// the other paths where it applies, such as `Refresh::run`, take no
    /// audit sink.
    Expired,
    /// Flagged as suspicious (e.g., anomaly detected). **Adopter-set:** its
    /// canonical producer is
    /// [`DeviceFingerprintMismatch`](AuthEventType::DeviceFingerprintMismatch),
    /// which comes from an adopter-implemented resolver.
    Suspicious,
}

impl AuthEventStatus {
    /// Stable string representation for database storage.
    pub fn as_str(&self) -> &'static str {
        match self {
            AuthEventStatus::Success => "success",
            AuthEventStatus::Failure => "failure",
            AuthEventStatus::Locked => "locked",
            AuthEventStatus::Expired => "expired",
            AuthEventStatus::Suspicious => "suspicious",
        }
    }
}

impl FromStr for AuthEventStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "success" => Ok(AuthEventStatus::Success),
            "failure" => Ok(AuthEventStatus::Failure),
            "locked" => Ok(AuthEventStatus::Locked),
            "expired" => Ok(AuthEventStatus::Expired),
            "suspicious" => Ok(AuthEventStatus::Suspicious),
            other => Err(format!("Unknown auth event status: {}", other)),
        }
    }
}

impl fmt::Display for AuthEventStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

// ── AuthEvent ─────────────────────────────────────────────────────────────────

/// A single authentication-related event for audit and analytics.
///
/// Emitted by the backend whenever a significant authentication action occurs.
/// Persisted via [`IdentityAuthnLog::record_event`](crate::authn::IdentityAuthnLog::record_event).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(from = "AuthEventWire")]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct AuthEvent {
    /// User associated with the event, if one has been resolved.
    ///
    /// `None` indicates attribution was not available at the moment the
    /// event fired: e.g. a failed login attempt for a non-existent user,
    /// or an OAuth callback with a malformed subject claim. Downstream
    /// audit schemas should store the `user_id` column as nullable
    /// (`user_id TEXT REFERENCES users(id)`).
    pub user_id: Option<UserId>,
    /// Tenant associated with the event, if one has been resolved.
    ///
    /// `None` when the tenant could not be identified at event time.
    /// Same storage guidance as `user_id`.
    pub tenant_id: Option<TenantId>,
    /// The session of a session-related event, by its key: the 64
    /// hexadecimal characters the session table, the registry and the logs
    /// name the session by. It is not a credential: no cookie carries it.
    /// An rkyv archive holds its 32 bytes.
    ///
    /// Stored as `session_id`, the field's name before 0.21: the serde form,
    /// and so a JSONL line or a column named after it, keeps that name, and
    /// an rkyv archive, which holds its fields by position, is unchanged. An
    /// event an earlier release stored holds the session id there; it reads
    /// as the key of that id ([`SessionKey::from_recorded`]), so two rows of
    /// one session carry one value whichever release wrote them.
    #[serde(rename = "session_id")]
    pub session_key: Option<SessionKey>,
    /// What happened.
    pub event_type: AuthEventType,
    /// Outcome of the event.
    pub event_status: AuthEventStatus,
    /// Timestamp when the event occurred, as `i64` epoch microseconds.
    ///
    /// Stored as `i64` rather than `Timestamp` so the event
    /// is rkyv-archivable end-to-end. Reconstruct as needed via
    /// `Timestamp::from_unix_micros(event_time)`.
    pub event_time: i64,
    /// Optional kind of factor involved.
    pub factor_kind: Option<FactorKind>,
    /// Optional client IP address.
    ///
    /// Typed rather than free text so a forged or malformed value cannot
    /// be stored at all. A request's row carries the address the edge of
    /// the stack resolved
    /// ([`TrustedProxies::resolve`](crate::client_address::TrustedProxies::resolve)
    /// against the peer the server accepted); it is `None` where the row
    /// attributes no client.
    pub ip_address: Option<std::net::IpAddr>,
    /// How [`ip_address`](Self::ip_address) was arrived at. See
    /// [`AuditContext::ip_source`].
    pub ip_source: IpSource,
    /// W3C trace id. See [`AuditContext::trace_id`].
    pub trace_id: Option<String>,
    /// Optional user agent string.
    pub user_agent: Option<String>,
    /// Optional request ID for log correlation (from `X-Request-Id`).
    pub request_id: Option<String>,
    /// Optional ISO 3166-1 alpha-2 country code derived from client IP.
    pub geo_country: Option<String>,
    /// Why the event failed, for failed events.
    ///
    /// Typed so a dashboard can group by it; see [`AuthFailureReason`].
    pub error: Option<AuthFailureReason>,
    /// Optional administrator who initiated the action on the subject's
    /// behalf, distinct from `user_id` (the subject of the event).
    ///
    /// Set on admin actions: impersonation start/stop, suspension,
    /// activation, password reset, factor reset. Without this field the
    /// admin's identity gets buried in `error` strings, making
    /// "show me everything user X did as admin" impossible.
    ///
    /// Recommended audit-table column: `actor_id TEXT REFERENCES users(id)`.
    /// Index it for forensic queries:
    /// `CREATE INDEX idx_auth_events_actor_id ON auth_events(actor_id);`.
    pub actor_id: Option<UserId>,
    /// Optional device that originated the request.
    ///
    /// Populated by the `device` feature for events whose call site
    /// has access to the resolved [`crate::authn::ids::DeviceId`].
    /// Always populated on `Device*` event types; populated on
    /// `Authenticated` / `LoginAttempt` / `LogoutAttempt` /
    /// `FactorVerified` / `SessionInvalidated` when the request was
    /// resolved through the device subsystem; `None` for out-of-band
    /// events with no request context (admin task runners, scheduled
    /// jobs).
    ///
    /// Recommended audit-table column:
    /// `device_id TEXT REFERENCES devices(id)`. Index for forensic
    /// queries that follow a device through its trust transitions:
    /// `CREATE INDEX idx_auth_events_device_id ON auth_events(device_id);`.
    /// `Device*` events with `device_id IS NULL` are an integrity
    /// violation: `DeviceFirstSeen` etc. should never be emitted
    /// without the device that triggered them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_id: Option<DeviceId>,
    /// Factors actually verified to reach this state, each with the time it
    /// was verified (epoch microseconds, as [`event_time`](Self::event_time)),
    /// in completion order. An event stored as a plain list of kinds reads
    /// each of them as verified at its `event_time`.
    ///
    /// Set on the `Authenticated` event of a login through `verify_factor`;
    /// a federated login's names its provider in `factor_kind`. Distinguishes legitimate
    /// single-factor authentication (the tenant disabled TOTP, so
    /// password alone was always going to be sufficient) from a bypass
    /// attack (the user reached `Authenticated` without verifying TOTP
    /// even though the configured method requires it).
    ///
    /// Detection query: events where `event_type = 'authenticated'`
    /// and `factors_completed` is missing the kinds listed in the
    /// tenant's currently configured `AuthMethod`. Empty for federated
    /// logins, for events from sessions whose state predates the field, and
    /// for direct
    /// authenticated transitions (impersonation, refresh-token
    /// rotation) that bypass the per-factor flow by design.
    pub factors_completed: Vec<(FactorKind, i64)>,
}

/// The stored shape of an [`AuthEvent`] as it is read: the current fields,
/// the session key under its stored name, `session_id`, also as the session
/// id an earlier release wrote there, read as the key of that id, and
/// `factors_completed` also as the earlier plain list of kinds, which the
/// conversion stamps with the event's own time. A row of a release that
/// recorded no `ip_source` reads as [`IpSource::Unknown`].
#[derive(Deserialize)]
struct AuthEventWire {
    user_id: Option<UserId>,
    tenant_id: Option<TenantId>,
    #[serde(
        rename = "session_id",
        default,
        deserialize_with = "SessionKey::deserialize_recorded_option"
    )]
    session_key: Option<SessionKey>,
    event_type: AuthEventType,
    event_status: AuthEventStatus,
    event_time: i64,
    factor_kind: Option<FactorKind>,
    ip_address: Option<std::net::IpAddr>,
    #[serde(default)]
    ip_source: IpSource,
    trace_id: Option<String>,
    user_agent: Option<String>,
    request_id: Option<String>,
    geo_country: Option<String>,
    error: Option<AuthFailureReason>,
    actor_id: Option<UserId>,
    #[serde(default)]
    device_id: Option<DeviceId>,
    #[serde(default, deserialize_with = "deserialize_factors_completed")]
    factors_completed: Vec<(FactorKind, i64)>,
}

impl From<AuthEventWire> for AuthEvent {
    fn from(wire: AuthEventWire) -> Self {
        let time = wire.event_time;
        let mut factors_completed = wire.factors_completed;
        for (_, at) in &mut factors_completed {
            if *at == i64::MIN {
                *at = time;
            }
        }
        Self {
            user_id: wire.user_id,
            tenant_id: wire.tenant_id,
            session_key: wire.session_key,
            event_type: wire.event_type,
            event_status: wire.event_status,
            event_time: wire.event_time,
            factor_kind: wire.factor_kind,
            ip_address: wire.ip_address,
            ip_source: wire.ip_source,
            trace_id: wire.trace_id,
            user_agent: wire.user_agent,
            request_id: wire.request_id,
            geo_country: wire.geo_country,
            error: wire.error,
            actor_id: wire.actor_id,
            device_id: wire.device_id,
            factors_completed,
        }
    }
}

fn deserialize_factors_completed<'de, D>(
    deserializer: D,
) -> Result<Vec<(FactorKind, i64)>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Entry {
        Timed((FactorKind, i64)),
        Kind(FactorKind),
    }
    Ok(Vec::<Entry>::deserialize(deserializer)?
        .into_iter()
        .map(|entry| match entry {
            Entry::Timed(entry) => entry,
            Entry::Kind(kind) => (kind, i64::MIN),
        })
        .collect())
}

mod failure_reason;
pub use failure_reason::AuthFailureReason;

mod builder;
mod request_audit;

pub use builder::AuthEventBuilder;
pub use request_audit::RequestAudit;

#[cfg(test)]
mod tests;
