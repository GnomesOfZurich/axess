//! Request context for Cedar ABAC policies.
//!
//! Cedar's `Context` field carries request-level facts that policies can
//! inspect: IP address, MFA verification status, session age, time of day.
//! Without this, Cedar can only reason about principals and resources, so ABAC
//! conditions are impossible.
//!
//! # Usage
//!
//! Use [`StandardRequestContext`] for most applications:
//!
//! ```
//! use axess_core::authz::context::{BuildRequestContext, StandardRequestContext};
//! # use axess_core::Timestamp;
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # let mfa_complete = true;
//! # let client_ip = std::net::IpAddr::from([192, 0, 2, 7]);
//! # let now = Timestamp::from_utc(2031, 3, 1, 12, 30, 5).ok_or("no such time")?;
//!
//! // Emits `mfa_verified`, and `ip_address` when it is `Some`. `mfa_complete`
//! // is the application's own fact, derived from the factors the session
//! // verified; the address is the `ClientAddress` the edge resolved.
//! let ctx = StandardRequestContext::new(mfa_complete, Some(client_ip));
//! let context = ctx.to_cedar_context()?;
//! assert!(context.get("mfa_verified").is_some() && context.get("ip_address").is_some());
//! assert!(context.get("timestamp").is_none());
//!
//! // Emits `timestamp` as well, the `now()` of your `Clock`; the Cedar schema
//! // must then declare it.
//! let ctx = StandardRequestContext::at(mfa_complete, Some(client_ip), now);
//! assert!(ctx.to_cedar_context()?.get("timestamp").is_some());
//! # Ok(())
//! # }
//! ```
//!
//! Hand it to
//! [`AuthzStore::for_session`](super::session::AuthzStore::for_session) or
//! another of the store's builders.
//!
//! For applications that do not need ABAC context, use [`NoContext`]; it
//! produces an empty Cedar `Context` with zero overhead.
//!
//! # Cedar schema requirements
//!
//! Whatever attributes `StandardRequestContext` actually emits for a
//! given request must appear in the matching Cedar action's context
//! declaration; Cedar's schema validation rejects requests carrying
//! attributes the schema does not list. Minimum (always-emitted):
//!
//! ```json
//! "context": {
//!     "type": "Record",
//!     "attributes": {
//!         "mfa_verified": { "type": "Boolean" }
//!     }
//! }
//! ```
//!
//! Add `"ip_address": { "type": "String", "required": false }` if you
//! ever pass `Some(ip)` to `new` / `at`; add `"timestamp": { "type":
//! "String", "required": false }` if you call `at(..)` with an explicit
//! timestamp.

use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

use axess_clock::Timestamp;
use axum::extract::RawPathParams;
use axum::http::request::Parts;
use axum::http::{Extensions, HeaderMap, Method, Uri};
use cedar_policy::{Context, RestrictedExpression};

use super::error::AuthzError;
use super::undecided::ProviderError;
use crate::client_address::{ClientAddress, Resolved};
use crate::request_target::{RouteParams, only_value};
use crate::session::ReadOnlySession;

// ── BuildRequestContext ───────────────────────────────────────────────────────

/// Converts request-level data into a Cedar [`Context`] for ABAC evaluation.
///
/// Implement this trait to provide custom context attributes beyond what
/// [`StandardRequestContext`] offers (e.g. geographic region, subscription
/// tier, feature flags).
pub trait BuildRequestContext: Send + Sync {
    /// Produce the Cedar [`Context`] for this request.
    ///
    /// Any error causes the authorization check to fail closed.
    fn to_cedar_context(&self) -> Result<Context, AuthzError>;

    /// Whether this value stands for the facts of a request. `true` for
    /// every context but [`NoContext`], which stands for "none".
    ///
    /// An [`AuthzStore`](super::session::AuthzStore) refuses to begin a
    /// session for a value that answers `false` while the policies in force
    /// read `context`, whichever of its builders is handed the value: naming
    /// `NoContext` to a builder that takes a context supplies none.
    fn supplies_context(&self) -> bool {
        true
    }
}

// ── RequestContextProvider ────────────────────────────────────────────────────

/// Builds the Cedar [`Context`] for one request of a `require_authz!` gate.
///
/// The gate takes the provider from its
/// [`AuthzGates`](super::gate::AuthzGates) handle and calls
/// [`context_for`](Self::context_for) with a [`ContextRequest`]: the
/// session, read only, and what the gate reads of the request.
/// Hand it to [`AuthzGates::new`](super::gate::AuthzGates::new) together
/// with the policy store, the entity provider and the session validator;
/// there is no other way to give a gate a context provider.
///
/// Derive facts such as MFA status from the session, the request's address
/// and headers, and state the provider holds by value; the provider is
/// async, so a lookup belongs here.
///
/// # Without a provider
///
/// When a policy or template of the store reads the `context` variable
/// ([`PolicyStore::mentions_context`](super::store::PolicyStore::mentions_context)),
/// the handle cannot be built without a provider: `AuthzGates::new` answers
/// [`AuthzError::ContextProviderRequired`], because an empty context would
/// let a `forbid` that guards an optional attribute with `context has ..`
/// stop applying while the `permit` beside it allows. When none reads it the
/// handle takes `None` and its gates evaluate with an empty context.
/// The store answers from the parsed policies, so the word in a comment or a
/// string is not a read.
///
/// A handle built with `None` holds its store against a policy reload that
/// would bring a read in: the reload is refused with
/// [`AuthzError::ContextProviderRequired`] and the set in force stays, so
/// an application whose reloads may bring a read in passes a provider from
/// the start.
/// Declare the attributes policies rely on as required.
///
/// # Errors
///
/// No error lets the request through. A [`ProviderError::Deny`] is a denial:
/// a value of the request does not read (a header the client wrote, say), and
/// the gate answers 403. A [`ProviderError::Undecided`] is a check that could
/// not be made (a store did not answer, the context could not be built): the
/// gate answers 503 with a `Retry-After`, and the decision event says
/// `undecided`. Answer `Deny` for what the client sent, so that a malformed
/// request is not told to try again.
pub trait RequestContextProvider: Send + Sync {
    /// Produce the Cedar context for this request.
    fn context_for<'a>(
        &'a self,
        request: &'a ContextRequest<'_>,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Context, ProviderError>> + Send + 'a>,
    >;
}

// ── ContextRequest ────────────────────────────────────────────────────────────

/// What a [`RequestContextProvider`] reads of one request, as a
/// `require_authz!` gate hands it.
///
/// It holds the session, read only, since a gate may stand between the
/// session and CSRF; the request's method, URI and headers; the parameters
/// of the route it matched; and the client address the stack's edge
/// resolved. It holds no extension map, so a provider reads what the stack
/// established and nothing an outer layer put beside it.
///
/// The parameters and the address are read when a provider asks for them,
/// so a provider that reads neither costs its gate no lookup; a gate whose
/// resource names a parameter hands over the parameters it read, so they
/// are not read again. Only a gate builds one, and a test through
#[cfg_attr(feature = "testing", doc = "[`for_test`](Self::for_test).")]
#[cfg_attr(not(feature = "testing"), doc = "`for_test`.")]
pub struct ContextRequest<'a> {
    session: &'a ReadOnlySession,
    method: &'a Method,
    uri: &'a Uri,
    headers: &'a HeaderMap,
    /// The request's extensions, where the router left the matched
    /// parameters and the edge the address: read under the lock, when asked.
    extensions: Mutex<&'a mut Extensions>,
    /// The matched parameters.
    params: Params<'a>,
}

/// Where a [`ContextRequest`] finds the matched parameters.
enum Params<'a> {
    /// Read from the extensions at the first ask.
    Asked(OnceLock<RouteParams>),
    /// The ones the gate read for its resource; `None` when there are none
    /// to read, as outside a matched route or when one is not UTF-8.
    Read(Option<&'a RawPathParams>),
}

impl<'a> ContextRequest<'a> {
    /// The request whose head is `head`, under `session`.
    pub(crate) fn new(session: &'a ReadOnlySession, head: &'a mut Parts) -> Self {
        Self {
            session,
            method: &head.method,
            uri: &head.uri,
            headers: &head.headers,
            extensions: Mutex::new(&mut head.extensions),
            params: Params::Asked(OnceLock::new()),
        }
    }

    /// The same, with `read` the parameters the gate already read of the
    /// request.
    pub(crate) fn with_params(self, read: Option<&'a RawPathParams>) -> Self {
        Self {
            params: Params::Read(read),
            ..self
        }
    }

    /// The request whose head is `head`, under `session`, for a test of a
    /// provider: a handler of the test's own takes the session and the head
    /// (`Parts` is an extractor), whose extensions hold the matched route's
    /// parameters and the client address the edge resolved, and hands them
    /// to the provider as its gate would. Not available in a production
    /// build.
    #[cfg(any(test, feature = "testing"))]
    pub fn for_test(session: &'a ReadOnlySession, head: &'a mut Parts) -> Self {
        Self::new(session, head)
    }

    /// The request's session, read only.
    pub fn session(&self) -> &'a ReadOnlySession {
        self.session
    }

    /// The request's method.
    pub fn method(&self) -> &'a Method {
        self.method
    }

    /// The request's URI.
    pub fn uri(&self) -> &'a Uri {
        self.uri
    }

    /// The request's headers. Every one of them is the client's to write,
    /// unless a proxy of the deployment's sets it.
    pub fn headers(&self) -> &'a HeaderMap {
        self.headers
    }

    /// One parameter of the route the request matched, as axum hands it to
    /// the handler's `Path`: in-segment parameters and a nest prefix's
    /// included, percent-decoded. `None`:
    ///
    /// - for a name the match does not hold;
    /// - for a name it holds more than once (a route nested under a prefix
    ///   that names the parameter alike, or one that names it twice), since
    ///   a handler may read either value;
    /// - for every name when any parameter of the match is not UTF-8;
    /// - outside a matched route: a gate in a session assembly's slot reads
    ///   the parameters of the route the request matched, and none on a
    ///   request the fallback answers.
    pub fn path_param(&self, name: &str) -> Option<&str> {
        match &self.params {
            Params::Asked(params) => params
                .get_or_init(|| RouteParams::of_extensions(&mut self.extensions()))
                .get(name),
            Params::Read(read) => only_value(*read, name),
        }
    }

    /// The client address the stack's edge resolved, and how it was arrived
    /// at. Every request a served stack hands a gate has one: `None` only
    /// where an application layer between the edge and the session layer
    /// rebuilt the request without its extensions; an error line then says
    /// so.
    pub fn address(&self) -> Option<ClientAddress> {
        let address = Resolved::of(&self.extensions()).map(ClientAddress::from_resolved);
        if address.is_none() {
            tracing::error!(
                target: "axess::authz",
                "a context provider asked for the client address of a request that holds no \
                 client address from the stack's edge: a layer between the edge and the \
                 session layer rebuilt it without its extensions; the provider reads none"
            );
        }
        address
    }

    /// The request's extensions, under the lock.
    fn extensions(&self) -> MutexGuard<'_, &'a mut Extensions> {
        self.extensions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

impl std::fmt::Debug for ContextRequest<'_> {
    /// The URI and the headers are left out: a path, a query or a cookie can
    /// carry a credential.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContextRequest")
            .field("method", self.method)
            .finish_non_exhaustive()
    }
}

// ── NoContext ─────────────────────────────────────────────────────────────────

/// Zero-overhead context for applications that do not use ABAC in Cedar policies.
///
/// Produces an empty [`Context`]. Use this when all Cedar policy decisions are
/// based purely on principal attributes (RBAC) or resource relationships (ReBAC).
///
/// It supplies no context, and says so
/// ([`supplies_context`](BuildRequestContext::supplies_context) is `false`):
/// an [`AuthzStore`](super::session::AuthzStore) whose policies read
/// `context` refuses a session begun with it, with
/// [`AuthzError::ContextRequired`].
pub struct NoContext;

impl BuildRequestContext for NoContext {
    fn to_cedar_context(&self) -> Result<Context, AuthzError> {
        Ok(Context::empty())
    }

    fn supplies_context(&self) -> bool {
        false
    }
}

// ── StandardRequestContext ────────────────────────────────────────────────────

/// Request context covering the most common ABAC attributes for web applications.
///
/// Attributes exposed to Cedar policies (only emitted ones must appear
/// in the schema; see module docs):
///
/// | Cedar attribute    | Type    | Always present |
/// |--------------------|---------|----------------|
/// | `mfa_verified`     | Boolean | yes            |
/// | `ip_address`       | String  | only if `Some` |
/// | `timestamp`        | String (ISO 8601) | only if built via [`StandardRequestContext::at`] |
/// | `assurance`        | `AxessAssurance` | only if built with [`StandardRequestContext::with_assurance`] |
/// | `key_bound`        | Boolean | only if built with [`StandardRequestContext::with_key_bound`] |
///
/// Cedar policy example: require recent MFA for financial operations:
///
/// ```cedar
/// permit (
///     principal in App::Role::"finance-member",
///     action == App::Action::"PostJournalEntry",
///     resource is App::Ledger
/// ) when {
///     context.mfa_verified == true
/// };
/// ```
pub struct StandardRequestContext {
    /// Whether the current session has completed all required MFA factors.
    pub mfa_verified: bool,

    /// Source IP address, if available. Passed as a string, which a policy
    /// compares or matches with `like`. Cedar's `ip()` takes only a literal
    /// in a set validated strictly, as [`PolicyStore`](super::PolicyStore)
    /// validates, so a set that calls it on this attribute does not load:
    /// for a range check, supply a context of your own that holds the
    /// address as Cedar's `ipaddr` type.
    pub ip_address: Option<std::net::IpAddr>,

    /// Optional request timestamp. `None` (the default from [`new`])
    /// means *no* `timestamp` attribute is emitted into the Cedar
    /// context, so the schema doesn't need to declare one. Set via
    /// [`at`] with a `clock.now()` value if your policies inspect time.
    ///
    /// [`new`]: Self::new
    /// [`at`]: Self::at
    pub timestamp: Option<Timestamp>,

    /// The session's assurance record, emitted as `assurance` when `Some`
    /// (see [`with_assurance`](Self::with_assurance)); the action's schema
    /// must then declare `assurance` (`AxessAssurance`).
    pub assurance: Option<super::assurance::AssuranceContext>,

    /// Whether this request ran as a session bound to a device key and
    /// proved that key, emitted as `key_bound` when `Some` (see
    /// [`with_key_bound`](Self::with_key_bound)); the action's schema must
    /// then declare `key_bound: Bool`.
    pub key_bound: Option<bool>,
}

impl StandardRequestContext {
    /// Create a context without a timestamp.
    ///
    /// The Cedar request will carry `mfa_verified` (and `ip_address` if
    /// `Some`). No wall-clock call is made; DST-safe by construction.
    /// Use [`at`](Self::at) when a policy needs the time-of-request.
    pub fn new(mfa_verified: bool, ip_address: Option<std::net::IpAddr>) -> Self {
        Self {
            mfa_verified,
            ip_address,
            timestamp: None,
            assurance: None,
            key_bound: None,
        }
    }

    /// Create a context with an explicit timestamp from an injectable
    /// clock. Pass `clock.now()` so DST tests can pin time.
    ///
    /// Emits `timestamp: String` (RFC 3339) into the Cedar context, so
    /// the corresponding action's schema must declare `timestamp`.
    pub fn at(
        mfa_verified: bool,
        ip_address: Option<std::net::IpAddr>,
        timestamp: Timestamp,
    ) -> Self {
        Self {
            mfa_verified,
            ip_address,
            timestamp: Some(timestamp),
            assurance: None,
            key_bound: None,
        }
    }

    /// Emit `assurance` as well: the session's record, built with
    /// [`AssuranceContext::from_session`](super::assurance::AssuranceContext::from_session)
    /// from [`ReadOnlySession::assurance`](crate::session::extractor::ReadOnlySession::assurance)
    /// and the clock reading of this request.
    #[must_use]
    pub fn with_assurance(mut self, assurance: super::assurance::AssuranceContext) -> Self {
        self.assurance = Some(assurance);
        self
    }

    /// Emit `key_bound` as well: whether the request ran as a session bound
    /// to a device key and proved that key, as
    /// [`ReadOnlySession::key_bound`](crate::session::extractor::ReadOnlySession::key_bound)
    /// answers. A deployment that prefers device keys without requiring them
    /// can then demand one for the actions that warrant it:
    ///
    /// ```cedar
    /// forbid (principal, action == App::Action::"Transfer", resource)
    /// unless { context.key_bound };
    /// ```
    #[must_use]
    pub fn with_key_bound(mut self, key_bound: bool) -> Self {
        self.key_bound = Some(key_bound);
        self
    }
}

impl BuildRequestContext for StandardRequestContext {
    fn to_cedar_context(&self) -> Result<Context, AuthzError> {
        let mut pairs: Vec<(String, RestrictedExpression)> = vec![(
            "mfa_verified".to_string(),
            RestrictedExpression::new_bool(self.mfa_verified),
        )];

        if let Some(ip) = &self.ip_address {
            pairs.push((
                "ip_address".to_string(),
                RestrictedExpression::new_string(ip.to_string()),
            ));
        }

        if let Some(ts) = &self.timestamp {
            pairs.push((
                "timestamp".to_string(),
                RestrictedExpression::new_string(ts.to_rfc3339_numeric_offset()),
            ));
        }

        if let Some(assurance) = &self.assurance {
            pairs.push((
                super::assurance::ASSURANCE_ATTRIBUTE.to_string(),
                assurance.to_expression()?,
            ));
        }

        if let Some(key_bound) = self.key_bound {
            pairs.push((
                "key_bound".to_string(),
                RestrictedExpression::new_bool(key_bound),
            ));
        }

        Context::from_pairs(pairs).map_err(|e| AuthzError::Context(format!("{e:?}")))
    }
}

// ── Blanket impl for Arc<T> ───────────────────────────────────────────────────

impl<T: BuildRequestContext> BuildRequestContext for std::sync::Arc<T> {
    fn to_cedar_context(&self) -> Result<Context, AuthzError> {
        self.as_ref().to_cedar_context()
    }

    fn supplies_context(&self) -> bool {
        self.as_ref().supplies_context()
    }
}
