//! [`RequestAudit`]: the request's audit record, read by the stack.

use axum::extract::FromRequestParts;
use axum::http::StatusCode;
use axum::http::request::Parts;

use super::{AuditContext, cap_user_agent};
use crate::client_address::Ipv6Grouping;
use crate::stack::StackState;

/// The target of the record's log lines.
const TARGET: &str = "axess::audit";

/// The audit record of the request a handler serves: the client address
/// the edge resolved and how, the user agent, the request id and trace id
/// the edge carries, and at a level inside the session the session's key
/// and the administrator impersonating its user.
///
/// Outside tests only its extractor builds one, so its address is the one
/// the edge resolved, never one a caller assembled, and every record it
/// builds has one: its `ip_source` is never `unknown`. The one exception
/// is `for_test`, which exists only under the `testing` feature and holds
/// whatever record a test gives it, an empty one included. It is read
/// under a router of the stack's state alone. [`record`](Self::record)
/// gives the stored form, [`AuditContext`]. `Clone`, so one request's
/// record is handed to several calls.
///
/// [`AuthnService::with_audit_context`](crate::authn::AuthnService::with_audit_context)
/// takes one to derive the request's handle, and
/// [`AuthEventBuilder::with_request_audit`](super::AuthEventBuilder::with_request_audit)
/// stamps one onto an event. A flow whose rows attribute no client has none
/// to give, and says so with
/// [`AuthnService::without_client`](crate::authn::AuthnService::without_client).
#[derive(Debug, Clone)]
pub struct RequestAudit {
    record: AuditContext,
    /// The IPv6 grouping of the edge that resolved the address, which the
    /// login throttle keys the address under.
    ipv6_grouping: Ipv6Grouping,
}

impl RequestAudit {
    /// The stored form of the record.
    pub fn record(&self) -> &AuditContext {
        &self.record
    }

    /// A record of `record`'s fields, for a test that writes audit rows
    /// without serving a request. It holds what it is given, so unlike a
    /// served request's it may hold no address: `AuditContext::default()`
    /// gives a record whose rows say `unknown`. Its IPv6 grouping is the
    /// default, a /64.
    #[cfg(any(test, feature = "testing"))]
    pub fn for_test(record: AuditContext) -> Self {
        Self {
            record,
            ipv6_grouping: Ipv6Grouping::default(),
        }
    }

    /// The stored form and the edge's IPv6 grouping, taken whole.
    pub(crate) fn into_parts(self) -> (AuditContext, Ipv6Grouping) {
        (self.record, self.ipv6_grouping)
    }
}

impl<S> FromRequestParts<S> for RequestAudit
where
    S: StackState,
{
    type Rejection = StatusCode;

    /// Build the record from the request, rather than from parts the
    /// caller assembles.
    ///
    /// The address is whatever the edge of the stack resolved. No header is
    /// consulted for it, and there is no argument through which a different
    /// one could be supplied: a constructor that read the address out of a
    /// header such as `X-Real-IP` would put what a client sent into the
    /// audit row, and a consumer would reach for it.
    ///
    /// A request at a sessionless level yields no session, and its session
    /// column is null: the request carried none.
    /// Every request the stack serves carries the address its edge
    /// resolved, and at a level inside the session the session: a request
    /// without either was not served through the stack, or a layer rebuilt
    /// it without its extensions, and is refused with a 500 and an error
    /// line rather than recorded as a row that attributes no client.
    ///
    /// `geo_country` stays `None`: it needs a lookup axess does not
    /// perform.
    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        let header = |name: &str| {
            parts
                .headers
                .get(name)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned)
        };

        let Some(address) = crate::client_address::Resolved::of(&parts.extensions) else {
            tracing::error!(
                target: TARGET,
                "an audit record found no client address from the stack's edge: the request \
                 was not served through the edge, or a layer rebuilt it without its \
                 extensions; answering 500"
            );
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        };
        let user_agent = header("user-agent").map(cap_user_agent);

        // The id the edge's request-id layer assigned, and nothing else.
        // `X-Request-Id` is an ordinary request header: any caller can set
        // it, to any length, and it would land in an audit row
        // unbounded and unchecked. Accepting an upstream id is what the
        // `accept-client-id` feature is for, where the layer validates it
        // and then puts it here.
        #[cfg(feature = "request-id")]
        let request_id = parts
            .extensions
            .get::<crate::middleware::request_id::AssignedId>()
            .map(|id| id.0.clone());
        #[cfg(not(feature = "request-id"))]
        let request_id = None;

        #[cfg(feature = "trace-context")]
        let trace_id = parts
            .extensions
            .get::<crate::middleware::trace_context::Trace>()
            .map(|trace| trace.trace_id.clone());
        #[cfg(not(feature = "trace-context"))]
        let trace_id = None;

        // A request at a sessionless level has no session, so its absence
        // is a `None` rather than a rejection; at a level inside the
        // session the session layer leaves one on every request. The
        // impersonator is read from the same session: an administrator
        // acting in a user's name is the actor of every row the request
        // writes.
        let session = if crate::stack::in_session::<S::Level>() {
            let Ok(session) = crate::session::extractor::AuthSession::from_carrier(parts) else {
                tracing::error!(
                    target: TARGET,
                    "an audit record found no session from the stack's session layer at a \
                     level inside it: a layer rebuilt the request without its extensions; \
                     answering 500"
                );
                return Err(StatusCode::INTERNAL_SERVER_ERROR);
            };
            Some(session)
        } else {
            None
        };
        let (session_key, impersonator) = match session {
            Some(session) => (
                Some(session.peek_session_key().await),
                session.impersonator().await,
            ),
            None => (None, None),
        };

        Ok(Self {
            ipv6_grouping: address.grouping,
            record: AuditContext {
                ip_address: Some(address.ip),
                ip_source: address.source.into(),
                user_agent,
                request_id,
                trace_id,
                geo_country: None,
                session_key,
                impersonator,
            },
        })
    }
}
