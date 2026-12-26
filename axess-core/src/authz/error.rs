//! Authorization error types.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

/// Returned (and converted to a 403 response) when a Cedar policy check denies access.
///
/// Implements [`IntoResponse`] so handlers can use `?` directly:
/// ```text
/// authz.require("ViewLedger", &ledger_id).await?;
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthzDenied;

impl IntoResponse for AuthzDenied {
    fn into_response(self) -> Response {
        (
            StatusCode::FORBIDDEN,
            axum::Json(serde_json::json!({ "error": "Access denied" })),
        )
            .into_response()
    }
}

/// Authorization infrastructure errors.
///
/// These indicate misconfiguration or programming errors, not denied access
/// ([`AuthzDenied`], [`AuthzRefusal`](super::AuthzRefusal)) and not a check
/// that could not be made ([`AuthzUndecided`](super::AuthzUndecided)).
///
/// ## HTTP status mapping
///
/// | Variant | Suggested HTTP status | Rationale |
/// |---------|----------------------|-----------|
/// | `PolicyParse` | 500 | Server misconfiguration |
/// | `SchemaParse` | 500 | Server misconfiguration |
/// | `PolicyValidation` | 500 | Policy set does not conform to compiled schema |
/// | `InvalidEntityUid` | 500 | Programming error |
/// | `EntityBuild` | 500 | Entity graph construction failed |
/// | `NoPrincipal` | 401 | Unauthenticated, no session |
/// | `SessionUnverified` | 503 | The session could not be checked |
/// | `Context` | 500 | Request context build error |
/// | `ContextProviderRequired` | none (startup or reload) | Gates without a context provider would decide a set that reads `context` |
/// | `InvalidNamespace` | none (startup) | The gates' namespace is not a Cedar name |
/// | `ContextRequired` | 500 | The handler began a session without the context its policies read |
#[derive(Debug, thiserror::Error)]
pub enum AuthzError {
    /// Cedar policy text failed to parse at startup.
    #[error("Failed to parse Cedar policy: {0}")]
    PolicyParse(String),

    /// Cedar schema text failed to parse at startup.
    #[error("Failed to parse Cedar schema: {0}")]
    SchemaParse(String),

    /// Cedar policy set does not conform to the compiled schema.
    ///
    /// Raised by [`validate_policies`](super::store::validate_policies) when
    /// Cedar's own strict validator finds type errors: policies referencing
    /// undeclared entity types or actions, wrong attribute types, or
    /// scope-variable misuse. Distinct from `PolicyParse` (syntax) and
    /// `SchemaParse` (schema syntax); this is the policy⇔schema cross-check.
    #[error("Cedar policy validation failed: {0}")]
    PolicyValidation(String),

    /// Constructed entity UID is not valid Cedar syntax.
    #[error("Invalid entity UID: {0}")]
    InvalidEntityUid(String),

    /// Building the Cedar entity graph from provider data failed.
    #[error("Failed to build Cedar entities: {0}")]
    EntityBuild(String),

    /// Authorization called on a session that has no authenticated principal.
    #[error("Principal not established; session is not authenticated")]
    NoPrincipal,

    /// Authorization called on a session that could not be checked, so
    /// whether it has a principal is not known
    /// ([`ReadOnlySession::is_unverified`](crate::session::ReadOnlySession::is_unverified)).
    #[error(transparent)]
    SessionUnverified(#[from] crate::authn::SessionUnverified),

    /// Constructing the per-request Cedar context failed.
    #[error("Request context error: {0}")]
    Context(String),

    /// Gates without a context provider would decide a policy set that
    /// reads `context`. Raised by [`AuthzGates::new`](super::gate::AuthzGates::new)
    /// and [`AuthzGates::in_namespace`](super::gate::AuthzGates::in_namespace)
    /// when the store's policies read `context` and no provider is given, so
    /// the router is never served with gates that could not decide, and by
    /// [`AuthzStore::reload_policies`](super::session::AuthzStore::reload_policies)
    /// when the reloaded set reads `context` while such a handle holds the
    /// store, which keeps the set in force.
    #[error(
        "the policies read `context` and an AuthzGates over the policy store has no context \
         provider: pass Some(Arc<dyn RequestContextProvider>) as the third argument of \
         AuthzGates::new (None is for a policy store that never reads `context`)"
    )]
    ContextProviderRequired,

    /// The namespace [`AuthzGates`](super::gate::AuthzGates) was given is not
    /// a Cedar name: identifiers joined by `::`, none of them a reserved
    /// word. Raised where the handle is built, so no gate builds a name in
    /// it.
    #[error("Invalid Cedar namespace: {0}")]
    InvalidNamespace(String),

    /// An [`AuthzStore`](super::session::AuthzStore) was asked for a session
    /// without a request context while the policies in force read `context`.
    /// Such a session would be decided on an empty context, on which a
    /// `forbid` that guards an optional attribute with `context has ..`
    /// stops applying, so it is not begun.
    #[error(
        "the policies read `context` and this authorization session was begun without one: \
         begin it with for_user_id_with_context, for_user_in_tenant_with_context or \
         for_session, and a context that carries what the policies read"
    )]
    ContextRequired,
}

#[cfg(test)]
mod authz_error_tests {
    use super::*;

    /// `AuthzDenied` surfaces as `403 Forbidden` with a JSON
    /// body. Pins the `into_response -> Default::default()` body
    /// mutation, which would emit an empty `200 OK` and silently
    /// authorize denied requests at the handler boundary.
    #[test]
    fn authz_denied_into_response_is_403_forbidden() {
        let response = AuthzDenied.into_response();
        assert_eq!(
            response.status(),
            StatusCode::FORBIDDEN,
            "AuthzDenied must surface as 403, not Default::default() (which would return 200)"
        );
    }
}
