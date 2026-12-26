//! `SessionResolver`: extracts a [`HumanPrincipal`] from an
//! authenticated [`AuthSession`].
//!
//! Lives in axess-core (not in the leaf [`axess_identity`] crate)
//! because it depends on axess-core's session state machine. Implements
//! the [`axess_identity::PrincipalResolver`] trait so call sites can
//! treat `SessionResolver` and `CliResolver` uniformly through the same
//! trait surface.

use std::collections::BTreeMap;

use axess_identity::{HumanPrincipal, IdentityError, Principal, PrincipalResolver};

use crate::AuthSession;

/// Resolver that extracts a [`HumanPrincipal`] from an authenticated
/// [`AuthSession`]. Returns [`IdentityError::NotAuthenticated`] when
/// the session is in any state other than
/// [`Authenticated`](crate::AuthState::Authenticated), and
/// [`IdentityError::Unavailable`] when the session the request brought could
/// not be checked
/// ([`ReadOnlySession::is_unverified`](crate::session::ReadOnlySession::is_unverified)).
///
/// Cheap to construct; clones the session handle (an `Arc`-backed
/// shared value) so the resolver owns its own view. Per-request
/// construction in an Axum handler is the expected use:
///
/// ```text
/// async fn handler(session: AuthSession) -> Result<…, ApiError> {
///     let principal = SessionResolver::new(session).resolve().await?;
///     // …
/// }
/// ```
#[derive(Clone)]
pub struct SessionResolver {
    session: AuthSession,
}

impl SessionResolver {
    /// Construct a resolver over the given session.
    pub fn new(session: AuthSession) -> Self {
        Self { session }
    }
}

impl PrincipalResolver for SessionResolver {
    async fn resolve(&self) -> Result<Principal, IdentityError> {
        if self.session.is_unverified().await {
            return Err(IdentityError::Unavailable(
                crate::authn::SessionUnverified.to_string(),
            ));
        }
        let snap = self
            .session
            .snapshot()
            .await
            .ok_or(IdentityError::NotAuthenticated)?;
        // The principal names the session by its key, as every record of
        // the session does: a principal is logged, serialised and handed to
        // policies, and none of them may hold the value the cookie carries.
        Ok(Principal::Human(HumanPrincipal {
            user_id: snap.user_id,
            tenant_id: snap.tenant_id,
            session_key: Some(snap.session_key),
            impersonator: snap.impersonation.map(|i| i.admin),
            attributes: BTreeMap::new(),
        }))
    }
}
