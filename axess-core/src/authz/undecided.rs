//! A question the policies could not be asked: who says so (a provider,
//! through [`ProviderError`]), what the application is told
//! ([`AuthzUndecided`]), and how a provider's error becomes a refusal.
//!
//! A check that could not be made lets nothing through, as a denial does, and
//! is not one: no policy and no provider said no. A person who is told
//! "access denied" because a database was slow believes that they lost a
//! right, and an alarm on the count of denials rings for an outage. So the
//! two are kept apart from the provider to the response, the log and the
//! decision event.

use axum::response::{IntoResponse, Response};
use cedar_policy::EntityUid;

use super::assurance::AuthzRefusal;
use super::audit;

/// Why an entity provider or a context provider has no answer: it refuses the
/// request, or it could not find out.
///
/// Neither lets the request through. They differ in what the caller is told,
/// so a provider says which it is:
///
/// - [`Deny`](Self::Deny) is a denial, 403 and `decision = "deny"`: the
///   record the request names does not exist or is not this caller's to name,
///   or a value of the request does not read (a header, a path parameter).
///   Asking again gives the same answer.
/// - [`Undecided`](Self::Undecided) is a check that was not made, 503 with a
///   `Retry-After` and `decision = "undecided"`: a database, a cache or a
///   service did not answer, the entities or the context could not be built
///   from what it gave, or the provider was asked for something it was not
///   written for, such as a resource type it does not know. Asking again may
///   give another answer.
///
/// # A record that does not exist
///
/// It is a [`Deny`](Self::Deny). The response is then the one a record the
/// policies forbid gets, byte for byte, so a stranger who tries ids does not
/// learn which exist. As an [`Undecided`](Self::Undecided) the missing record
/// would answer 503 beside the forbidden one's 403, and tell. A gate asks its
/// context provider in both cases, so that a context that cannot be built
/// answers both alike, and the decision event, which does say which it was,
/// is in the log and not in the response.
///
/// What the library does not make alike is the provider's own load. In steps,
/// a missing record ends it after the first query, sooner, and with a 403
/// where a later query fails for a record that is there and answers 503. And
/// the caches of [`cache`](super::cache) hold entity sets and no denials: a
/// forbidden record they hold is answered at once, and 403 while the database
/// is down. Where ids can be guessed and this matters, load the record last,
/// in one query with all the decision reads of it, or answer the set with an
/// entity for the missing record that belongs to no one and let the policies
/// deny it. A rule with a `@step_up` annotation also tells: it answers
/// `step_up_required` for a record that exists and that the caller would
/// reach after the step-up.
///
/// # No default
///
/// There is no conversion from another error, so `?` on a query's error does
/// not compile until the provider has said which of the two it is:
///
/// ```
/// use axess_core::authz::ProviderError;
///
/// # type DocumentId = u64;
/// # struct Db;
/// # impl Db {
/// #     async fn document(&self, id: DocumentId) -> Result<Option<&'static str>, std::io::Error> {
/// #         Ok((id == 1).then_some("report"))
/// #     }
/// # }
/// # async fn load(db: &Db, text: &str) -> Result<&'static str, ProviderError> {
/// // What the client chose is checked before anything is asked with it: a
/// // database refuses some ids, and its error would read as an outage.
/// let id: DocumentId = text.parse().map_err(|_| ProviderError::deny("not a document id"))?;
/// let row = db.document(id).await.map_err(ProviderError::undecided)?;
/// // Missing and forbidden get one answer.
/// let Some(row) = row else {
///     return Err(ProviderError::deny("no document has this id"));
/// };
/// # Ok(row)
/// # }
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() {
/// # assert_eq!(load(&Db, "1").await.ok(), Some("report"));
/// # assert!(matches!(load(&Db, "2").await, Err(ProviderError::Deny(_))));
/// # assert!(matches!(load(&Db, "a word").await, Err(ProviderError::Deny(_))));
/// # }
/// ```
///
/// A provider with several errors of its own says it once, in
/// `impl From<MyError> for ProviderError`.
///
/// ```compile_fail,E0277
/// use axess_core::authz::ProviderError;
///
/// fn load() -> Result<(), std::io::Error> {
///     Ok(())
/// }
///
/// fn entities() -> Result<(), ProviderError> {
///     load()?;
///     Ok(())
/// }
/// ```
#[derive(Debug, thiserror::Error)]
pub enum ProviderError {
    /// The provider refuses the request. The text is for the log and names
    /// nothing in the response.
    #[error("refused by the provider: {0}")]
    Deny(String),
    /// The provider could not find out. The error is the source, for the log.
    #[error("the provider could not answer: {0}")]
    Undecided(#[source] Box<dyn std::error::Error + Send + Sync>),
}

impl ProviderError {
    /// [`Deny`](Self::Deny) for the reason `why`.
    pub fn deny(why: impl Into<String>) -> Self {
        Self::Deny(why.into())
    }

    /// [`Undecided`](Self::Undecided) because of `error`: an error, or a text
    /// that says what failed.
    pub fn undecided(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Self {
        Self::Undecided(error.into())
    }
}

/// An authorization check that was not made: what it had to ask did not
/// answer.
///
/// It is neither an allow nor a denial. A caller lets nothing through and
/// does not tell the person that access is denied. As a response it is `503
/// Service Unavailable` with a `Retry-After`, in the shape of a busy service;
/// the body names nothing of what failed, which the log and the decision
/// event do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AuthzUndecided {
    /// The gate's session check got no answer from the session registry or
    /// the identity store.
    #[error("not decided: the session could not be checked")]
    Session,
    /// The entity provider could not find out what the policies decide over.
    #[error("not decided: the entity provider could not answer")]
    Entities,
    /// There is no request context to decide on: the context provider could
    /// not answer, or the policies in force read `context` and the
    /// authorization session was begun without one.
    #[error("not decided: there is no request context")]
    Context,
}

impl IntoResponse for AuthzUndecided {
    fn into_response(self) -> Response {
        crate::unavailable::response()
    }
}

/// A line about a refusal, under the target of who asked: a gate, which knows
/// the route, or an authorization session, which does not. A log filter that
/// selects the lines of either by its target finds this one among them.
macro_rules! refusal_line {
    ($level:ident, $route:expr, $($line:tt)+) => {
        match $route {
            Some(route) => {
                tracing::$level!(target: "axess_core::authz::gate", route, $($line)+)
            }
            None => tracing::$level!(target: "axess_core::authz::session", $($line)+),
        }
    };
}

/// Which provider was asked.
#[derive(Debug, Clone, Copy)]
pub(super) enum Provider {
    Entities,
    Context,
}

impl Provider {
    fn name(self) -> &'static str {
        match self {
            Self::Entities => "entity provider",
            Self::Context => "context provider",
        }
    }

    /// The refusal of the request about `asked`, on which this provider
    /// answered `error`: a line in the log, the decision event, and a denial
    /// for a [`ProviderError::Deny`] alone. `route` is the matched route,
    /// where the caller knows it.
    pub(super) fn refusal(
        self,
        error: ProviderError,
        asked: &Asked<'_>,
        route: Option<&str>,
    ) -> AuthzRefusal {
        let provider = self.name();
        match error {
            ProviderError::Deny(why) => {
                refusal_line!(
                    debug,
                    route,
                    provider,
                    why = ?why,
                    "a provider refused the request: denied"
                );
                let reason = match self {
                    Self::Entities => "entity_provider_denied",
                    Self::Context => "context_denied",
                };
                asked.audited(audit::emit_early_deny, reason);
                AuthzRefusal::Denied
            }
            ProviderError::Undecided(error) => {
                refusal_line!(
                    warn,
                    route,
                    provider,
                    error = ?error,
                    "a provider could not answer: the request is not decided, and not let through"
                );
                let (reason, undecided) = match self {
                    Self::Entities => ("entity_provider_error", AuthzUndecided::Entities),
                    Self::Context => ("context_error", AuthzUndecided::Context),
                };
                asked.audited(audit::emit_undecided, reason);
                AuthzRefusal::Undecided(undecided)
            }
        }
    }
}

/// What a check asks about.
pub(super) struct Asked<'a> {
    pub(super) principal: &'a EntityUid,
    pub(super) action: &'a EntityUid,
    pub(super) resource: &'a EntityUid,
}

impl Asked<'_> {
    /// Emit the decision event through `emit`, with `reason`.
    pub(super) fn audited(&self, emit: fn(&str, &str, &str, &str), reason: &str) {
        emit(
            &self.principal.to_string(),
            &self.action.to_string(),
            &self.resource.to_string(),
            reason,
        );
    }
}

#[cfg(test)]
mod tests;
