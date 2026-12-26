//! Dyn-safe handles over a session registry: revocation, liveness and
//! registration, plus the adapter that erases a concrete registry.

use crate::session::{
    id::SessionKey,
    store::{Admission, CutOff, MoveOutcome, RegisterOutcome, SessionRegistry, StandOutcome},
};
use std::future::Future;
use std::pin::Pin;

// Dyn-safe adapters over `SessionRegistry`. The trait uses RPITIT + an
// associated `Error` so it is not dyn-safe; `SessionRevoker` narrows to
// the logout surface (`invalidate_*`) and `SessionRegistryHandle` adds
// the full registry surface used by `AuthnService`. Error handling is
// baked in: `liveness` answers `Unknown` on an error, `invalidate_*` report a failed
// revocation as a [`RevocationError`], `register` returns `bool` (`false`
// for an error and for a session admitted before the user's sessions were
// last ended),
// `held_sessions` returns the registry's error, and so does
// `active_sessions`, which is built on it. With a concurrent-session cap
// set, a login whose listing fails is refused.

/// What [`SessionRegistryHandle::invalidate_other_sessions`] answers: the
/// registry's [`CutOff`], which names the sessions that were ended and
/// whether the session to keep was among them.
pub type OtherSessionsEnded = Result<CutOff, RevocationError>;

/// A revocation the registry could not carry out.
///
/// The registry backend failed (an outage, a lost connection), so the
/// sessions named by the call may still be valid. A caller that ends a
/// session in its own state as well (logout) may log this and go on; an
/// administrator action that promises the sessions are gone must surface it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("session registry revocation failed: {0}")]
pub struct RevocationError(pub String);

/// Record a revocation that failed on a path that has already ended the
/// session in its own state and cannot do more about the registry: the login
/// steps that refuse a session, the logout that clears it. Paths that promise
/// the sessions are gone (an administrator's kick, a suspension, a password
/// reset) return the error instead.
///
/// Answers what the registry did.
pub(crate) fn note_revocation<T>(result: Result<T, RevocationError>, during: &str) -> Option<T> {
    result
        .inspect_err(|e| {
            tracing::warn!(error = %e, during, "the registry did not confirm the revocation");
        })
        .ok()
}

/// Dyn-safe narrow handle for session revocation. Implemented by
/// [`SessionRegistryAdapter`]; consumers (logout handlers) take
/// `Arc<dyn SessionRevoker>` so they can't accidentally call broader
/// registry operations.
pub trait SessionRevoker: Send + Sync + 'static {
    /// Invalidate every session belonging to the user.
    ///
    /// # Errors
    ///
    /// [`RevocationError`] when the registry backend failed, so the user's
    /// sessions may still be valid.
    fn invalidate_user<'a>(
        &'a self,
        user_id: &'a crate::authn::ids::UserId,
    ) -> Pin<Box<dyn Future<Output = Result<(), RevocationError>> + Send + 'a>>;

    /// Invalidate a single session for the user, and answer the key it was
    /// under: [`SessionRegistry::invalidate_session`].
    ///
    /// # Errors
    ///
    /// [`RevocationError`] when the registry backend failed, so the session
    /// may still be valid.
    fn invalidate_session<'a>(
        &'a self,
        user_id: &'a crate::authn::ids::UserId,
        session: &'a SessionKey,
    ) -> Pin<Box<dyn Future<Output = Result<Option<SessionKey>, RevocationError>> + Send + 'a>>;

    /// The key the session once under `session` is under now:
    /// [`SessionRegistry::current_key`]. `Ok(None)` when the registry holds
    /// no live session under it and no record of a move from it.
    ///
    /// Required: a logout that holds a key from before a rotation finds the
    /// session by it, and a handle that answered `None` for every key would
    /// let that session stay signed in.
    ///
    /// # Errors
    ///
    /// [`RevocationError`] when the registry backend failed, so nothing is
    /// known.
    fn current_key<'a>(
        &'a self,
        user_id: &'a crate::authn::ids::UserId,
        session: &'a SessionKey,
    ) -> Pin<Box<dyn Future<Output = Result<Option<SessionKey>, RevocationError>> + Send + 'a>>;
}

/// What the registry can say about one session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionLiveness {
    /// The registry holds the session as valid.
    Valid,
    /// The registry answered and does not hold the session as valid.
    Gone,
    /// The registry could not answer (an error), so nothing is known.
    Unknown,
}

/// Dyn-safe full handle for the session registry. Adds session
/// registration + validity-check + active-session listing on top of
/// [`SessionRevoker`].
pub trait SessionRegistryHandle: SessionRevoker {
    /// Whether the named session is still valid for the user:
    /// [`SessionLiveness::Gone`] only when the registry answered that it is
    /// not, and [`SessionLiveness::Unknown`] when it could not answer. A
    /// check lets `Valid` alone through; what ends a session, or drops state
    /// for an ended one, acts on `Gone` alone.
    fn liveness<'a>(
        &'a self,
        user_id: &'a crate::authn::ids::UserId,
        session: &'a SessionKey,
    ) -> Pin<Box<dyn Future<Output = SessionLiveness> + Send + 'a>>;

    /// Register a session under the user, admitted when `admission` says
    /// its checks ran: [`SessionRegistry::register`]. Returns `true` when
    /// the registry holds it, `false` on registry error and when the user's
    /// sessions were ended at or after the time it was admitted
    /// ([`RegisterOutcome::EndedSince`]). A caller that needs the registry
    /// to track the session (signup, factor completion) clears the session
    /// and refuses authentication on `false`.
    ///
    /// A handler that signs a session in itself (after a refresh, say)
    /// passes the time its checks ran: `Admission::since(checked_at,
    /// clock.now())`, with `checked_at` read from the same clock before the
    /// checks, so an ending that landed between them refuses the session.
    fn register<'a>(
        &'a self,
        user_id: &'a crate::authn::ids::UserId,
        session: &'a SessionKey,
        admission: Admission,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>>;

    /// Register the session of a login that does not stand yet:
    /// [`SessionRegistry::register_pending`]. It answers as
    /// [`register`](Self::register) does. The session layer has the session
    /// stand ([`stand`](Self::stand)) once it is stored; a handler that signs
    /// a session in itself uses `register`.
    ///
    /// Required: a handle that registered the session as one that stands
    /// would let a login that comes to nothing end another session under the
    /// session limit.
    fn register_pending<'a>(
        &'a self,
        user_id: &'a crate::authn::ids::UserId,
        session: &'a SessionKey,
        admission: Admission,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>>;

    /// The login of a pending session stands: [`SessionRegistry::stand`].
    ///
    /// Required: a session nobody had stand would be left out of the session
    /// limit for good.
    ///
    /// # Errors
    ///
    /// [`RevocationError`] when the registry backend failed, so the session
    /// may still be pending.
    fn stand<'a>(
        &'a self,
        user_id: &'a crate::authn::ids::UserId,
        session: &'a SessionKey,
    ) -> Pin<Box<dyn Future<Output = Result<StandOutcome, RevocationError>> + Send + 'a>>;

    /// Move the session under `old` to `new` in one step of the registry:
    /// [`SessionRegistry::move_session`].
    ///
    /// Required: a handle has no one-step form to fall back on, and a
    /// registration followed by a removal would hold both keys between the
    /// two.
    ///
    /// # Errors
    ///
    /// [`RevocationError`] when the registry backend failed, so the session
    /// may still be under `old`, or already under `new`.
    fn move_session<'a>(
        &'a self,
        user_id: &'a crate::authn::ids::UserId,
        old: &'a SessionKey,
        new: &'a SessionKey,
    ) -> Pin<Box<dyn Future<Output = Result<MoveOutcome, RevocationError>> + Send + 'a>>;

    /// The sessions the registry holds for the user, in the order of
    /// [`SessionRegistry::active_sessions`](super::SessionRegistry::active_sessions), or the
    /// error when it could not answer. The paths that must know whose a
    /// session is before acting on it (an administrator's kick of one
    /// session) read this, so an outage refuses rather than passes as
    /// "none".
    ///
    /// Required: a registry that cannot list sessions returns the error,
    /// and the callers that may go on without the list say so themselves
    /// (see [`active_sessions`](Self::active_sessions)).
    fn held_sessions<'a>(
        &'a self,
        user_id: &'a crate::authn::ids::UserId,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<SessionKey>, RevocationError>> + Send + 'a>>;

    /// End every session of the user but `keep` in one step of the store:
    /// [`SessionRegistry::invalidate_other_sessions`].
    /// `Ok(CutOff::NotHeld)` when the registry holds no session under
    /// `keep` for the user and no record of a move from it, with nothing
    /// ended; `Ok(CutOff::KeptNone { .. })` when another request had moved
    /// that session, which is then ended with the rest.
    ///
    /// The provided body refuses: a handle that is not built over a
    /// [`SessionRegistry`] has no one-step form to call, and ending the
    /// sessions one by one would report a cut-off that was not made.
    /// [`SessionRegistryAdapter`] forwards to the registry.
    ///
    /// # Errors
    ///
    /// [`RevocationError`] when the registry backend failed, so the other
    /// sessions may still be valid.
    fn invalidate_other_sessions<'a>(
        &'a self,
        user_id: &'a crate::authn::ids::UserId,
        keep: &'a SessionKey,
    ) -> Pin<Box<dyn Future<Output = OtherSessionsEnded> + Send + 'a>> {
        Box::pin(async move {
            tracing::error!(
                user_id = %user_id,
                session_id = %keep.prefix(),
                "this registry handle cannot end a user's other sessions in one step"
            );
            Err(RevocationError(
                "the registry handle has no one-step form of ending the other sessions".to_owned(),
            ))
        })
    }

    /// The same list as [`held_sessions`](Self::held_sessions), under the name
    /// admin session lists use. A registry that cannot answer returns the
    /// error, never an empty list: "no sessions" and "could not ask" must not
    /// look alike to a caller that enforces a limit or revokes on the result.
    fn active_sessions<'a>(
        &'a self,
        user_id: &'a crate::authn::ids::UserId,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<SessionKey>, RevocationError>> + Send + 'a>> {
        self.held_sessions(user_id)
    }
}

/// Type-erasing adapter that turns any concrete [`SessionRegistry`] into
/// `dyn SessionRevoker` *and* `dyn SessionRegistryHandle`. One wrapper
/// for both shapes; pick the trait that matches the call site's needs.
pub struct SessionRegistryAdapter<T: SessionRegistry>(pub T);

impl<T: SessionRegistry + 'static> SessionRevoker for SessionRegistryAdapter<T> {
    fn invalidate_user<'a>(
        &'a self,
        user_id: &'a crate::authn::ids::UserId,
    ) -> Pin<Box<dyn Future<Output = Result<(), RevocationError>> + Send + 'a>> {
        Box::pin(async move {
            self.0.invalidate_user(user_id).await.map_err(|e| {
                tracing::warn!(
                    user_id = %user_id,
                    error = %e,
                    "session registry invalidate_user failed; user sessions may remain active"
                );
                RevocationError(e.to_string())
            })
        })
    }

    fn invalidate_session<'a>(
        &'a self,
        user_id: &'a crate::authn::ids::UserId,
        session: &'a SessionKey,
    ) -> Pin<Box<dyn Future<Output = Result<Option<SessionKey>, RevocationError>> + Send + 'a>>
    {
        Box::pin(async move {
            self.0
                .invalidate_session(user_id, session)
                .await
                .map_err(|e| {
                    tracing::warn!(
                        user_id = %user_id,
                        error = %e,
                        "session registry invalidate_session failed; the session may remain active"
                    );
                    RevocationError(e.to_string())
                })
        })
    }

    fn current_key<'a>(
        &'a self,
        user_id: &'a crate::authn::ids::UserId,
        session: &'a SessionKey,
    ) -> Pin<Box<dyn Future<Output = Result<Option<SessionKey>, RevocationError>> + Send + 'a>>
    {
        Box::pin(async move {
            self.0.current_key(user_id, session).await.map_err(|e| {
                tracing::warn!(
                    user_id = %user_id,
                    error = %e,
                    "session registry current_key failed; the session's current key is unknown"
                );
                RevocationError(e.to_string())
            })
        })
    }
}

/// Whether the registry holds the session it was asked to register. A refusal
/// and a failure are logged.
fn registered<E: std::fmt::Display>(
    user_id: &crate::authn::ids::UserId,
    session: &SessionKey,
    answer: Result<RegisterOutcome, E>,
) -> bool {
    match answer {
        Ok(RegisterOutcome::Registered) => true,
        Ok(RegisterOutcome::EndedSince) => {
            tracing::warn!(
                user_id = %user_id,
                session_id = %session.prefix(),
                "session registry refused a session admitted before the user's \
                 sessions were ended; caller must clear the session"
            );
            false
        }
        Err(e) => {
            tracing::warn!(
                user_id = %user_id,
                error = %e,
                "session registry register failed; caller must clear the session \
                 to avoid an Authenticated-but-untracked outcome"
            );
            false
        }
    }
}

impl<T: SessionRegistry + 'static> SessionRegistryHandle for SessionRegistryAdapter<T> {
    fn liveness<'a>(
        &'a self,
        user_id: &'a crate::authn::ids::UserId,
        session: &'a SessionKey,
    ) -> Pin<Box<dyn Future<Output = SessionLiveness> + Send + 'a>> {
        Box::pin(async move {
            match self.0.is_valid(user_id, session).await {
                Ok(true) => SessionLiveness::Valid,
                Ok(false) => SessionLiveness::Gone,
                Err(e) => {
                    tracing::warn!(
                        user_id = %user_id,
                        error = %e,
                        "session registry liveness check failed; treating as unknown"
                    );
                    SessionLiveness::Unknown
                }
            }
        })
    }

    fn register<'a>(
        &'a self,
        user_id: &'a crate::authn::ids::UserId,
        session: &'a SessionKey,
        admission: Admission,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
        Box::pin(async move {
            registered(
                user_id,
                session,
                self.0.register(user_id, session, admission).await,
            )
        })
    }

    fn register_pending<'a>(
        &'a self,
        user_id: &'a crate::authn::ids::UserId,
        session: &'a SessionKey,
        admission: Admission,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
        Box::pin(async move {
            registered(
                user_id,
                session,
                self.0.register_pending(user_id, session, admission).await,
            )
        })
    }

    fn stand<'a>(
        &'a self,
        user_id: &'a crate::authn::ids::UserId,
        session: &'a SessionKey,
    ) -> Pin<Box<dyn Future<Output = Result<StandOutcome, RevocationError>> + Send + 'a>> {
        Box::pin(async move {
            self.0.stand(user_id, session).await.map_err(|e| {
                tracing::warn!(
                    user_id = %user_id,
                    error = %e,
                    "the session registry did not confirm that a login stands"
                );
                RevocationError(e.to_string())
            })
        })
    }

    fn move_session<'a>(
        &'a self,
        user_id: &'a crate::authn::ids::UserId,
        old: &'a SessionKey,
        new: &'a SessionKey,
    ) -> Pin<Box<dyn Future<Output = Result<MoveOutcome, RevocationError>> + Send + 'a>> {
        Box::pin(async move {
            self.0.move_session(user_id, old, new).await.map_err(|e| {
                tracing::warn!(
                    user_id = %user_id,
                    error = %e,
                    "session registry move_session failed; the session may be under \
                     either key"
                );
                RevocationError(e.to_string())
            })
        })
    }

    fn held_sessions<'a>(
        &'a self,
        user_id: &'a crate::authn::ids::UserId,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<SessionKey>, RevocationError>> + Send + 'a>> {
        Box::pin(async move {
            self.0
                .active_sessions(user_id)
                .await
                .map_err(|e| RevocationError(e.to_string()))
        })
    }

    fn invalidate_other_sessions<'a>(
        &'a self,
        user_id: &'a crate::authn::ids::UserId,
        keep: &'a SessionKey,
    ) -> Pin<Box<dyn Future<Output = OtherSessionsEnded> + Send + 'a>> {
        Box::pin(async move {
            self.0
                .invalidate_other_sessions(user_id, keep)
                .await
                .map_err(|e| {
                    tracing::warn!(
                        user_id = %user_id,
                        error = %e,
                        "session registry invalidate_other_sessions failed; the user's \
                         other sessions may remain active"
                    );
                    RevocationError(e.to_string())
                })
        })
    }
}

#[cfg(test)]
mod tests;
