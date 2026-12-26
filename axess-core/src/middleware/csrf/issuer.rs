//! The CSRF token handed to handlers and the issuer that mints post-rotation tokens.

use super::token::{TokenKey, mint_token};
use crate::session::id::SessionKey;
use crate::session::layer::SessionHandle;
use crate::stack::{InCsrf, StackState};
use axess_rng::SecureRng;
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use std::cell::Cell;
use std::future::Future;
use std::marker::PhantomData;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// The CSRF token for the current request, bound to the session's key as
/// the request arrived: an extractor of the guarded routes, which CSRF is
/// outside.
///
/// Inject it into an HTML form as a hidden field, or hand it to a
/// single-page app from an endpoint of its own. Taking it is what tells the
/// stack the session is needed: a request that arrived without a session
/// cookie then stores a session and sets the cookies; one whose handlers
/// take no token does not. A handler that rotates the session (a login) and
/// then renders a form takes [`CsrfTokenIssuer`] instead, which mints for the
/// rotated key.
///
/// It is not `Sync`, so it is read only as an extractor, never from the
/// request's extensions, and its accessors are owned.
pub struct CsrfFormToken {
    value: String,
    not_sync: PhantomData<Cell<()>>,
}

impl CsrfFormToken {
    fn of(value: String) -> Self {
        Self {
            value,
            not_sync: PhantomData,
        }
    }

    /// The token, for templating into a form or a header.
    pub fn into_string(self) -> String {
        self.value
    }

    /// A token of `value`, for a test that calls a handler directly
    /// (feature `testing`).
    #[cfg(any(test, feature = "testing"))]
    pub fn for_test(value: impl Into<String>) -> Self {
        Self::of(value.into())
    }
}

impl std::fmt::Debug for CsrfFormToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CsrfFormToken")
            .field("value", &"***")
            .finish_non_exhaustive()
    }
}

impl std::fmt::Display for CsrfFormToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.value)
    }
}

/// Mints the CSRF token that is valid for the session's key *as it is
/// now*, including after the handler has rotated the session: an extractor
/// of the guarded routes.
///
/// Call [`token`](Self::token) after rotating the session and embed the
/// result: it is the token the stack sets as the response cookie, so a
/// client that submits it passes the double-submit check on its next
/// request. Before any rotation it answers the token [`CsrfFormToken`]
/// does.
///
/// Taking the issuer stores a fresh guest session, whose token it may mint.
/// The one exception is a guest that runs in the place of a session bound to
/// a device key (`AuthSession::missing_key_proof`): it is stored once
/// [`token`](Self::token) was called before the handler answered, so a
/// handler that then shows no form leaves the bound session's cookie to the
/// browser.
///
/// It is not `Sync`, so it is read only as an extractor; a handler holds it
/// by value across `.await`, since `token` borrows it only for the call.
pub struct CsrfTokenIssuer {
    issuer: Issuer,
    not_sync: PhantomData<Cell<()>>,
}

impl std::fmt::Debug for CsrfTokenIssuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CsrfTokenIssuer").finish_non_exhaustive()
    }
}

impl CsrfTokenIssuer {
    /// The token bound to the session's current key.
    ///
    /// Equal to [`CsrfFormToken`] until the session's key changes; after a
    /// rotation, a token bound to the new key (minted once, then returned
    /// unchanged on every later call and used for the response cookie).
    /// The future owns what it reads, so it borrows the issuer only for the
    /// call.
    pub fn token(&self) -> impl Future<Output = CsrfFormToken> + Send + 'static {
        let issuer = self.issuer.clone();
        async move { CsrfFormToken::of(issuer.current_token().await) }
    }
}

/// Why a CSRF extractor found nothing to read: the request did not pass
/// through the CSRF step of the stack its state names, which a stack never
/// builds. Answered with a 500 and logged.
#[derive(Debug, Clone, Copy)]
pub struct CsrfMissing;

impl axum::response::IntoResponse for CsrfMissing {
    fn into_response(self) -> axum::response::Response {
        tracing::error!(
            "a CSRF extractor found no token from the CSRF step; the request did not pass \
             through the stack's CSRF"
        );
        axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response()
    }
}

impl<S> FromRequestParts<S> for CsrfFormToken
where
    S: StackState<Level: InCsrf>,
{
    type Rejection = CsrfMissing;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        let issuer = parts.extensions.get::<Issuer>().ok_or(CsrfMissing)?;
        Ok(CsrfFormToken::of(issuer.entry_token()))
    }
}

impl<S> FromRequestParts<S> for CsrfTokenIssuer
where
    S: StackState<Level: InCsrf>,
{
    type Rejection = CsrfMissing;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        let issuer = parts.extensions.get::<Issuer>().ok_or(CsrfMissing)?.clone();
        issuer.note_read();
        Ok(CsrfTokenIssuer {
            issuer,
            not_sync: PhantomData,
        })
    }
}

/// What the CSRF step leaves on the request for its extractors: the token
/// for the session's key at entry, and what mints one for a rotated key.
/// Crate-private, so no code outside axess reads it from the extensions.
#[derive(Clone)]
pub(crate) struct Issuer {
    state: Arc<IssuerState>,
}

struct IssuerState {
    signing_key: Arc<TokenKey>,
    rng: Arc<dyn SecureRng>,
    handle: Option<SessionHandle>,
    /// Session key observed at request entry and the token handed out for it.
    entry: Option<(SessionKey, String)>,
    /// The token for the entry key when there is no session to bind one to.
    unbound: String,
    /// Token minted for a session key the handler rotated to.
    rotated: std::sync::Mutex<Option<(SessionKey, String)>>,
    /// Set once a handler takes a token or the issuer.
    read: AtomicBool,
    /// Set once a handler has a token, from the issuer or in place of it.
    handed_out: AtomicBool,
}

impl Issuer {
    pub(super) fn new(
        signing_key: Arc<TokenKey>,
        rng: Arc<dyn SecureRng>,
        handle: Option<SessionHandle>,
        entry: Option<SessionKey>,
        entry_token: String,
    ) -> Self {
        Self {
            state: Arc::new(IssuerState {
                signing_key,
                rng,
                handle,
                entry: entry.map(|key| (key, entry_token.clone())),
                unbound: entry_token,
                rotated: std::sync::Mutex::new(None),
                read: AtomicBool::new(false),
                handed_out: AtomicBool::new(false),
            }),
        }
    }

    fn note_read(&self) {
        self.state.read.store(true, Ordering::Relaxed);
    }

    fn note_handed_out(&self) {
        self.note_read();
        self.state.handed_out.store(true, Ordering::Relaxed);
    }

    /// Whether a handler took a token or the issuer.
    pub(super) fn was_read(&self) -> bool {
        self.state.read.load(Ordering::Relaxed)
    }

    /// Whether a handler has a token, which the issuer alone is not.
    pub(super) fn was_handed_out(&self) -> bool {
        self.state.handed_out.load(Ordering::Relaxed)
    }

    /// The token for the session's key at entry, noted as read.
    pub(super) fn entry_token(&self) -> String {
        self.note_handed_out();
        match &self.state.entry {
            Some((_, token)) => token.clone(),
            None => self.state.unbound.clone(),
        }
    }

    /// The token for the session's key now, noted as read; empty when the
    /// request carries no session. A request that left its session to another
    /// one has no key of its own that a cookie will name: its token stays the
    /// one it entered with.
    pub(super) async fn current_token(&self) -> String {
        self.note_handed_out();
        let Some(handle) = &self.state.handle else {
            return String::new();
        };
        let current = {
            let session = handle.0.read().await;
            (!session.has_none()).then(|| session.client_key())
        };
        match current {
            Some(key) => self.token_for(key),
            None => self.entry_token(),
        }
    }

    pub(super) fn token_for(&self, current: SessionKey) -> String {
        if let Some((entry_key, token)) = &self.state.entry
            && *entry_key == current
        {
            return token.clone();
        }
        let mut rotated = self
            .state
            .rotated
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match rotated.as_ref() {
            Some((id, token)) if *id == current => token.clone(),
            _ => {
                let token = mint_token(
                    current.as_bytes(),
                    &self.state.signing_key,
                    &*self.state.rng,
                );
                *rotated = Some((current, token.clone()));
                token
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_output_does_not_carry_the_token() {
        let token = CsrfFormToken::of("tok-1234567890".to_owned());
        assert!(!format!("{token:?}").contains("tok-1234567890"));
        assert!(!format!("{token:#?}").contains("tok-1234567890"));
    }
}
