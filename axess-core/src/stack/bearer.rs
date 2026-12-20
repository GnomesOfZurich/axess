//! The bearer level's check (feature `bearer`): the bearer-token check of
//! `axess-factors`, applied by [`AuthStack::bearer_tokens`](super::AuthStack::bearer_tokens)
//! to its routes, and the workload it proved, read with `BearerWorkload`.
//!
//! The check verifies the token of each request before any route runs:
//! one it does not accept is answered `401` with the RFC 6750 challenge,
//! and a request with none is passed on, for the routes that read
//! `Option<BearerWorkload>`. Either way the request carries what the check
//! found, so a reader tells a request with no token (`401`) from one the
//! check never saw (the defensive `500`).

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};

use axess_factors::bearer::{BearerTokenCheck, BearerWorkload, MissingBearerToken};
use axum::extract::{FromRequestParts, OptionalFromRequestParts, Request};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use tower::{Layer, Service};

use super::gate::ctx::GateCtx;
use super::{HasBearer, StackState, Stacked};
use crate::middleware::ratelimit::login::LoginCtx;

/// The tracing target of the bearer level's events: the target of the
/// warning `BearerConfig::new` logs for an issuer with no audience pin, so
/// one filter sees them all.
const TARGET: &str = "axess::factors::bearer";

/// What the check found on one request: the workload of the token it
/// accepted, or none for a request that carried no token. The check copies
/// nothing out of the workload: a route pays for a copy only when a reader
/// or a limiter asks for one.
#[derive(Clone)]
struct Carried(Option<Held>);

/// The workload of a token the check accepted. It is not `Sync`, which a
/// value of the request's extensions must be, so it is held behind a lock.
struct Held(Mutex<BearerWorkload>);

impl Held {
    fn read<R>(&self, f: impl FnOnce(&BearerWorkload) -> R) -> R {
        f(&self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

/// A copy of the request's extensions carries a copy of the workload.
impl Clone for Held {
    fn clone(&self) -> Self {
        Self(Mutex::new(self.read(BearerWorkload::clone)))
    }
}

impl Carried {
    fn new(workload: Option<BearerWorkload>) -> Self {
        Self(workload.map(|workload| Held(Mutex::new(workload))))
    }
}

/// The check's record on the request whose head is `parts`, or the `500`
/// of a request the check never saw (a layer rebuilt it without its
/// extensions).
fn record(parts: &Parts) -> Result<&Carried, StatusCode> {
    parts.extensions.get::<Carried>().ok_or_else(|| {
        tracing::error!(
            target: TARGET,
            "a request reached a reader of its bearer workload without the bearer check's \
             record: a layer rebuilt it without its extensions; answering 500"
        );
        StatusCode::INTERNAL_SERVER_ERROR
    })
}

/// The workload the check proved for the request whose head is `parts`:
/// `None` for a request that carried no token, and the `500` of a request
/// the check never saw.
fn carried(parts: &Parts) -> Result<Option<BearerWorkload>, StatusCode> {
    Ok(record(parts)?
        .0
        .as_ref()
        .map(|held| held.read(BearerWorkload::clone)))
}

/// What `f` makes of the issuer and subject of the token the check
/// accepted for the request whose head is `parts`, lent to it under the
/// workload's lock with no copy: `None` for a request that carried no
/// token, and the `500` of a request the check never saw.
pub(crate) fn carried_caller<R>(
    parts: &Parts,
    f: impl FnOnce(&str, &str) -> R,
) -> Result<Option<R>, StatusCode> {
    Ok(record(parts)?
        .0
        .as_ref()
        .map(|held| held.read(|workload| workload.with_issuer_and_subject(f))))
}

/// The check as the layer the stack applies to the bearer level's routes.
#[derive(Clone)]
pub(crate) struct CheckLayer(Arc<BearerTokenCheck>);

impl CheckLayer {
    pub(crate) fn new(check: BearerTokenCheck) -> Self {
        Self(Arc::new(check))
    }
}

impl<S> Layer<S> for CheckLayer {
    type Service = CheckService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        CheckService {
            inner,
            check: Arc::clone(&self.0),
        }
    }
}

/// The check around the bearer level's routes.
#[derive(Clone)]
pub(crate) struct CheckService<S> {
    inner: S,
    check: Arc<BearerTokenCheck>,
}

impl<S> Service<Request> for CheckService<S>
where
    S: Service<Request, Response = Response> + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Response, S::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut request: Request) -> Self::Future {
        // `poll_ready` readied `self.inner`, not a clone of it: call the
        // readied one and leave a fresh clone in its place.
        let fresh = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, fresh);
        match self.check.verify(request.headers()) {
            Ok(workload) => {
                request.extensions_mut().insert(Carried::new(workload));
                Box::pin(inner.call(request))
            }
            Err(refused) => {
                // The reason stays in the log: a body that said which check
                // failed (an unknown `kid`, the audience, the lifetime)
                // would be a probe for an attacker.
                tracing::debug!(target: TARGET, "Bearer token rejected: {refused}");
                let response = refused.into_response();
                Box::pin(async move { Ok(response) })
            }
        }
    }
}

/// `BearerWorkload` read under a state whose level is the bearer level:
/// the workload, `401` with the challenge for a request with no token, and
/// `Option<BearerWorkload>` reading `None` for it. The state types are
/// written out because `BearerWorkload` is `axess-factors`' type: the
/// three states of the stack, its routers', a gate's, and that of a login
/// handler `limit_logins` wraps.
macro_rules! bearer_reader {
    ($state:ident<$($p:ident),*>) => {
        impl<$($p),*> FromRequestParts<$state<$($p),*>> for BearerWorkload
        where
            $state<$($p),*>: StackState<Level: HasBearer>,
        {
            type Rejection = Response;

            async fn from_request_parts(
                parts: &mut Parts,
                _: &$state<$($p),*>,
            ) -> Result<Self, Self::Rejection> {
                carried(parts)
                    .map_err(IntoResponse::into_response)?
                    .ok_or_else(|| MissingBearerToken.into_response())
            }
        }

        impl<$($p),*> OptionalFromRequestParts<$state<$($p),*>> for BearerWorkload
        where
            $state<$($p),*>: StackState<Level: HasBearer>,
        {
            type Rejection = Response;

            async fn from_request_parts(
                parts: &mut Parts,
                _: &$state<$($p),*>,
            ) -> Result<Option<Self>, Self::Rejection> {
                carried(parts).map_err(IntoResponse::into_response)
            }
        }
    };
}

bearer_reader!(Stacked<L, A, E>);
bearer_reader!(GateCtx<L, E, T>);
bearer_reader!(LoginCtx<L, A, E>);

#[cfg(test)]
mod tests;
