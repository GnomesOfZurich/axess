//! A limiter inside an authenticating gate: [`Then`], with one attachment
//! per key that may stand there, each with the bound its key adds. The gate
//! hands the limiter the session and the snapshot it read, so the limiter
//! reads the session no second time and has no caller without a principal.

use std::convert::Infallible;
use std::marker::PhantomData;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::extract::Request;
use axum::http::request::Parts;
use axum::response::Response;
use tower::Service;

use super::keys::{self, Target};
use super::limiter::{LimitFuture, RateLimiter, Refused, Shared, answer, custom_target, limit_key};
use super::request_address::{address_target, peer_target};
use crate::session::extractor::{AuthSnapshot, ReadOnlySession};
use crate::stack::{
    AuthGate, EdgeProfile, InSession, InnerService, IntoGate, IpPeer, Level, Peer, RouterWide,
    SignedIn, SignedInGate, gate_kind,
};

/// A gate, then a limiter inside it: what
/// [`AuthGate::then`](crate::stack::AuthGate::then) builds. The limiter runs
/// only for the requests the gate admits, which are signed in, and keys on
/// the session the gate admitted. It is a whole-router gate exactly when its
/// gate is, and a path gate when its gate is one.
pub struct Then<G, R> {
    gate: G,
    limiter: R,
}

impl<G, R> Then<G, R> {
    pub(crate) fn new(gate: G, limiter: R) -> Self {
        Self { gate, limiter }
    }
}

impl<G: Clone, R: Clone> Clone for Then<G, R> {
    fn clone(&self) -> Self {
        Self {
            gate: self.gate.clone(),
            limiter: self.limiter.clone(),
        }
    }
}

impl<G: std::fmt::Debug, R: std::fmt::Debug> std::fmt::Debug for Then<G, R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Then")
            .field("gate", &self.gate)
            .field("limiter", &self.limiter)
            .finish()
    }
}

impl<G, R> crate::stack::sealed::IntoGate for Then<G, R> {}
impl<G: RouterWide, R> crate::stack::sealed::RouterWide for Then<G, R> {}
impl<G: RouterWide, R> RouterWide for Then<G, R> {}

#[cfg(feature = "authz")]
impl<R> crate::stack::sealed::PathGate for Then<crate::stack::AuthGate<true>, R> {}
#[cfg(feature = "authz")]
impl<R> crate::stack::PathGate for Then<crate::stack::AuthGate<true>, R> {
    fn path_template(&self, token: crate::stack::sealed::Token) -> &'static str {
        self.gate.path_template(token)
    }
}

/// An authenticating gate and the limiter keyed on `K` inside it, around
/// the service they guard, at level `L` under an edge whose peer is `P`.
pub struct ThenService<I, K, L, P> {
    gate: SignedInGate,
    inner: I,
    shared: Arc<Shared<K>>,
    seal: PhantomData<fn() -> (L, P)>,
}

impl<I: Clone, K, L, P> Clone for ThenService<I, K, L, P> {
    fn clone(&self) -> Self {
        Self {
            gate: self.gate.clone(),
            inner: self.inner.clone(),
            shared: Arc::clone(&self.shared),
            seal: PhantomData,
        }
    }
}

impl<I, K, L, P> std::fmt::Debug for ThenService<I, K, L, P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ThenService").finish_non_exhaustive()
    }
}

/// `Then`'s attachment for a limiter keyed on `$k`, with the bounds that
/// key adds inside an authenticating gate beyond the gate's own, and its
/// `Service`: `$key` names the bucket of a request the gate admitted, whose
/// head is `$parts`, from the session `$session` and the snapshot
/// `$snapshot` the gate read, with the limiter's state in `$shared`. Each
/// is a pattern, `_` where the key does not read it.
macro_rules! strict_gate {
    (
        $k:ty,
        [$($bound:tt)*],
        |$shared:pat_param, $parts:pat_param, $session:pat_param, $snapshot:pat_param| $key:expr
    ) => {
        impl<const PATH: bool, L, E> IntoGate<L, E, ()>
            for Then<AuthGate<PATH, gate_kind::Authenticating>, RateLimiter<$k>>
        where
            L: InSession,
            E: EdgeProfile,
            $($bound)*
        {
            type Service<I: InnerService> = ThenService<I, $k, L, E::Peer>;

            fn wrap<I: InnerService>(
                &self,
                inner: I,
                _: crate::stack::sealed::Token,
            ) -> Self::Service<I> {
                ThenService {
                    gate: self.gate.signed_in(),
                    inner,
                    shared: Arc::clone(&self.limiter.shared),
                    seal: PhantomData,
                }
            }
        }

        impl<I, L, P> Service<Request> for ThenService<I, $k, L, P>
        where
            I: InnerService,
            L: Level,
            P: Peer,
        {
            type Response = Response;
            type Error = Infallible;
            type Future = LimitFuture<Infallible>;

            fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
                self.inner.poll_ready(cx)
            }

            fn call(&mut self, req: Request) -> Self::Future {
                // The service polled ready answers this request; a clone of
                // it waits for the next poll.
                let fresh = self.inner.clone();
                let inner = std::mem::replace(&mut self.inner, fresh);
                let gate = self.gate.clone();
                let shared = Arc::clone(&self.shared);
                Box::pin(async move {
                    let (head, body) = req.into_parts();
                    let SignedIn {
                        parts: mut head,
                        session,
                        snapshot,
                    } = match gate.admit(head).await {
                        Ok(signed_in) => signed_in,
                        Err(refused) => return Ok(*refused),
                    };
                    let target: Result<Target, Refused> = async {
                        let $shared: &Shared<$k> = &shared;
                        let $parts: &mut Parts = &mut head;
                        let $session: &ReadOnlySession = &session;
                        let $snapshot: &AuthSnapshot = &snapshot;
                        $key
                    }
                    .await;
                    answer(&shared, target, inner, head, body).await
                })
            }
        }
    };
}

strict_gate!(limit_key::ClientAddress, [], |_, parts, _, _| {
    address_target(parts, "ip:")
});
strict_gate!(
    limit_key::Peer,
    [E::Peer: IpPeer,],
    |_, parts, _, _| peer_target::<P>(parts)
);
strict_gate!(limit_key::User, [], |_, _, _, snapshot| Ok(
    keys::user_target(&snapshot.user_id)
));
strict_gate!(limit_key::Tenant, [], |_, _, _, snapshot| Ok(
    keys::tenant_target(&snapshot.tenant_id)
));
strict_gate!(limit_key::Header, [], |shared, parts, _, snapshot| Ok(
    keys::header_target(&snapshot.user_id, parts.headers.get(shared.key()))
));
strict_gate!(limit_key::Custom<L>, [], |shared, parts, session, _| {
    custom_target::<L>(shared.key(), parts, Some(session)).await
});
