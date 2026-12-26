//! Gates: functions a router runs before its handlers, typed by the level
//! they stand at.
//!
//! [`gate_fn`] and [`gate_fn_with_state`] are axum's `from_fn_with_state`
//! underneath, with a state of the stack's own: the gate's function takes
//! any extractor of that state, which is every axess extractor its level
//! allows (`ClientAddress` anywhere), [`GateState`] for the gate's own
//! state, and every extractor generic over its state (`Extension<T>`,
//! `Path<..>`). A gate is not a tower layer: it is attached with `.gate(..)`
//! ([`RouterGates`], [`MethodGates`], [`HandlerGates`]), which fixes its
//! level and edge from the router it is attached to.

use std::convert::Infallible;
use std::marker::PhantomData;

use axum::Router;
use axum::extract::{FromRequest, FromRequestParts, Request};
use axum::handler::Handler;
use axum::http::request::Parts;
use axum::middleware::{FromFn, Next, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::MethodRouter;
use tower::{Layer, Service};

use super::{EdgeProfile, Level, PathGate, Stacked, sealed};

/// The service a gate wraps: a route, a method router's route or one
/// handler's service.
pub trait InnerService:
    Service<Request, Error = Infallible, Response: IntoResponse, Future: Send + 'static>
    + Clone
    + Send
    + Sync
    + 'static
{
}

impl<I> InnerService for I
where
    I: Service<Request, Error = Infallible> + Clone + Send + Sync + 'static,
    I::Response: IntoResponse,
    I::Future: Send + 'static,
{
}

/// The service a gate makes of the one it wraps.
pub trait GateService:
    Service<Request, Response = Response, Error = Infallible, Future: Send + 'static>
    + Clone
    + Send
    + Sync
    + 'static
{
}

impl<V> GateService for V
where
    V: Service<Request, Response = Response, Error = Infallible> + Clone + Send + Sync + 'static,
    V::Future: Send + 'static,
{
}

/// A gate at level `L` under edge `E`; `M` is inferred (for a gate
/// function, its extractors).
///
/// Sealed against calls as well as implementations: its one method takes a
/// type code outside axess cannot name, so nothing outside axess turns a
/// gate into a layer and hands it to `Router::layer`.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not a gate of the level and edge it is attached at",
    note = "a gate function takes extractors of the stack's state: the axess extractors its \
            level allows, `GateState<T>` for its own state, and extractors generic over the \
            state; it sees no application state"
)]
pub trait IntoGate<L: Level, E: EdgeProfile, M: 'static>:
    sealed::IntoGate + Clone + Send + Sync + 'static
{
    #[doc(hidden)]
    type Service<I: InnerService>: GateService;

    #[doc(hidden)]
    fn wrap<I: InnerService>(&self, inner: I, _: sealed::Token) -> Self::Service<I>;
}

/// A gate that carries nothing axess reads from the route it wraps, so it
/// may wrap a whole router, its fallback included. What a gate function of
/// yours reads (a `Path`, a header) is yours: axess cannot see it. Sealed.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not a gate that may wrap a whole router",
    note = "attach a gate whose resource is a path placeholder through `route_gate!`"
)]
pub trait RouterWide: sealed::RouterWide {}

/// A gate function and its state: [`gate_fn`], [`gate_fn_with_state`].
#[derive(Clone)]
pub struct GateFn<F, T> {
    f: F,
    state: T,
}

impl<F, T> std::fmt::Debug for GateFn<F, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GateFn").finish_non_exhaustive()
    }
}

/// A gate from `f`, an async function whose arguments are extractors of the
/// stack's state, then the request and `Next`, as axum's `from_fn` takes.
pub fn gate_fn<F>(f: F) -> GateFn<F, ()> {
    GateFn { f, state: () }
}

/// A gate from `f` with a state of its own, which `f` reads as
/// [`GateState<T>`]: the dependencies a gate needs go here, since a gate
/// sees no application state.
pub fn gate_fn_with_state<F, T: Clone + Send + Sync + 'static>(state: T, f: F) -> GateFn<F, T> {
    GateFn { f, state }
}

impl<F, T> sealed::IntoGate for GateFn<F, T> {}
impl<F, T> sealed::RouterWide for GateFn<F, T> {}
impl<F, T> RouterWide for GateFn<F, T> {}

pub mod ctx {
    //! The state a gate function's extractors run under.

    use std::marker::PhantomData;

    use super::super::{EdgeProfile, Level, StackState, sealed};

    /// A gate's state: its own `T`, with the level and edge it stands at.
    pub struct GateCtx<L, E, T> {
        pub(crate) state: T,
        pub(crate) seal: PhantomData<fn() -> (L, E)>,
    }

    impl<L, E, T: Clone> Clone for GateCtx<L, E, T> {
        fn clone(&self) -> Self {
            Self {
                state: self.state.clone(),
                seal: PhantomData,
            }
        }
    }

    impl<L, E, T> sealed::StackState for GateCtx<L, E, T> {}
    impl<L, E, T> StackState for GateCtx<L, E, T>
    where
        L: Level,
        E: EdgeProfile,
        T: Clone + Send + Sync + 'static,
    {
        type Level = L;
        type Edge = E;
    }
}

use ctx::GateCtx;

/// A gate's own state, for its function: `GateState(db): GateState<Db>`.
/// axum's `State<T>` does not reach a gate's state.
#[derive(Debug, Clone, Copy, Default)]
pub struct GateState<T>(pub T);

impl<L, E, T> FromRequestParts<GateCtx<L, E, T>> for GateState<T>
where
    L: Level,
    E: EdgeProfile,
    T: Clone + Send + Sync + 'static,
{
    type Rejection = Infallible;

    async fn from_request_parts(
        _: &mut Parts,
        state: &GateCtx<L, E, T>,
    ) -> Result<Self, Self::Rejection> {
        Ok(GateState(state.state.clone()))
    }
}

macro_rules! impl_gate_fn {
    ([$($ty:ident),*], $last:ident) => {
        impl<L, E, F, T, Fut, Out, $($ty,)* $last> IntoGate<L, E, ($($ty,)* $last,)>
            for GateFn<F, T>
        where
            L: Level,
            E: EdgeProfile,
            T: Clone + Send + Sync + 'static,
            F: FnMut($($ty,)* $last, Next) -> Fut + Clone + Send + Sync + 'static,
            $( $ty: FromRequestParts<GateCtx<L, E, T>> + Send + 'static, )*
            $last: FromRequest<GateCtx<L, E, T>> + Send + 'static,
            Fut: Future<Output = Out> + Send + 'static,
            Out: IntoResponse + 'static,
        {
            type Service<I: InnerService> = FromFn<F, GateCtx<L, E, T>, I, ($($ty,)* $last,)>;

            fn wrap<I: InnerService>(&self, inner: I, _: sealed::Token) -> Self::Service<I> {
                let ctx = GateCtx { state: self.state.clone(), seal: PhantomData };
                from_fn_with_state(ctx, self.f.clone()).layer(inner)
            }
        }
    };
}

impl_gate_fn!([], T1);
impl_gate_fn!([T1], T2);
impl_gate_fn!([T1, T2], T3);
impl_gate_fn!([T1, T2, T3], T4);
impl_gate_fn!([T1, T2, T3, T4], T5);
impl_gate_fn!([T1, T2, T3, T4, T5], T6);
impl_gate_fn!([T1, T2, T3, T4, T5, T6], T7);
impl_gate_fn!([T1, T2, T3, T4, T5, T6, T7], T8);
impl_gate_fn!([T1, T2, T3, T4, T5, T6, T7, T8], T9);
impl_gate_fn!([T1, T2, T3, T4, T5, T6, T7, T8, T9], T10);
impl_gate_fn!([T1, T2, T3, T4, T5, T6, T7, T8, T9, T10], T11);
impl_gate_fn!([T1, T2, T3, T4, T5, T6, T7, T8, T9, T10, T11], T12);
impl_gate_fn!([T1, T2, T3, T4, T5, T6, T7, T8, T9, T10, T11, T12], T13);
impl_gate_fn!(
    [T1, T2, T3, T4, T5, T6, T7, T8, T9, T10, T11, T12, T13],
    T14
);
impl_gate_fn!(
    [T1, T2, T3, T4, T5, T6, T7, T8, T9, T10, T11, T12, T13, T14],
    T15
);
impl_gate_fn!(
    [
        T1, T2, T3, T4, T5, T6, T7, T8, T9, T10, T11, T12, T13, T14, T15
    ],
    T16
);

pub mod layer {
    //! The tower layer `.gate(..)` applies.

    use std::marker::PhantomData;

    use tower::Layer;

    use super::super::{EdgeProfile, Level, sealed};
    use super::{InnerService, IntoGate};

    /// The level, edge and inferred marker a gate layer was made for.
    type Seal<L, E, M> = PhantomData<fn() -> (L, E, M)>;

    /// A gate as a tower layer, made only by `.gate(..)`.
    pub struct GateLayer<G, L, E, M> {
        pub(crate) gate: G,
        pub(crate) seal: Seal<L, E, M>,
    }

    impl<G: Clone, L, E, M> Clone for GateLayer<G, L, E, M> {
        fn clone(&self) -> Self {
            Self {
                gate: self.gate.clone(),
                seal: PhantomData,
            }
        }
    }

    impl<G, L, E, M, I> Layer<I> for GateLayer<G, L, E, M>
    where
        G: IntoGate<L, E, M>,
        L: Level,
        E: EdgeProfile,
        M: 'static,
        I: InnerService,
    {
        type Service = G::Service<I>;

        fn layer(&self, inner: I) -> Self::Service {
            self.gate.wrap(inner, sealed::Token(()))
        }
    }
}

use layer::GateLayer;

/// The layer `.gate(..)` applies.
pub(crate) fn layer_of<G, L, E, M>(gate: G) -> GateLayer<G, L, E, M> {
    GateLayer {
        gate,
        seal: PhantomData,
    }
}

/// `.gate(..)` on a stacked router.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not a router of the axess stack",
    note = "a gate is attached to a `Router<Stacked<..>>`, whose state says the level it stands at"
)]
pub trait RouterGates<L: Level, E: EdgeProfile>: Sized {
    /// `gate` around every route and the fallback (`Router::layer`): those
    /// the router holds when it is called. A route added, merged or nested
    /// afterwards is served without the gate, so attach the gate last.
    fn gate<G, M: 'static>(self, gate: G) -> Self
    where
        G: IntoGate<L, E, M> + RouterWide;

    /// `gate` around the routes only, not the fallback
    /// (`Router::route_layer`): the routes the router holds when it is
    /// called. A route added, merged or nested afterwards is served without
    /// the gate, so attach the gate last.
    ///
    /// The fallback of a router nested in this one is left out as well:
    /// `nest` makes it part of this router's fallback. Where it must be
    /// guarded, gate the nested router with [`gate`](Self::gate) before
    /// nesting it.
    ///
    /// # Panics
    ///
    /// Panics on a router without routes, as `Router::route_layer` does.
    fn gate_routes<G, M: 'static>(self, gate: G) -> Self
    where
        G: IntoGate<L, E, M> + RouterWide;
}

impl<L, A, E> RouterGates<L, E> for Router<Stacked<L, A, E>>
where
    L: Level,
    A: Clone + Send + Sync + 'static,
    E: EdgeProfile,
{
    fn gate<G, M: 'static>(self, gate: G) -> Self
    where
        G: IntoGate<L, E, M> + RouterWide,
    {
        self.layer(layer_of(gate))
    }

    fn gate_routes<G, M: 'static>(self, gate: G) -> Self
    where
        G: IntoGate<L, E, M> + RouterWide,
    {
        self.route_layer(layer_of(gate))
    }
}

/// `.gate(..)` on a stacked method router.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not a method router of the axess stack",
    note = "a gate is attached to a `MethodRouter<Stacked<..>>`, whose state says the level it \
            stands at"
)]
pub trait MethodGates<L: Level, E: EdgeProfile>: Sized {
    /// `gate` around every method and the 405 fallback
    /// (the method router's `layer`): the methods the router holds when it
    /// is called. A method added afterwards is served without the gate, so
    /// attach the gate last: `get(list).post(create).gate(g)`.
    fn gate<G, M: 'static>(self, gate: G) -> Self
    where
        G: IntoGate<L, E, M> + RouterWide;

    /// `gate` around the methods only (the method router's `route_layer`):
    /// the methods the router holds when it is called. A method added
    /// afterwards is served without the gate, so attach the gate last.
    ///
    /// # Panics
    ///
    /// Panics on a method router without methods, as its `route_layer` does.
    fn gate_routes<G, M: 'static>(self, gate: G) -> Self
    where
        G: IntoGate<L, E, M> + RouterWide;

    /// A gate whose resource id is a path placeholder, around every method
    /// and the 405 fallback, with no check of the placeholder against the
    /// route's path: for a method router routed under a `nest` prefix that
    /// holds the placeholder, which `route_gate!` cannot see. A request
    /// whose matched route lacks the placeholder is refused with 403 and an
    /// audited denial (`invalid_resource`), and an error line names the
    /// route template and the parameter.
    fn gate_unchecked_path<G, M: 'static>(self, gate: G) -> Self
    where
        G: IntoGate<L, E, M> + PathGate;
}

impl<L, A, E> MethodGates<L, E> for MethodRouter<Stacked<L, A, E>>
where
    L: Level,
    A: Clone + Send + Sync + 'static,
    E: EdgeProfile,
{
    fn gate<G, M: 'static>(self, gate: G) -> Self
    where
        G: IntoGate<L, E, M> + RouterWide,
    {
        self.layer(layer_of(gate))
    }

    fn gate_routes<G, M: 'static>(self, gate: G) -> Self
    where
        G: IntoGate<L, E, M> + RouterWide,
    {
        self.route_layer(layer_of(gate))
    }

    fn gate_unchecked_path<G, M: 'static>(self, gate: G) -> Self
    where
        G: IntoGate<L, E, M> + PathGate,
    {
        self.layer(layer_of(gate))
    }
}

/// `.gate(..)` on one method's handler: `post(create.gate(g))` wraps that
/// handler alone, as `Handler::layer` does. The method router's other
/// methods and its 405 fallback are outside it.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not a handler of a stacked router",
    note = "a gate on a handler needs the handler's state to be a stacked router's"
)]
pub trait HandlerGates<T, L: Level, A, E: EdgeProfile>: Sized {
    /// The handler, behind `gate`.
    fn gate<G, M: 'static>(self, gate: G) -> impl Handler<T, Stacked<L, A, E>>
    where
        G: IntoGate<L, E, M> + RouterWide;
}

impl<H, T, L, A, E> HandlerGates<T, L, A, E> for H
where
    H: Handler<T, Stacked<L, A, E>>,
    T: sealed::HandlerArgs + 'static,
    L: Level,
    A: Clone + Send + Sync + 'static,
    E: EdgeProfile,
{
    fn gate<G, M: 'static>(self, gate: G) -> impl Handler<T, Stacked<L, A, E>>
    where
        G: IntoGate<L, E, M> + RouterWide,
    {
        self.layer(layer_of(gate))
    }
}

// The argument tuples of axum's function handlers, `((),)` and
// `(M, T1, .., Tn)` up to sixteen extractors, and not `()`, which a method
// router is a handler of: so `.gate(..)` on a method router is
// `MethodGates::gate` alone.
macro_rules! handler_args {
    ($($t:ident),+) => {
        impl<$($t,)+> sealed::HandlerArgs for ($($t,)+) {}
    };
}

handler_args!(T1);
handler_args!(T1, T2);
handler_args!(T1, T2, T3);
handler_args!(T1, T2, T3, T4);
handler_args!(T1, T2, T3, T4, T5);
handler_args!(T1, T2, T3, T4, T5, T6);
handler_args!(T1, T2, T3, T4, T5, T6, T7);
handler_args!(T1, T2, T3, T4, T5, T6, T7, T8);
handler_args!(T1, T2, T3, T4, T5, T6, T7, T8, T9);
handler_args!(T1, T2, T3, T4, T5, T6, T7, T8, T9, T10);
handler_args!(T1, T2, T3, T4, T5, T6, T7, T8, T9, T10, T11);
handler_args!(T1, T2, T3, T4, T5, T6, T7, T8, T9, T10, T11, T12);
handler_args!(T1, T2, T3, T4, T5, T6, T7, T8, T9, T10, T11, T12, T13);
handler_args!(T1, T2, T3, T4, T5, T6, T7, T8, T9, T10, T11, T12, T13, T14);
handler_args!(
    T1, T2, T3, T4, T5, T6, T7, T8, T9, T10, T11, T12, T13, T14, T15
);
handler_args!(
    T1, T2, T3, T4, T5, T6, T7, T8, T9, T10, T11, T12, T13, T14, T15, T16
);
handler_args!(
    T1, T2, T3, T4, T5, T6, T7, T8, T9, T10, T11, T12, T13, T14, T15, T16, T17
);

#[cfg(test)]
mod tests;
