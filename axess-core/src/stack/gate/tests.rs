//! Unit tests of a gate's state and of the layer `.gate(..)` applies.

use super::*;
use crate::stack::{Edge, Sessionless};
use axum::body::Body;
use tower::ServiceExt;

type Ctx = GateCtx<Sessionless, Edge, u32>;

/// A gate's own state reaches its function as `GateState`.
#[tokio::test]
async fn gate_state_reads_the_gate_s_own_state() {
    let ctx: Ctx = GateCtx {
        state: 42,
        seal: PhantomData,
    };
    let (mut parts, _) = axum::http::Request::new(()).into_parts();
    let GateState(state) = GateState::<u32>::from_request_parts(&mut parts, &ctx)
        .await
        .unwrap();
    assert_eq!(state, 42);
}

async fn refuse_odd(GateState(n): GateState<u32>, request: Request, next: Next) -> Response {
    if n % 2 == 1 {
        return axum::http::StatusCode::FORBIDDEN.into_response();
    }
    next.run(request).await
}

/// The gate layer runs the function in front of the service it wraps: its
/// refusal is the answer, and its pass reaches the service.
#[tokio::test]
async fn the_gate_layer_runs_the_function_in_front_of_the_service() {
    let inner = tower::service_fn(|_: Request| async {
        Ok::<Response, Infallible>("inner".into_response())
    });
    let odd = layer_of::<_, Sessionless, Edge, _>(gate_fn_with_state(1u32, refuse_odd));
    let response = odd
        .layer(inner)
        .oneshot(Request::new(Body::empty()))
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::FORBIDDEN);
    let even = layer_of::<_, Sessionless, Edge, _>(gate_fn_with_state(2u32, refuse_odd));
    let response = even
        .layer(inner)
        .oneshot(Request::new(Body::empty()))
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
}
