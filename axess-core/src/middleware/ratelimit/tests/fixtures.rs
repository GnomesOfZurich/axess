//! What the limiter's tests share: a configuration, sessions, requests as
//! the stack's edge and session layer leave them, and a gate as a layer of a
//! plain router at a chosen level.

use crate::client_address::{Ipv6Grouping, Resolved, Source};
use crate::middleware::ratelimit::RateLimitConfig;
use crate::session::extractor::AuthSession;
use crate::session::layer::{SessionHandle, SessionInner};
use crate::stack::gate::layer::GateLayer;
use crate::stack::{Edge, IntoGate, Level, UnixPeer};
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tower::ServiceExt;

/// Two client addresses.
pub(super) const A: [u8; 4] = [203, 0, 113, 1];
pub(super) const B: [u8; 4] = [203, 0, 113, 2];

/// `n` requests a minute.
pub(super) fn cfg(n: u32) -> RateLimitConfig {
    RateLimitConfig::builder()
        .max_requests(n)
        .window(Duration::from_secs(60))
        .build()
}

pub(super) async fn ok() -> &'static str {
    "ok"
}

pub(super) fn guest() -> AuthSession {
    let inner = SessionInner::detached(Arc::new(axess_rng::SystemRng));
    AuthSession::from_handle(SessionHandle::new(inner))
}

/// The guest of a request whose session could not be checked.
pub(super) fn unverified() -> AuthSession {
    AuthSession::from_handle(SessionHandle::new(SessionInner::detached_unverified()))
}

pub(super) async fn signed_in(user: &str, tenant: &str) -> AuthSession {
    let session = guest();
    session
        .set_authenticated(
            axess_identity::testing::user(user),
            axess_identity::testing::tenant(tenant),
            axess_clock::testing::MockClock::reference_time(),
        )
        .await;
    session
}

/// The client address the edge resolved, as it leaves it.
pub(super) fn resolve<B>(request: &mut Request<B>, ip: [u8; 4]) {
    request.extensions_mut().insert(Resolved {
        ip: ip.into(),
        source: Source::Peer,
        grouping: Ipv6Grouping::default(),
    });
}

/// `request` as the stack leaves it: its peer and client at `ip`, and the
/// session, when there is one.
pub(super) fn as_served(
    mut request: Request<Body>,
    ip: [u8; 4],
    session: Option<&AuthSession>,
) -> Request<Body> {
    resolve(&mut request, ip);
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((ip, 4000))));
    if let Some(session) = session {
        request.extensions_mut().insert(session.handle().clone());
    }
    request
}

pub(super) fn get_from(path: &str, ip: [u8; 4], session: Option<&AuthSession>) -> Request<Body> {
    as_served(Request::get(path).body(Body::empty()).unwrap(), ip, session)
}

pub(super) fn post_from(path: &str, ip: [u8; 4], session: Option<&AuthSession>) -> Request<Body> {
    as_served(
        Request::post(path).body(Body::empty()).unwrap(),
        ip,
        session,
    )
}

pub(super) async fn send(app: &axum::Router, request: Request<Body>) -> StatusCode {
    app.clone().oneshot(request).await.unwrap().status()
}

/// `gate` as the layer `.gate(..)` applies at level `L` under `Edge::new`.
pub(super) fn at<G, L>(gate: G) -> GateLayer<G, L, Edge, ()>
where
    G: IntoGate<L, Edge, ()>,
    L: Level,
{
    crate::stack::gate::layer_of(gate)
}

/// `gate` as the layer `.gate(..)` applies at level `L` under a Unix
/// socket's edge.
pub(super) fn at_unix<G, L>(gate: G) -> GateLayer<G, L, Edge<UnixPeer>, ()>
where
    G: IntoGate<L, Edge<UnixPeer>, ()>,
    L: Level,
{
    crate::stack::gate::layer_of(gate)
}
