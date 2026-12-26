//! The edge: where a request's client address comes from, and which
//! request-scoped values the stack carries.

use std::marker::PhantomData;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::Router;
use axum::http::HeaderMap;

use super::address::{AddressLayer, AddressSource};
use super::{StackError, sealed};
use crate::client_address::{Ipv6Grouping, TrustedProxies};

#[cfg(feature = "mtls")]
use super::certificates::CertificateSource;
#[cfg(feature = "mtls")]
use rustls_pki_types::CertificateDer;

/// The connect info a served request carries: the peer the server accepted
/// the connection from.
///
/// [`Served::into_make_service`](super::Served::into_make_service) serves a
/// stack with its edge's peer type as axum's connect info, so the address
/// layer always finds it.
pub trait Peer: Clone + Send + Sync + 'static {
    /// The peer's IP address, `None` for a transport that has none (a Unix
    /// socket).
    fn ip(&self) -> Option<IpAddr>;
}

/// A peer that always has an IP address: a TCP connection's.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not a peer with an IP address of its own",
    note = "a peer with no address (a Unix socket's) is served through `Edge::unix(..)`, which \
            reads the client from the proxy's forwarded chain"
)]
pub trait IpPeer: Peer {
    /// The peer's IP address.
    fn peer_ip(&self) -> IpAddr;
}

impl Peer for SocketAddr {
    fn ip(&self) -> Option<IpAddr> {
        Some(SocketAddr::ip(self))
    }
}

impl IpPeer for SocketAddr {
    fn peer_ip(&self) -> IpAddr {
        SocketAddr::ip(self)
    }
}

/// The peer of a connection accepted on a Unix socket, which has no IP
/// address. Its edge is [`Edge::unix`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UnixPeer;

impl Peer for UnixPeer {
    fn ip(&self) -> Option<IpAddr> {
        None
    }
}

#[cfg(unix)]
impl
    axum::extract::connect_info::Connected<
        axum::serve::IncomingStream<'_, tokio::net::UnixListener>,
    > for UnixPeer
{
    fn connect_info(_: axum::serve::IncomingStream<'_, tokio::net::UnixListener>) -> Self {
        Self
    }
}

/// A peer whose connection presented a client certificate chain to a TLS
/// acceptor in this process.
///
/// A TLS deployment defines its own connect-info type, implements axum's
/// `Connected` for it from its acceptor (reading the session's
/// `peer_certificates()`), and implements this and [`Peer`] (and
/// [`IpPeer`]) for it. Its edge then reads the chain with
/// [`Edge::peer_certificates`].
#[cfg(feature = "mtls")]
#[diagnostic::on_unimplemented(
    message = "`{Self}` does not carry the client certificate chain of its connection",
    note = "a connect-info type filled from an in-process TLS acceptor implements \
            `CertifiedPeer`; behind a terminator, read its header with \
            `supplied_certificates(..)`"
)]
pub trait CertifiedPeer: Peer {
    /// The chain the client presented, leaf first, or `None`.
    fn certificates(&self) -> Option<Arc<[CertificateDer<'static>]>>;
}

/// The marker of an edge with a certificate source
/// ([`peer_certificates`](Edge::peer_certificates) or
/// [`supplied_certificates`](Edge::supplied_certificates)). A type
/// parameter only.
#[cfg(feature = "mtls")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Certificates(pub(crate) super::Private);

/// The edge of a stack, a configuration value and the profile type of
/// every router under it: where the client address comes from (its
/// constructor), how many leading bits of an IPv6 address name one client
/// ([`ipv6_grouping`](Self::ipv6_grouping)), and the request ids `R`, the
/// trace context `T` and the certificate source `C` it carries.
pub struct Edge<P = SocketAddr, R = (), T = (), C = ()> {
    pub(super) address: AddressSource<P>,
    pub(super) grouping: Ipv6Grouping,
    pub(super) request_ids: R,
    pub(super) trace_context: T,
    #[cfg(feature = "mtls")]
    pub(super) certificates: Option<CertificateSource<P>>,
    pub(super) marker: PhantomData<fn() -> C>,
}

impl<P, R, T, C> std::fmt::Debug for Edge<P, R, T, C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Edge").finish_non_exhaustive()
    }
}

impl Edge {
    /// An edge over TCP connections (`SocketAddr` connect info): the
    /// forwarded chain `proxies` vouch for, else the peer.
    ///
    /// Every request has an address: the peer is always known, and a set
    /// that trusts the peer falls back to it when the chain names nobody.
    pub fn new(proxies: TrustedProxies) -> Edge {
        Edge::from_source(AddressSource::Proxies {
            proxies,
            peer_ip: |peer: &SocketAddr| Some(peer.ip()),
        })
    }

    /// An edge over a TCP connect-info type of yours, such as one filled
    /// from a TLS acceptor: as [`new`](Self::new), with the peer's
    /// [`IpPeer::peer_ip`].
    pub fn with_peer<Q: IpPeer>(proxies: TrustedProxies) -> Edge<Q> {
        Edge::from_source(AddressSource::Proxies {
            proxies,
            peer_ip: |peer: &Q| Some(peer.peer_ip()),
        })
    }

    /// An edge over a Unix socket, whose connections have no peer address:
    /// the client is the proxy's forwarded chain, read with every
    /// connection trusted as the proxy.
    ///
    /// A Unix socket is reachable only by the processes that can open it,
    /// which is the precondition of
    /// [`TrustedProxies::private_transport`], so the set must be built from
    /// it. One built from an address set is refused with
    /// [`StackError::UnixEdgeNeedsPrivateTransport`]: it never matches a
    /// connection with no peer, so it would answer no request.
    ///
    /// A request the proxy did not label is answered 400 before anything
    /// else runs, with a body that names the missing header: the proxy in
    /// front is misconfigured. The edge's first such refusal for each reason
    /// logs one `error!` naming the nginx line for `X-Forwarded-For`, and the
    /// alternative, an overwritten `X-Real-IP`
    /// with `TrustedProxies::private_transport().proxy_overwrites_real_ip()`;
    /// later ones log at `debug!`.
    pub fn unix(proxies: TrustedProxies) -> Result<Edge<UnixPeer>, StackError> {
        if !proxies.answers_without_a_peer() {
            return Err(StackError::UnixEdgeNeedsPrivateTransport);
        }
        Ok(Edge::from_source(AddressSource::Proxies {
            proxies,
            peer_ip: |_: &UnixPeer| None,
        }))
    }

    /// An edge whose client address is `f`'s answer, else the peer's own
    /// address: for a front end whose header axess does not parse
    /// (Cloudflare's `CF-Connecting-IP`, Fly's `Fly-Client-IP`), which is
    /// authenticated by something axess cannot see.
    ///
    /// # Trust in `f`
    ///
    /// `f`'s answer must be authenticated by something: `f` receives the
    /// headers and the peer, and axess takes its word. An `f` that returns
    /// a header any caller can write puts the caller's choice into the audit
    /// trail, the lockout counter and the rate-limit bucket. Accept the
    /// header only from your front end's peer.
    ///
    /// Over a peer with no address, a request `f` names none for is answered
    /// 400, as on [`unix`](Self::unix).
    pub fn supplied<P: Peer>(
        f: impl Fn(&HeaderMap, &P) -> Option<IpAddr> + Send + Sync + 'static,
    ) -> Edge<P> {
        Edge::from_source(AddressSource::Supplied(Arc::new(f)))
    }
}

impl<P> Edge<P> {
    fn from_source(address: AddressSource<P>) -> Self {
        Edge {
            address,
            grouping: Ipv6Grouping::default(),
            request_ids: (),
            trace_context: (),
            #[cfg(feature = "mtls")]
            certificates: None,
            marker: PhantomData,
        }
    }
}

impl<P: Peer, R, T, C> Edge<P, R, T, C> {
    /// How many leading bits of an IPv6 client address name one client, in
    /// place of the default /64.
    ///
    /// The edge carries it with the address it resolves, and every
    /// per-client key reads it from there: the request rate limiter's
    /// buckets, the login throttle's key and the default device
    /// fingerprint, so the three never disagree about who one client is. A
    /// shorter prefix holds a client handed a /56 or a /48 to one budget, and
    /// everyone behind that prefix shares it. A changed grouping gives each
    /// IPv6 client a new fingerprint once.
    pub fn ipv6_grouping(mut self, grouping: Ipv6Grouping) -> Self {
        self.grouping = grouping;
        self
    }

    /// Request ids on every request: the request-id layer, inside the edge
    /// slot, writes the id to the generator's header on the request and the
    /// response, and handlers read it as
    /// [`AssignedRequestId`](crate::middleware::request_id::AssignedRequestId).
    #[cfg(feature = "request-id")]
    pub fn request_ids<G>(
        self,
        config: crate::middleware::request_id::RequestIdConfig<G>,
    ) -> Edge<P, crate::middleware::request_id::RequestIdConfig<G>, T, C>
    where
        G: crate::middleware::request_id::RequestIdGenerator + Clone + Send + Sync + 'static,
    {
        Edge {
            address: self.address,
            grouping: self.grouping,
            request_ids: config,
            trace_context: self.trace_context,
            #[cfg(feature = "mtls")]
            certificates: self.certificates,
            marker: PhantomData,
        }
    }

    /// The W3C trace context on every request: the trace-context layer,
    /// inside the request id, writes `traceparent` on the request and the
    /// response, and handlers read it as
    /// [`Traceparent`](crate::middleware::trace_context::Traceparent).
    #[cfg(feature = "trace-context")]
    pub fn trace_context(
        self,
        config: crate::middleware::trace_context::TraceContextConfig,
    ) -> Edge<P, R, crate::middleware::trace_context::TraceContextConfig, C> {
        Edge {
            address: self.address,
            grouping: self.grouping,
            request_ids: self.request_ids,
            trace_context: config,
            #[cfg(feature = "mtls")]
            certificates: self.certificates,
            marker: PhantomData,
        }
    }
}

#[cfg(feature = "mtls")]
impl<P: Peer, R, T> Edge<P, R, T, ()> {
    /// The client certificate chain from a TLS terminator in front, which
    /// passes it in a header (nginx's `X-SSL-Client-Cert`, an AWS ALB's
    /// `X-Amzn-Mtls-Clientcert`, Envoy's `X-Forwarded-Client-Cert`).
    ///
    /// `f` parses the header and receives the peer, so it can accept the
    /// header only from the terminator: that check is yours, and it is the
    /// one that matters. An `f` that reads the header from any peer lets a
    /// direct caller present any chain.
    ///
    /// `f` runs only where a chain is read: the first reader of a request
    /// ([`PeerCertificates`](super::PeerCertificates), its `Option`) calls
    /// it, and later readers take the kept chain, so a request that reads
    /// none never pays for the parse. It sees the request head as that
    /// first reader sees it, after every layer between the edge and the
    /// reader: a layer that strips the terminator's header belongs inside
    /// the first reader on each route it wraps.
    pub fn supplied_certificates(
        self,
        f: impl Fn(&HeaderMap, &P) -> Option<Vec<CertificateDer<'static>>> + Send + Sync + 'static,
    ) -> Edge<P, R, T, Certificates> {
        let source: CertificateSource<P> =
            Arc::new(move |headers: &HeaderMap, peer: &P| f(headers, peer).map(Arc::from));
        self.with_certificates(source)
    }
}

#[cfg(feature = "mtls")]
impl<P: CertifiedPeer, R, T> Edge<P, R, T, ()> {
    /// The client certificate chain from a TLS acceptor in this process,
    /// through the peer type's [`CertifiedPeer::certificates`].
    pub fn peer_certificates(self) -> Edge<P, R, T, Certificates> {
        let source: CertificateSource<P> = Arc::new(|_: &HeaderMap, peer: &P| peer.certificates());
        self.with_certificates(source)
    }
}

#[cfg(feature = "mtls")]
impl<P, R, T> Edge<P, R, T, ()> {
    fn with_certificates(self, source: CertificateSource<P>) -> Edge<P, R, T, Certificates> {
        Edge {
            address: self.address,
            grouping: self.grouping,
            request_ids: self.request_ids,
            trace_context: self.trace_context,
            certificates: Some(source),
            marker: PhantomData,
        }
    }
}

/// What a stack's types know of its edge: the peer type, and the edge
/// without its request ids and trace context ([`Bare`](Self::Bare)), the
/// profile the edge slot's gates are typed by. Sealed.
pub trait EdgeProfile: sealed::EdgeProfile + Send + Sync + 'static {
    /// The connect-info type of a served request.
    type Peer: Peer;
    /// The edge as the edge slot sees it, outside the request id and the
    /// trace context. It keeps the certificate source.
    type Bare: EdgeProfile<Peer = Self::Peer>;

    #[doc(hidden)]
    fn apply_request_layers<S>(&self, router: Router<S>, _: sealed::Token) -> Router<S>
    where
        S: Clone + Send + Sync + 'static;

    #[doc(hidden)]
    fn address_layer(&self, _: sealed::Token) -> AddressLayer<Self::Peer>;
}

/// An edge with request ids. Sealed.
#[diagnostic::on_unimplemented(
    message = "the edge `{Self}` assigns no request ids",
    note = "`AssignedRequestId` reads the id the edge's request-id layer assigns: build the edge \
            with `.request_ids(RequestIdConfig::default())`; a gate in the edge slot stands \
            outside that layer and reads none"
)]
pub trait HasRequestIds: EdgeProfile {}

/// An edge with the W3C trace context. Sealed.
#[diagnostic::on_unimplemented(
    message = "the edge `{Self}` carries no trace context",
    note = "`Traceparent` reads what the edge's trace-context layer writes: build the edge with \
            `.trace_context(TraceContextConfig::default())`; a gate in the edge slot stands \
            outside that layer and reads none"
)]
pub trait HasTraceContext: EdgeProfile {}

/// An edge with a certificate source. Sealed.
#[diagnostic::on_unimplemented(
    message = "the edge `{Self}` has no certificate source",
    note = "a client certificate needs `peer_certificates()` or `supplied_certificates(..)` on \
            the edge"
)]
pub trait HasCertificates: EdgeProfile {}

pub mod slots {
    //! What an edge's request-id and trace-context parameters do when the
    //! router goes under the edge.

    use axum::Router;

    /// A request-id parameter: none, or a configuration whose layer the
    /// edge applies.
    pub trait RequestIds: Send + Sync + 'static {
        /// `router` under the request-id layer, or as it is.
        fn apply<S: Clone + Send + Sync + 'static>(&self, router: Router<S>) -> Router<S>;
    }

    /// A trace-context parameter: none, or a configuration whose layer the
    /// edge applies.
    pub trait TraceContext: Send + Sync + 'static {
        /// `router` under the trace-context layer, or as it is.
        fn apply<S: Clone + Send + Sync + 'static>(&self, router: Router<S>) -> Router<S>;
    }

    /// A certificate parameter: none, or the marker of a source.
    pub trait CertificateMarker: Send + Sync + 'static {}

    impl RequestIds for () {
        fn apply<S: Clone + Send + Sync + 'static>(&self, router: Router<S>) -> Router<S> {
            router
        }
    }

    impl TraceContext for () {
        fn apply<S: Clone + Send + Sync + 'static>(&self, router: Router<S>) -> Router<S> {
            router
        }
    }

    impl CertificateMarker for () {}
    #[cfg(feature = "mtls")]
    impl CertificateMarker for super::Certificates {}

    #[cfg(feature = "request-id")]
    impl<G> RequestIds for crate::middleware::request_id::RequestIdConfig<G>
    where
        G: crate::middleware::request_id::RequestIdGenerator + Clone + Send + Sync + 'static,
    {
        fn apply<S: Clone + Send + Sync + 'static>(&self, router: Router<S>) -> Router<S> {
            router.layer(self.layer())
        }
    }

    #[cfg(feature = "trace-context")]
    impl TraceContext for crate::middleware::trace_context::TraceContextConfig {
        fn apply<S: Clone + Send + Sync + 'static>(&self, router: Router<S>) -> Router<S> {
            router.layer(self.layer())
        }
    }
}

impl<P, R, T, C> sealed::EdgeProfile for Edge<P, R, T, C> {}

impl<P, R, T, C> EdgeProfile for Edge<P, R, T, C>
where
    P: Peer,
    R: slots::RequestIds,
    T: slots::TraceContext,
    C: slots::CertificateMarker,
{
    type Peer = P;
    type Bare = Edge<P, (), (), C>;

    fn apply_request_layers<S>(&self, router: Router<S>, _: sealed::Token) -> Router<S>
    where
        S: Clone + Send + Sync + 'static,
    {
        // The trace context inside the request id, so a layer between them
        // never sees a trace without its request's id.
        let router = self.trace_context.apply(router);
        self.request_ids.apply(router)
    }

    fn address_layer(&self, _: sealed::Token) -> AddressLayer<P> {
        AddressLayer::new(
            self.address.clone(),
            self.grouping,
            #[cfg(feature = "mtls")]
            self.certificates.clone(),
        )
    }
}

#[cfg(feature = "request-id")]
impl<P, G, T, C> HasRequestIds for Edge<P, crate::middleware::request_id::RequestIdConfig<G>, T, C>
where
    Self: EdgeProfile,
    G: crate::middleware::request_id::RequestIdGenerator,
{
}

#[cfg(feature = "trace-context")]
impl<P, R, C> HasTraceContext
    for Edge<P, R, crate::middleware::trace_context::TraceContextConfig, C>
where
    Self: EdgeProfile,
{
}

#[cfg(feature = "mtls")]
impl<P, R, T> HasCertificates for Edge<P, R, T, Certificates> where Self: EdgeProfile {}
