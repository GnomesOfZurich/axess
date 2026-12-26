//! The edge's address layer: the outermost layer of a served stack.
//!
//! It resolves the client address of every request from the source the
//! edge's constructor fixed, and leaves the answer in the request for the
//! readers ([`ClientAddress`](crate::client_address::ClientAddress), the
//! audit context, the rate limiter, the device fingerprint). On an edge with
//! a certificate source it also leaves the slot through which the chain is
//! read, reading no certificate itself. A request for which no address can
//! be named is refused here with 400, before anything else runs.

use std::convert::Infallible;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::Mutex;
use std::task::{Context, Poll};

use axum::extract::{ConnectInfo, Request};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use tower::util::Either;
use tower::{Layer, Service};

use super::Peer;
use crate::client_address::{Ipv6Grouping, NoAddress, Resolved, Source, TrustedProxies};
use crate::locked::lock;

#[cfg(feature = "mtls")]
use super::certificates::{CertificateSlot, CertificateSource};

/// The target of the address layer's log lines.
const TARGET: &str = "axess::client_address";

/// An adopter's address source, given to [`Edge::supplied`](super::Edge::supplied).
pub type SupplyFn<P> = Arc<dyn Fn(&HeaderMap, &P) -> Option<IpAddr> + Send + Sync>;

/// Where an edge's client address comes from.
pub enum AddressSource<P> {
    /// The forwarded chain `proxies` vouch for, else the peer's address,
    /// which `peer_ip` reads (`None` for a peer that has none).
    Proxies {
        /// The proxies the deployment trusts.
        proxies: TrustedProxies,
        /// The peer's address.
        peer_ip: fn(&P) -> Option<IpAddr>,
    },
    /// The adopter's function, else the peer's own address.
    Supplied(SupplyFn<P>),
}

impl<P> Clone for AddressSource<P> {
    fn clone(&self) -> Self {
        match self {
            Self::Proxies { proxies, peer_ip } => Self::Proxies {
                proxies: proxies.clone(),
                peer_ip: *peer_ip,
            },
            Self::Supplied(f) => Self::Supplied(f.clone()),
        }
    }
}

impl<P: Peer> AddressSource<P> {
    /// The client address of a request from `peer`, or why there is none.
    fn resolve(&self, headers: &HeaderMap, peer: &P) -> Result<(IpAddr, Source), NoAddress> {
        match self {
            Self::Proxies { proxies, peer_ip } => proxies.resolve_or_why(headers, peer_ip(peer)),
            Self::Supplied(supply) => match supply(headers, peer) {
                Some(ip) => Ok((ip.to_canonical(), Source::Supplied)),
                None => peer
                    .ip()
                    .map(|ip| (ip.to_canonical(), Source::Peer))
                    .ok_or(NoAddress::SuppliedNone),
            },
        }
    }

    fn is_supplied(&self) -> bool {
        matches!(self, Self::Supplied(_))
    }
}

/// What every address service of one edge shares.
struct Shared<P> {
    source: AddressSource<P>,
    /// The IPv6 grouping every resolved address carries.
    grouping: Ipv6Grouping,
    #[cfg(feature = "mtls")]
    certificates: Option<CertificateSource<P>>,
    /// The reasons the edge has refused a request for. The first refusal of
    /// each logs at `error!`, the later ones at `debug!`: a caller picks some
    /// of the reasons, and must not spend the line that names the proxy's
    /// fault. Touched on a refusal only.
    refused: Mutex<Vec<NoAddress>>,
}

impl<P: Peer> Shared<P> {
    /// Whether `why` is a reason no request was refused for before.
    fn is_first(&self, why: NoAddress) -> bool {
        let mut refused = lock(&self.refused);
        let first = !refused.contains(&why);
        if first {
            refused.push(why);
        }
        first
    }

    /// Log a refusal: the first of its reason at `error!`, with what to
    /// change, the rest at `debug!`.
    fn report(&self, why: NoAddress) {
        if !self.is_first(why) {
            tracing::debug!(
                target: TARGET,
                reason = why.as_str(),
                "a request with no client address was refused with 400"
            );
            return;
        }
        if self.source.is_supplied() {
            tracing::error!(
                target: TARGET,
                reason = why.as_str(),
                "the edge's address supplier named no client address for a request on a \
                 connection that has no peer address, so the request was refused with 400; \
                 every such request is refused, and later ones log at debug. Make the \
                 supplier answer for every request the front end sends"
            );
        } else {
            tracing::error!(
                target: TARGET,
                reason = why.as_str(),
                "a request on a connection with no peer address carried no client address the \
                 proxy vouches for, so it was refused with 400; every such request is refused, \
                 and later ones for this reason log at debug. The proxy in front must set X-Forwarded-For \
                 (nginx: `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`), or \
                 overwrite X-Real-IP (nginx: `proxy_set_header X-Real-IP $remote_addr;`) with \
                 the edge built from \
                 TrustedProxies::private_transport().proxy_overwrites_real_ip()"
            );
        }
    }
}

/// The address layer of one edge. Applied by
/// [`EdgeAssembly::serve`](super::EdgeAssembly::serve), outermost.
pub struct AddressLayer<P> {
    shared: Arc<Shared<P>>,
}

impl<P> Clone for AddressLayer<P> {
    fn clone(&self) -> Self {
        Self {
            shared: self.shared.clone(),
        }
    }
}

impl<P: Peer> AddressLayer<P> {
    pub(super) fn new(
        source: AddressSource<P>,
        grouping: Ipv6Grouping,
        #[cfg(feature = "mtls")] certificates: Option<CertificateSource<P>>,
    ) -> Self {
        Self {
            shared: Arc::new(Shared {
                source,
                grouping,
                #[cfg(feature = "mtls")]
                certificates,
                refused: Mutex::default(),
            }),
        }
    }
}

impl<P, I> Layer<I> for AddressLayer<P> {
    type Service = AddressService<P, I>;

    fn layer(&self, inner: I) -> Self::Service {
        AddressService {
            shared: self.shared.clone(),
            inner,
        }
    }
}

/// The address layer's service.
pub struct AddressService<P, I> {
    shared: Arc<Shared<P>>,
    inner: I,
}

impl<P, I: Clone> Clone for AddressService<P, I> {
    fn clone(&self) -> Self {
        Self {
            shared: self.shared.clone(),
            inner: self.inner.clone(),
        }
    }
}

/// A fixed answer, for a request the layer refuses.
struct Answer(Response);

impl Service<Request> for Answer {
    type Response = Response;
    type Error = Infallible;
    type Future = std::future::Ready<Result<Response, Infallible>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: Request) -> Self::Future {
        std::future::ready(Ok(std::mem::take(&mut self.0)))
    }
}

impl<P, I> Service<Request> for AddressService<P, I>
where
    P: Peer,
    I: Service<Request, Response = Response, Error = Infallible>,
{
    type Response = Response;
    type Error = Infallible;
    type Future = tower::util::future::EitherResponseFuture<
        std::future::Ready<Result<Response, Infallible>>,
        I::Future,
    >;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut request: Request) -> Self::Future {
        let outcome = request
            .extensions()
            .get::<ConnectInfo<P>>()
            .map(|info| self.shared.source.resolve(request.headers(), &info.0));
        let answer = match outcome {
            Some(Ok((ip, source))) => {
                request.extensions_mut().insert(Resolved {
                    ip,
                    source,
                    grouping: self.shared.grouping,
                });
                #[cfg(feature = "mtls")]
                if let Some(certificates) = &self.shared.certificates {
                    request
                        .extensions_mut()
                        .insert(CertificateSlot::new(certificates.clone()));
                }
                return Either::<Answer, &mut I>::Right(&mut self.inner).call(request);
            }
            Some(Err(why)) => {
                self.shared.report(why);
                (StatusCode::BAD_REQUEST, why.body()).into_response()
            }
            // A served stack always gives its requests their connect info
            // (`Served::into_make_service`, `Served::into_test_router`). A
            // request without it was handed to the router some other way.
            None => {
                tracing::error!(
                    target: TARGET,
                    "a request reached the edge without its connect info, so no client \
                     address can be resolved; serve the stack through \
                     Served::into_make_service; answering 500"
                );
                StatusCode::INTERNAL_SERVER_ERROR.into_response()
            }
        };
        Either::<Answer, &mut I>::Left(Answer(answer)).call(request)
    }
}

#[cfg(test)]
mod tests;
