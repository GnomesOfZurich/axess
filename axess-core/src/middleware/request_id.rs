//! Request ids on every request the edge serves.
//!
//! The edge's request-id layer
//! ([`Edge::request_ids`](crate::stack::Edge::request_ids)) generates an id
//! per inbound request (UUID v4 by default), writes it to the generator's
//! header on the request and the response, and hands it to handler code as
//! [`AssignedRequestId`]. With the `accept-client-id` feature activated, a
//! valid client-supplied id is preserved (an invalid one is replaced);
//! without it, every request gets a fresh server-generated id.
//!
//! ## When to use this vs `tower-http`
//!
//! [`tower_http::request_id`](https://docs.rs/tower-http/latest/tower_http/request_id/)
//! ships `SetRequestId` + `PropagateRequestId` with the same default
//! shape. This layer also validates client-supplied ids, behind the
//! `accept-client-id` feature, and its id reaches the audit context and
//! [`AssignedRequestId`], which a header read by name cannot give a reader
//! that does not know the header.
//!
//! ## Wiring
//!
//! ```rust,no_run
//! use axess_core::client_address::TrustedProxies;
//! use axess_core::middleware::request_id::{AssignedRequestId, RequestIdConfig};
//! use axess_core::middleware::request_id::UuidGenerator;
//! use axess_core::stack::{AuthStack, Edge, Sessionless, Stacked};
//! use axum::{Router, routing::get};
//!
//! type Ids = RequestIdConfig<UuidGenerator>;
//!
//! async fn hello(id: AssignedRequestId) -> String {
//!     format!("request {id}")
//! }
//!
//! let edge = Edge::new(TrustedProxies::loopback_only()).request_ids(RequestIdConfig::default());
//! let stack = AuthStack::new((), edge);
//! let routes: Router<Stacked<Sessionless, (), Edge<std::net::SocketAddr, Ids>>> =
//!     Router::new().route("/", get(hello));
//! let served = stack.edge(routes).serve();
//! # let _ = served;
//! ```
//!
//! Custom header or generator: implement [`RequestIdGenerator`] and build
//! [`RequestIdConfig`] with the custom generator.
//! `HEADER_NAME` must be lowercase per HTTP/2 + HTTP/3.

use axess_rng::SecureRng;
use axum::{
    body::Body,
    extract::Request,
    http::header::{HeaderName, HeaderValue},
    response::Response,
};
use std::{
    cell::Cell,
    future::Future,
    marker::PhantomData,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tower::{Layer, Service};
use uuid::Uuid;

const X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");

/// The request id the layer settled on, in the request extensions, where
/// axess's own readers (the audit context, [`AssignedRequestId`]) find it.
///
/// The layer also writes it to [`RequestIdGenerator::HEADER_NAME`], so a
/// reader that knows the header name can find it there. Anything that does
/// not reads this instead: the header is whatever the generator chose to
/// call it, and `x-request-id` is only the default.
#[derive(Clone, Debug)]
pub(crate) struct AssignedId(pub(crate) String);

/// The request id the edge assigned this request: an extractor under an
/// edge built with [`request_ids`](crate::stack::Edge::request_ids), and
/// under no other.
///
/// It is not a value of the request's extensions (it is not `Sync`), so a
/// read of it there does not compile. `Display` writes the id, so
/// `to_string()` gives it as a `String`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssignedRequestId {
    id: String,
    not_sync: PhantomData<Cell<()>>,
}

impl std::fmt::Display for AssignedRequestId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.id)
    }
}

impl<S> axum::extract::FromRequestParts<S> for AssignedRequestId
where
    S: crate::stack::StackState,
    S::Edge: crate::stack::HasRequestIds,
{
    type Rejection = axum::http::StatusCode;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _: &S,
    ) -> Result<Self, Self::Rejection> {
        match parts.extensions.get::<AssignedId>() {
            Some(id) => Ok(Self {
                id: id.0.clone(),
                not_sync: PhantomData,
            }),
            None => {
                tracing::error!(
                    target: "axess::request_id",
                    "a request reached an AssignedRequestId reader without the id the edge \
                     assigns; a layer rebuilt it without its extensions; answering 500"
                );
                Err(axum::http::StatusCode::INTERNAL_SERVER_ERROR)
            }
        }
    }
}

/// Pluggable strategy for producing request IDs and selecting the header
/// name they are written under.
pub trait RequestIdGenerator {
    /// HTTP header used for the generated request ID (e.g. `x-request-id`).
    const HEADER_NAME: HeaderName;

    /// Expected length of an inbound client-supplied ID, used to validate
    /// the value when the `accept-client-id` feature is enabled.
    #[cfg(feature = "accept-client-id")]
    const ID_LENGTH: usize;

    /// Produce a fresh request ID as a [`HeaderValue`].
    ///
    /// Implementations MUST return a value whose bytes are valid ASCII
    /// (so `HeaderValue::to_str` never fails on it); the layer replaces a
    /// value that is not with a UUID.
    fn generate(&self) -> HeaderValue;
}

/// [`RequestIdGenerator`] producing UUIDv4 strings under `x-request-id`.
#[derive(Clone, Debug)]
pub struct UuidGenerator;

impl RequestIdGenerator for UuidGenerator {
    const HEADER_NAME: HeaderName = X_REQUEST_ID;

    #[cfg(feature = "accept-client-id")]
    const ID_LENGTH: usize = 36;

    fn generate(&self) -> HeaderValue {
        // UUIDv4 string is ASCII by construction: `HeaderValue::from_str`
        // cannot fail. `unwrap` here would be equally safe; `expect` names
        // the invariant so a future mutation to `generate` gets flagged.
        HeaderValue::from_str(&Uuid::new_v4().to_string())
            .expect("UUIDv4 string is always valid ASCII")
    }
}

impl Default for UuidGenerator {
    fn default() -> Self {
        Self
    }
}

/// [`RequestIdGenerator`] producing UUIDv4 strings under `x-request-id` from
/// a caller-supplied [`SecureRng`].
///
/// [`UuidGenerator`] draws from the operating system. Use this one where the
/// ids must be reproducible, passing a seeded RNG.
#[derive(Clone)]
pub struct RngUuidGenerator {
    rng: Arc<dyn SecureRng>,
}

impl RngUuidGenerator {
    /// Generate ids from `rng`.
    pub fn new(rng: impl SecureRng) -> Self {
        Self { rng: Arc::new(rng) }
    }
}

impl std::fmt::Debug for RngUuidGenerator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RngUuidGenerator").finish_non_exhaustive()
    }
}

impl RequestIdGenerator for RngUuidGenerator {
    const HEADER_NAME: HeaderName = X_REQUEST_ID;

    #[cfg(feature = "accept-client-id")]
    const ID_LENGTH: usize = 36;

    fn generate(&self) -> HeaderValue {
        HeaderValue::from_str(&axess_identity::mint_v4(&*self.rng).to_string())
            .expect("UUIDv4 string is always valid ASCII")
    }
}

/// The request-id layer's service: every request and response carries a
/// stable request id under [`RequestIdGenerator::HEADER_NAME`]. With the
/// `accept-client-id` feature, a well-formed inbound id is preserved.
#[derive(Clone, Debug)]
pub(crate) struct RequestIdService<S, G> {
    inner: S,
    generator: Arc<G>,
}

impl<S, G> RequestIdService<S, G>
where
    S: Clone,
    G: RequestIdGenerator + Clone,
{
    /// Wrap `inner` so that incoming requests are tagged with a request ID
    /// produced by `generator`.
    #[cfg(test)]
    pub(crate) fn new(inner: S, generator: G) -> Self {
        Self {
            inner,
            generator: generator.into(),
        }
    }

    /// Ensure a request ID is set in the request headers and mirrored in
    /// the request's [`AssignedId`]. Returns the header value that
    /// downstream layers should echo back on the response.
    fn ensure_request_id(&self, req: &mut Request<Body>) -> HeaderValue {
        #[cfg(feature = "accept-client-id")]
        if let Some(existing_id) = req.headers().get(&G::HEADER_NAME) {
            let existing_id = existing_id.clone();
            if let Ok(id_str) = existing_id.to_str()
                && id_str.len() == G::ID_LENGTH
                && id_str
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                match req.extensions().get::<AssignedId>() {
                    Some(ext) if ext.0 == id_str => return existing_id,
                    _ => {
                        req.extensions_mut().insert(AssignedId(id_str.to_string()));
                        return existing_id;
                    }
                }
            }
            // fallthrough: invalid client id -> generate our own below
        }

        let mut header_val = self.generator.generate();
        // A generator is required to emit visible ASCII, but this runs on
        // every request: a custom one that does not must not panic the
        // service, so its value is replaced by a UUID.
        if header_val.to_str().is_err() {
            tracing::error!(
                target: "axess::request_id",
                "RequestIdGenerator produced a non-ASCII value; using a UUID instead"
            );
            header_val = UuidGenerator.generate();
        }
        let request_id_str = String::from_utf8_lossy(header_val.as_bytes()).into_owned();
        req.headers_mut()
            .insert(&G::HEADER_NAME, header_val.clone());
        req.extensions_mut().insert(AssignedId(request_id_str));
        header_val
    }
}

impl<S, G> Service<Request<Body>> for RequestIdService<S, G>
where
    S: Service<Request<Body>, Response = Response<Body>> + Send + Clone + 'static,
    S::Future: Send + 'static,
    S::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    G: RequestIdGenerator + Send + Sync + Clone + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request<Body>) -> Self::Future {
        let request_id = self.ensure_request_id(&mut req);
        let fut = self.inner.call(req);
        Box::pin(async move {
            let mut res = fut.await?;
            if res.headers().get(G::HEADER_NAME).is_none() {
                res.headers_mut().insert(G::HEADER_NAME, request_id);
            }
            Ok(res)
        })
    }
}

/// The request ids of an edge: its generator, given to
/// [`Edge::request_ids`](crate::stack::Edge::request_ids). Not a tower
/// layer: the edge applies its layer, inside the edge slot and outside the
/// routes.
#[derive(Clone, Debug)]
pub struct RequestIdConfig<G = UuidGenerator> {
    generator: G,
}

impl<G> RequestIdConfig<G>
where
    G: RequestIdGenerator,
{
    /// Request ids produced by `generator`.
    pub fn new(generator: G) -> Self {
        Self { generator }
    }
}

impl Default for RequestIdConfig<UuidGenerator> {
    fn default() -> Self {
        Self {
            generator: UuidGenerator,
        }
    }
}

impl<G> RequestIdConfig<G>
where
    G: RequestIdGenerator + Clone,
{
    /// The layer the edge applies.
    pub(crate) fn layer(&self) -> IdLayer<G> {
        IdLayer {
            generator: self.generator.clone(),
        }
    }
}

/// The tower layer of a [`RequestIdConfig`], which the edge applies.
#[derive(Clone, Debug)]
pub(crate) struct IdLayer<G> {
    generator: G,
}

impl<S, G> Layer<S> for IdLayer<G>
where
    G: RequestIdGenerator + Clone,
{
    type Service = RequestIdService<S, G>;

    fn layer(&self, service: S) -> Self::Service {
        RequestIdService {
            inner: service,
            generator: Arc::new(self.generator.clone()),
        }
    }
}

#[cfg(test)]
mod tests;
