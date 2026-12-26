//! Shared-secret authentication for internal machine callers.
//!
//! Some routes are called by another service rather than by a person: a
//! mail relay posting a bounce, an intake worker handing over a document,
//! a scheduler poking a job. Such a caller cannot sign in, and often the
//! only credential it can be given is a string both ends know. This
//! module makes the check for that string once, properly, instead of
//! leaving each handler to compare strings by hand.
//!
//! ## How strong this is
//!
//! **A shared secret is the weakest machine credential axess offers.**
//! Reach for it only when the caller cannot do better. From weakest to
//! strongest:
//!
//! 1. **A presented secret** ([`ServiceSecretCheck::bearer`](crate::middleware::service_secret::ServiceSecretCheck::bearer),
//!    [`ServiceSecretCheck::header`](crate::middleware::service_secret::ServiceSecretCheck::header)). The secret itself travels with
//!    every request. Anyone who sees one request (a logging proxy, a
//!    misrouted trace, a TLS-terminating load balancer you do not run)
//!    holds the credential and can replay it, against any route that
//!    accepts it, until it is rotated. It never expires on its own.
//! 2. **A signed request** ([`ServiceSecretCheck::signed`](crate::middleware::service_secret::ServiceSecretCheck::signed)). The caller
//!    sends an HMAC-SHA256 signature over a timestamp, the method, the
//!    path and the body, and the secret never leaves either end. A
//!    captured request cannot be altered, cannot be aimed at another
//!    route, is refused once it is older than the tolerance (five minutes
//!    by default), and is refused if seen twice within it. Prefer this
//!    whenever you write the caller.
//! 3. **A signed token from an identity provider** (the `jwt` feature,
//!    workload identity) or **mutual TLS** (the `mtls` feature). The
//!    caller holds a private key or a short-lived token issued to it, so
//!    the server holds nothing that would let it impersonate the caller,
//!    and credentials expire without anyone rotating them. Prefer these
//!    whenever the caller can hold a key.
//!
//! In every mode the secret is shared: whoever can read the server's
//! configuration can act as the caller. None of the modes encrypt
//! anything, so the route still needs TLS.
//!
//! ## What every mode does
//!
//! - Accepts any of several named secrets, so a secret can be rotated by
//!   adding the new one, moving callers over, then dropping the old one.
//! - Refuses a secret shorter than [`MIN_SECRET_LEN`] bytes. Generate one
//!   with `openssl rand -hex 32`.
//! - Keeps only values derived from each secret, never the secret, and
//!   compares in constant time against every configured secret on every
//!   request, so neither a secret's length nor which caller matched shows
//!   in timing.
//! - Tells the handler which caller it was, through [`ServiceSecretCaller`],
//!   which a handler takes under the routes the check covers and nowhere
//!   else.
//! - Answers `404 Not Found` when no secret is configured, so a route that
//!   has not been given a secret is indistinguishable from one that does
//!   not exist, and `401 Unauthorized` when the credential is missing or
//!   wrong.
//!
//! ## Wiring
//!
//! The stack applies the check to the routes it covers, which stand at the
//! [`ServiceSecret`](crate::stack::level::ServiceSecret) level, and gives
//! back a sessionless router: machine posts meet no session and no CSRF
//! check.
//!
//! ```rust,no_run
//! use axess_core::client_address::TrustedProxies;
//! use axess_core::middleware::service_secret::{
//!     ServiceSecret, ServiceSecretCaller, ServiceSecretCheck, ServiceSecrets, SignedRequests,
//! };
//! use axess_core::stack::{AuthStack, Edge, Stacked, level};
//! use axum::{Router, routing::post};
//!
//! async fn bounce(caller: ServiceSecretCaller) -> String {
//!     format!("accepted from {}", caller.name())
//! }
//!
//! # fn build() -> Result<(), axess_core::middleware::service_secret::ServiceSecretError> {
//! // Reads INTAKE_WEBHOOK_SECRET_FILE, falling back to INTAKE_WEBHOOK_SECRET.
//! let secrets: ServiceSecrets = ServiceSecret::from_env("intake", "INTAKE_WEBHOOK_SECRET")?
//!     .into_iter()
//!     .collect();
//!
//! let stack = AuthStack::new((), Edge::new(TrustedProxies::loopback_only()));
//! let machine: Router<Stacked<level::ServiceSecret>> =
//!     Router::new().route("/webhooks/bounce", post(bounce));
//! let machine = stack.service_secrets(
//!     ServiceSecretCheck::signed(secrets, SignedRequests::default().audience("intake"))?,
//!     machine,
//! );
//! let served = stack.edge(machine).serve();
//! # let _ = served;
//! # Ok(())
//! # }
//! ```
//!
//! The caller signs with the same secret, naming the audience, through
//! [`ServiceSigner`];
//! [`SIGNATURE_HEADER`] documents the scheme for a caller
//! not written in Rust.

mod rejection;
#[cfg(feature = "jwt")]
mod shared_replay;
mod signature;

pub use signature::{SIGNATURE_HEADER, ServiceSigner, SignedRequests};

use axum::{
    body::Body,
    extract::{FromRequestParts, Request},
    http::{
        HeaderMap, StatusCode,
        header::{AUTHORIZATION, HeaderName, HeaderValue, WWW_AUTHENTICATE},
        request::Parts,
    },
    response::{IntoResponse, Response},
};
use sha2::{Digest, Sha256};
use signature::Verifier;
use std::{
    cell::Cell,
    future::Future,
    marker::PhantomData,
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use crate::stack::{HasServiceCaller, StackState};
use subtle::{Choice, ConstantTimeEq};
use tower::{Layer, Service};
use zeroize::Zeroizing;

/// The shortest secret accepted, in bytes after trimming: 32, which is
/// what `openssl rand -hex 16` prints and half of what
/// `openssl rand -hex 32` does.
pub const MIN_SECRET_LEN: usize = 32;

/// Why a secret could not be loaded.
#[derive(Debug, thiserror::Error)]
pub enum ServiceSecretError {
    /// The secret file could not be read.
    #[error("cannot read the secret for `{name}` from {path}: {source}")]
    Read {
        /// The caller the secret belongs to.
        name: String,
        /// The file that was read.
        path: PathBuf,
        /// The underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// The secret was shorter than [`MIN_SECRET_LEN`] bytes after
    /// trimming, which includes empty.
    #[error("the secret for `{name}` is {len} bytes; at least {MIN_SECRET_LEN} are required")]
    TooShort {
        /// The caller the secret belongs to.
        name: String,
        /// Its length in bytes after trimming.
        len: usize,
    },
    /// The environment variable is set but its value is not valid UTF-8, so
    /// it cannot be the secret it was meant to be. Refused rather than read
    /// as unset, which would leave the route answering `404` in silence.
    #[error("the variable `{var}` for `{name}` is set but is not valid UTF-8")]
    NotUnicode {
        /// The caller the secret belongs to.
        name: String,
        /// The variable that was read.
        var: String,
    },
    /// A signed-request route was configured with an empty audience, or with
    /// neither an audience nor an unaddressed window.
    #[error(
        "the `audience` of a signed-request route is empty, or it has neither an `audience` (the name the route is addressed as) nor an `accept_unaddressed_until` window"
    )]
    MissingAudience,
    /// A signed-request route was given a shared replay store that records
    /// nothing, so every replica would accept a replay.
    #[error(
        "the replay store of signed requests records nothing; give it one that records what it is handed"
    )]
    ReplayStoreRecordsNothing,
}

/// One caller's secret, kept only as values derived from it.
///
/// The plaintext is not retained: a presented secret is matched against
/// its SHA-256 digest, and a signed request against an HMAC key derived
/// from it. `{:?}` shows the caller's name and nothing else.
#[derive(Clone)]
pub struct ServiceSecret {
    name: Arc<str>,
    digest: [u8; 32],
    signing_key: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for ServiceSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceSecret")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl ServiceSecret {
    /// A secret for the caller `name`.
    ///
    /// Surrounding whitespace is trimmed, so a value read from a file with
    /// a trailing newline means what it says.
    ///
    /// # Errors
    ///
    /// [`ServiceSecretError::TooShort`] when fewer than
    /// [`MIN_SECRET_LEN`] bytes are left after trimming.
    pub fn new(name: impl Into<Arc<str>>, secret: &str) -> Result<Self, ServiceSecretError> {
        let name = name.into();
        let secret = secret.trim();
        if secret.len() < MIN_SECRET_LEN {
            return Err(ServiceSecretError::TooShort {
                name: name.to_string(),
                len: secret.len(),
            });
        }
        Ok(Self {
            name,
            digest: Sha256::digest(secret.as_bytes()).into(),
            signing_key: signature::derive_key(secret.as_bytes()),
        })
    }

    /// Read the secret for `name` from a file, as mounted by a container
    /// secret store.
    ///
    /// # Errors
    ///
    /// [`ServiceSecretError::Read`] when the file cannot be read, and
    /// [`ServiceSecretError::TooShort`] when it holds too short a secret.
    pub fn from_file(
        name: impl Into<Arc<str>>,
        path: impl AsRef<Path>,
    ) -> Result<Self, ServiceSecretError> {
        let name = name.into();
        let path = path.as_ref();
        let secret = Zeroizing::new(std::fs::read_to_string(path).map_err(|source| {
            ServiceSecretError::Read {
                name: name.to_string(),
                path: path.to_path_buf(),
                source,
            }
        })?);
        Self::new(name, &secret)
    }

    /// Read the secret for `name` from the environment, following the
    /// `_FILE` convention: `{var}_FILE` names a file holding the secret
    /// and wins when set; otherwise `{var}` holds the secret itself.
    ///
    /// Returns `Ok(None)` when neither is set, which leaves the route
    /// unconfigured (and answering `404`).
    ///
    /// # Errors
    ///
    /// As [`ServiceSecret::from_file`] and [`ServiceSecret::new`]. A
    /// variable that is set but empty is an error rather than "unset", and
    /// so is one that is set but not valid UTF-8
    /// ([`ServiceSecretError::NotUnicode`]), so a misconfigured deployment
    /// fails loudly at start-up.
    pub fn from_env(
        name: impl Into<Arc<str>>,
        var: &str,
    ) -> Result<Option<Self>, ServiceSecretError> {
        let name = name.into();
        if let Some(path) = std::env::var_os(format!("{var}_FILE")) {
            return Self::from_file(name, path).map(Some);
        }
        Self::from_env_value(name, var, std::env::var(var))
    }

    /// [`from_env`](Self::from_env) after the read: what one answer of
    /// `std::env::var` means for the route. Unset leaves it unconfigured;
    /// set but not UTF-8 is a misconfiguration, not an absence.
    pub(crate) fn from_env_value(
        name: Arc<str>,
        var: &str,
        value: Result<String, std::env::VarError>,
    ) -> Result<Option<Self>, ServiceSecretError> {
        match value {
            Ok(secret) => Self::new(name, &Zeroizing::new(secret)).map(Some),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => Err(ServiceSecretError::NotUnicode {
                name: name.to_string(),
                var: var.to_owned(),
            }),
        }
    }

    /// The caller this secret identifies.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// A signer for the calling side, to sign requests that a
    /// [`ServiceSecretCheck::signed`] route verifies with this secret.
    pub fn signer(&self) -> ServiceSigner {
        ServiceSigner::from_key(self.signing_key.clone())
    }
}

/// The set of secrets a route accepts.
///
/// Empty means unconfigured: every request is answered `404`.
#[derive(Clone, Debug, Default)]
pub struct ServiceSecrets {
    secrets: Vec<ServiceSecret>,
}

impl ServiceSecrets {
    /// No secrets: the route answers `404` until one is added.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a secret, as when rotating in a new one beside the old.
    #[must_use]
    pub fn with(mut self, secret: ServiceSecret) -> Self {
        self.secrets.push(secret);
        self
    }

    /// Whether any secret is configured.
    pub fn is_configured(&self) -> bool {
        !self.secrets.is_empty()
    }

    /// The caller whose secret is `presented`, if any.
    ///
    /// Every configured secret is compared, whether or not an earlier one
    /// matched, so the time taken does not say which caller it was.
    pub fn identify(&self, presented: &[u8]) -> Option<ServiceSecretCaller> {
        self.caller_of(presented).map(ServiceSecretCaller::of)
    }

    /// [`identify`](Self::identify), as the check leaves the caller on the
    /// request.
    fn caller_of(&self, presented: &[u8]) -> Option<CallerName> {
        let presented: [u8; 32] = Sha256::digest(presented).into();
        self.first_match(|secret| secret.digest.ct_eq(&presented))
    }

    /// The first secret for which `hit` holds, having asked of every one.
    fn first_match(&self, hit: impl Fn(&ServiceSecret) -> Choice) -> Option<CallerName> {
        let mut found: Option<&ServiceSecret> = None;
        for secret in &self.secrets {
            if bool::from(hit(secret)) && found.is_none() {
                found = Some(secret);
            }
        }
        found.map(|secret| CallerName(Arc::clone(&secret.name)))
    }
}

impl FromIterator<ServiceSecret> for ServiceSecrets {
    fn from_iter<I: IntoIterator<Item = ServiceSecret>>(iter: I) -> Self {
        Self {
            secrets: iter.into_iter().collect(),
        }
    }
}

impl Extend<ServiceSecret> for ServiceSecrets {
    fn extend<I: IntoIterator<Item = ServiceSecret>>(&mut self, iter: I) {
        self.secrets.extend(iter);
    }
}

/// The name of the caller the check matched, as the check leaves it on the
/// request: the carrier [`ServiceSecretCaller`] and the limiter read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CallerName(Arc<str>);

impl CallerName {
    /// The name the matching secret was configured under.
    pub(crate) fn name(&self) -> &str {
        &self.0
    }
}

/// The name of the caller the check matched on the request whose head is
/// `parts`, or `None` for a request it never saw.
pub(crate) fn caller_name(parts: &Parts) -> Option<&str> {
    parts.extensions.get::<CallerName>().map(CallerName::name)
}

/// The internal caller a request was authenticated as: an extractor under
/// the routes of `service_secrets(..)`, whose check proved it, and under no
/// other level, where it does not compile.
///
/// It is not a value of the request's extensions (it is not `Sync`), so a
/// read of it there does not compile. Hold it by value, across an `.await`
/// included: [`name`](Self::name) hands out the name as a `String`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceSecretCaller {
    name: Arc<str>,
    not_sync: PhantomData<Cell<()>>,
}

impl ServiceSecretCaller {
    fn of(caller: CallerName) -> Self {
        Self {
            name: caller.0,
            not_sync: PhantomData,
        }
    }

    /// The name the matching secret was configured under.
    pub fn name(&self) -> String {
        self.name.to_string()
    }
}

impl<S> FromRequestParts<S> for ServiceSecretCaller
where
    S: StackState<Level: HasServiceCaller>,
{
    type Rejection = StatusCode;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        match parts.extensions.get::<CallerName>() {
            Some(caller) => Ok(Self::of(caller.clone())),
            None => {
                tracing::error!(
                    target: rejection::TARGET,
                    "a request reached a ServiceSecretCaller reader without the caller the check \
                     names: a layer rebuilt it without its extensions; answering 500"
                );
                Err(StatusCode::INTERNAL_SERVER_ERROR)
            }
        }
    }
}

/// How the caller proves it holds the secret.
#[derive(Clone, Debug)]
enum Mode {
    /// `Authorization: Bearer <secret>`.
    Bearer,
    /// The whole value of the named header is the secret.
    Header(HeaderName),
    /// A signature in [`SIGNATURE_HEADER`].
    Signed(Arc<Verifier>),
}

impl Mode {
    fn presented<'h>(&self, headers: &'h HeaderMap) -> Option<&'h [u8]> {
        match self {
            Self::Bearer => {
                let value = headers.get(AUTHORIZATION)?.as_bytes();
                let (scheme, rest) = value.split_at_checked(7)?;
                scheme
                    .eq_ignore_ascii_case(b"bearer ")
                    .then(|| rest.trim_ascii())
            }
            Self::Header(name) => Some(headers.get(name)?.as_bytes().trim_ascii()),
            Self::Signed(_) => None,
        }
    }
}

/// The check admitting only requests from a caller holding one of the
/// configured secrets, which the stack applies to the routes of
/// `service_secrets(..)`. See the
/// [module docs](crate::middleware::service_secret) for how strong each
/// mode is.
#[derive(Clone, Debug)]
pub struct ServiceSecretCheck {
    secrets: Arc<ServiceSecrets>,
    mode: Mode,
}

impl ServiceSecretCheck {
    /// Accept a secret presented as `Authorization: Bearer <secret>`.
    ///
    /// The weakest mode: the secret travels with every request and a
    /// captured one can be replayed. Prefer [`ServiceSecretCheck::signed`]
    /// when you write the caller.
    pub fn bearer(secrets: ServiceSecrets) -> Self {
        Self::with_mode(secrets, Mode::Bearer)
    }

    /// Accept a secret presented as the whole value of the header `name`.
    ///
    /// As weak as [`ServiceSecretCheck::bearer`]; for callers that can
    /// only be told to set a fixed header.
    pub fn header(secrets: ServiceSecrets, name: HeaderName) -> Self {
        Self::with_mode(secrets, Mode::Header(name))
    }

    /// Accept requests signed with a configured secret, as
    /// [`ServiceSigner`] signs them.
    ///
    /// The body is read in full to verify it, up to
    /// [`SignedRequests::max_body_bytes`], and handed on unchanged.
    ///
    /// # Errors
    ///
    /// [`ServiceSecretError::MissingAudience`] when `config` names an empty
    /// [`audience`](SignedRequests::audience), or none and no
    /// [`accept_unaddressed_until`](SignedRequests::accept_unaddressed_until)
    /// window: a route that is not addressed would accept nothing, or only a
    /// signature that can be replayed against any other recipient.
    /// [`ServiceSecretError::ReplayStoreRecordsNothing`] when `config` was
    /// given a replay store (`SignedRequests::with_replay_store`, with the
    /// `jwt` feature) that records nothing, which would let every replica accept a replay.
    pub fn signed(
        secrets: ServiceSecrets,
        config: SignedRequests,
    ) -> Result<Self, ServiceSecretError> {
        if !config.is_addressed() {
            return Err(ServiceSecretError::MissingAudience);
        }
        if !config.replay_store_records() {
            return Err(ServiceSecretError::ReplayStoreRecordsNothing);
        }
        Ok(Self::with_mode(
            secrets,
            Mode::Signed(Arc::new(Verifier::new(config))),
        ))
    }

    fn with_mode(secrets: ServiceSecrets, mode: Mode) -> Self {
        Self {
            secrets: Arc::new(secrets),
            mode,
        }
    }

    /// The check as the layer the stack applies to its routes.
    pub(crate) fn into_layer(self) -> CheckLayer {
        CheckLayer(self)
    }
}

/// The check as the layer `service_secrets(..)` applies.
#[derive(Clone, Debug)]
pub(crate) struct CheckLayer(ServiceSecretCheck);

impl<S> Layer<S> for CheckLayer {
    type Service = CheckService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        CheckService {
            inner,
            secrets: Arc::clone(&self.0.secrets),
            mode: self.0.mode.clone(),
        }
    }
}

/// The check around the routes of `service_secrets(..)`.
#[derive(Clone, Debug)]
pub(crate) struct CheckService<S> {
    inner: S,
    secrets: Arc<ServiceSecrets>,
    mode: Mode,
}

/// The answer to a request that did not authenticate.
fn refusal(secrets: &ServiceSecrets, mode: &Mode) -> Response {
    if !secrets.is_configured() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let mut response = StatusCode::UNAUTHORIZED.into_response();
    if matches!(mode, Mode::Bearer) {
        response
            .headers_mut()
            .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    }
    response
}

impl<S> Service<Request<Body>> for CheckService<S>
where
    S: Service<Request<Body>, Response = Response> + Send + Clone + 'static,
    S::Future: Send + 'static,
{
    type Response = Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Response, S::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<Body>) -> Self::Future {
        // `poll_ready` readied `self.inner`, not a clone of it: call the
        // readied one and leave a fresh clone in its place.
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let secrets = Arc::clone(&self.secrets);

        if let Mode::Signed(verifier) = &self.mode {
            let verifier = Arc::clone(verifier);
            let mode = self.mode.clone();
            return Box::pin(async move {
                // `404` without a secret; every other refusal is a bare
                // status, as no scheme names this one for a challenge.
                if !secrets.is_configured() {
                    return Ok(refusal(&secrets, &mode));
                }
                match verifier.verify(&secrets, req).await {
                    Ok(req) => inner.call(req).await,
                    Err(status) => Ok(status.into_response()),
                }
            });
        }

        let presented = self.mode.presented(req.headers());
        let caller = presented.and_then(|presented| secrets.caller_of(presented));
        let Some(caller) = caller else {
            if secrets.is_configured() {
                let why = if presented.is_some() {
                    rejection::Rejection::BadSecret
                } else {
                    rejection::Rejection::NoCredential
                };
                why.log(rejection::peer_of(&req), false);
            }
            let refused = refusal(&secrets, &self.mode);
            return Box::pin(async move { Ok(refused) });
        };
        let mut req = req;
        req.extensions_mut().insert(caller);
        Box::pin(inner.call(req))
    }
}

#[cfg(test)]
mod env_tests;
#[cfg(test)]
mod tests;
