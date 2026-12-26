//! The steps the principal extractors resolve a request's principal
//! through: [`SessionPrincipals`] at the session levels, which always holds
//! the session step, and the [`WorkloadSteps`] it may add.

use std::fmt;
use std::future::Future;
use std::marker::PhantomData;
use std::pin::Pin;

use axess_identity::{IdentityError, Principal, PrincipalResolver};
use axum::http::{HeaderMap, request::Parts};

#[cfg(feature = "mtls")]
use rustls_pki_types::CertificateDer;

use super::extractor::{PrincipalRejection, same_principal};
use crate::stack::Private;

/// The most bytes of a resolver's own text a log line carries.
const RESOLVER_TEXT_BYTES: usize = 256;

/// What a request presents to a workload step: its headers, where a bearer
/// token or a terminator's credential header is read. A step made with
#[cfg_attr(feature = "mtls", doc = "[`WorkloadSteps::with_certificates`]")]
#[cfg_attr(not(feature = "mtls"), doc = "`WorkloadSteps::with_certificates`")]
/// is handed the client certificate
/// chain beside it.
#[derive(Debug, Clone, Copy)]
pub struct Presented<'a> {
    headers: &'a HeaderMap,
}

impl<'a> Presented<'a> {
    pub(crate) fn of(parts: &'a Parts) -> Self {
        Self {
            headers: &parts.headers,
        }
    }

    /// The request's headers.
    pub fn headers(&self) -> &'a HeaderMap {
        self.headers
    }
}

/// Workload steps that read what [`Presented`] gives alone: they fit under
/// every edge. A marker type parameter only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeadersOnly(Private);

/// Workload steps among which one reads the client certificate chain: they
/// fit only under an edge with a certificate source. A marker type
/// parameter only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NeedsCertificates(Private);

/// What a workload step resolves to once the request has shown it a
/// credential.
type WorkloadFuture = Pin<Box<dyn Future<Output = Result<Principal, IdentityError>> + Send>>;

/// The chain a certificate step reads, when the request presented one.
#[cfg(feature = "mtls")]
pub(crate) type Chain = std::sync::Arc<[CertificateDer<'static>]>;

/// How the steps read the chain a request presented: through the peer type
/// of the edge they were attached under, fixed there.
#[cfg(feature = "mtls")]
pub(crate) type ChainReader = fn(&Parts) -> Result<Option<Chain>, PrincipalRejection>;

/// The chain a request presented, read through the edge's peer `P`: the
/// [`ChainReader`] of an edge whose peer is `P`.
#[cfg(feature = "mtls")]
pub(crate) fn read_chain<P: crate::stack::Peer>(
    parts: &Parts,
) -> Result<Option<Chain>, PrincipalRejection> {
    crate::stack::read_certificates::<P>(parts).map_err(|_| PrincipalRejection::SessionLayerMissing)
}

/// A step's function that reads what the request presents.
type FromPresented = Box<dyn Fn(&Presented<'_>) -> Option<WorkloadFuture> + Send + Sync>;

/// A step's function that reads the certificate chain as well.
#[cfg(feature = "mtls")]
type FromChain =
    Box<dyn Fn(&Presented<'_>, &[CertificateDer<'static>]) -> Option<WorkloadFuture> + Send + Sync>;

/// One workload step, with its resolver's type erased.
enum Step {
    /// Reads what the request presents.
    Presented(FromPresented),
    /// Reads the chain the request presented as well.
    #[cfg(feature = "mtls")]
    Certificates(FromChain),
}

fn presented_step<F, R>(from_request: F) -> Step
where
    F: Fn(&Presented<'_>) -> Option<R> + Send + Sync + 'static,
    R: PrincipalResolver + 'static,
{
    Step::Presented(Box::new(move |presented| {
        let resolver = from_request(presented)?;
        Some(Box::pin(async move { resolver.resolve().await }))
    }))
}

#[cfg(feature = "mtls")]
fn certificates_step<F, R>(from_chain: F) -> Step
where
    F: Fn(&Presented<'_>, &[CertificateDer<'static>]) -> Option<R> + Send + Sync + 'static,
    R: PrincipalResolver + 'static,
{
    Step::Certificates(Box::new(move |presented, chain| {
        let resolver = from_chain(presented, chain)?;
        Some(Box::pin(async move { resolver.resolve().await }))
    }))
}

/// Workload steps: one or more, each of which builds a resolver from what a
/// request presents, or answers `None` when it presents nothing the step
/// reads.
///
/// There is no empty set of steps: [`new`](WorkloadSteps::new) and
#[cfg_attr(
    feature = "mtls",
    doc = "[`with_certificates`](WorkloadSteps::with_certificates)"
)]
#[cfg_attr(not(feature = "mtls"), doc = "`with_certificates`")]
/// take the first.
/// It is not `Clone`, so it is handed by value to the stack that holds it,
/// and never to the request's extensions.
///
/// A resolver that answers a human principal is a wiring mistake, and the
/// extractors refuse the request with
/// [`PrincipalRejection::WrongKind`].
pub struct WorkloadSteps<K = HeadersOnly> {
    steps: Vec<Step>,
    kind: PhantomData<fn() -> K>,
}

impl WorkloadSteps {
    /// A step that reads what the request presents: `from_request` builds
    /// the resolver for one request (from a bearer token, a terminator's
    /// header), or answers `None` when the request presents nothing it
    /// reads.
    pub fn new<F, R>(from_request: F) -> Self
    where
        F: Fn(&Presented<'_>) -> Option<R> + Send + Sync + 'static,
        R: PrincipalResolver + 'static,
    {
        Self {
            steps: vec![presented_step(from_request)],
            kind: PhantomData,
        }
    }

    /// A step that reads the client certificate chain the request
    /// presented: `from_chain` is called only for a request that presented
    /// one, and a request that presented none passes the step, as a bearer
    /// step passes a request with no token. Such steps fit only under an
    /// edge with a certificate source (feature `mtls`).
    #[cfg(feature = "mtls")]
    pub fn with_certificates<F, R>(from_chain: F) -> WorkloadSteps<NeedsCertificates>
    where
        F: Fn(&Presented<'_>, &[CertificateDer<'static>]) -> Option<R> + Send + Sync + 'static,
        R: PrincipalResolver + 'static,
    {
        WorkloadSteps {
            steps: vec![certificates_step(from_chain)],
            kind: PhantomData,
        }
    }
}

impl<K> WorkloadSteps<K> {
    /// Another step that reads what the request presents, after these.
    #[must_use]
    pub fn and<F, R>(mut self, from_request: F) -> Self
    where
        F: Fn(&Presented<'_>) -> Option<R> + Send + Sync + 'static,
        R: PrincipalResolver + 'static,
    {
        self.steps.push(presented_step(from_request));
        self
    }

    /// Another step that reads the client certificate chain, after these
    /// (feature `mtls`).
    #[cfg(feature = "mtls")]
    #[must_use]
    pub fn and_certificates<F, R>(mut self, from_chain: F) -> WorkloadSteps<NeedsCertificates>
    where
        F: Fn(&Presented<'_>, &[CertificateDer<'static>]) -> Option<R> + Send + Sync + 'static,
        R: PrincipalResolver + 'static,
    {
        self.steps.push(certificates_step(from_chain));
        WorkloadSteps {
            steps: self.steps,
            kind: PhantomData,
        }
    }
}

impl<K> WorkloadSteps<K> {
    /// The steps, with their kind erased, as the workload check holds them.
    /// A certificate step reads the chain through `chain`, the edge's.
    pub(crate) fn into_steps(self, #[cfg(feature = "mtls")] chain: ChainReader) -> PrincipalSteps {
        PrincipalSteps {
            workloads: self.steps,
            #[cfg(feature = "mtls")]
            chain,
        }
    }
}

impl<K> fmt::Debug for WorkloadSteps<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkloadSteps")
            .field("steps", &self.steps.len())
            .finish()
    }
}

/// The principals of the session levels: the session step, always, and
/// the workload steps after it, if any.
///
/// Built with [`session`](Self::session) or
/// [`session_and`](Self::session_and), and handed by value to a session
/// assembly's `sessions(..)`, which keeps it beside the sessions. It is not
/// `Clone`, so it never goes into the request's extensions.
pub struct SessionPrincipals<K = HeadersOnly> {
    workloads: Vec<Step>,
    kind: PhantomData<fn() -> K>,
}

impl SessionPrincipals {
    /// The session step alone: the human of the request's authenticated
    /// session.
    pub fn session() -> Self {
        Self {
            workloads: Vec::new(),
            kind: PhantomData,
        }
    }

    /// The session step, then `steps`.
    pub fn session_and<K>(steps: WorkloadSteps<K>) -> SessionPrincipals<K> {
        SessionPrincipals {
            workloads: steps.steps,
            kind: PhantomData,
        }
    }
}

impl<K> SessionPrincipals<K> {
    /// The steps, with their kind erased, as the session layer holds them.
    /// A certificate step reads the chain through `chain`, the edge's.
    pub(crate) fn into_steps(self, #[cfg(feature = "mtls")] chain: ChainReader) -> PrincipalSteps {
        PrincipalSteps {
            workloads: self.workloads,
            #[cfg(feature = "mtls")]
            chain,
        }
    }
}

impl<K> fmt::Debug for SessionPrincipals<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionPrincipals")
            .field("workload_steps", &self.workloads.len())
            .finish()
    }
}

/// The workload steps a session layer holds for its requests.
pub(crate) struct PrincipalSteps {
    workloads: Vec<Step>,
    /// What reads the chain for a certificate step: the edge's.
    #[cfg(feature = "mtls")]
    chain: ChainReader,
}

/// What the workload steps answered for a request: the workload they
/// resolved, `None` when the request presented nothing they read, or the
/// refusal.
pub(crate) type WorkloadAnswer = Result<Option<Principal>, PrincipalRejection>;

impl PrincipalSteps {
    /// The session step alone, as a detached session handle holds it.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn session_only() -> Self {
        Self {
            workloads: Vec::new(),
            // With no step, nothing asks for the chain.
            #[cfg(feature = "mtls")]
            chain: |_| Ok(None),
        }
    }

    /// Whether there is any workload step.
    pub(crate) fn has_workloads(&self) -> bool {
        !self.workloads.is_empty()
    }

    /// Every workload step, in order, on what the request presents: a
    /// credential a step refuses refuses the request, and two steps that
    /// resolve different workloads refuse it as conflicting. The edge's
    /// reader reads the certificate chain the request presented, once, for
    /// the first certificate step that asks.
    pub(crate) async fn resolve(&self, parts: &Parts) -> WorkloadAnswer {
        let presented = Presented::of(parts);
        #[cfg(feature = "mtls")]
        let mut read: Option<Option<Chain>> = None;
        let mut resolved: Option<Principal> = None;
        for step in &self.workloads {
            let begun = match step {
                Step::Presented(begin) => begin(&presented),
                #[cfg(feature = "mtls")]
                Step::Certificates(begin) => {
                    if read.is_none() {
                        read = Some((self.chain)(parts)?);
                    }
                    match read.as_ref().and_then(Option::as_ref) {
                        Some(certificates) => begin(&presented, certificates),
                        None => None,
                    }
                }
            };
            let Some(resolution) = begun else {
                continue;
            };
            // The request presented a credential: the resolver's answer
            // decides, and a refusal is never passed on to a later step.
            let principal = match resolution.await {
                Ok(Principal::Workload(workload)) => Principal::Workload(workload),
                Ok(Principal::Human(_)) => {
                    tracing::error!(
                        "a workload step of the principal chain resolved a human; refused"
                    );
                    return Err(PrincipalRejection::WrongKind);
                }
                Err(IdentityError::NotAuthenticated) => {
                    return Err(PrincipalRejection::NotAuthenticated);
                }
                Err(IdentityError::Unavailable(error)) => {
                    // The resolver may be the application's own, and its text
                    // may quote what the caller sent.
                    let error = axess_identity::log_text::log_safe(&error, RESOLVER_TEXT_BYTES);
                    tracing::warn!(
                        error,
                        "a workload step could not resolve its credential; answering 503"
                    );
                    return Err(PrincipalRejection::Unavailable);
                }
                Err(other) => return Err(PrincipalRejection::Identity(other)),
            };
            match &resolved {
                None => resolved = Some(principal),
                Some(first) if same_principal(first, &principal) => {}
                Some(_) => {
                    tracing::warn!(
                        "two credentials of one request resolved to different principals; refused"
                    );
                    return Err(PrincipalRejection::ConflictingCredentials);
                }
            }
        }
        Ok(resolved)
    }
}
