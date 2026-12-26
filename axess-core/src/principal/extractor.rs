//! Axum extractors for [`Principal`].
//!
//! `AuthPrincipal` resolves whichever principal kind the current request
//! presents; `AuthHumanPrincipal` and `AuthWorkloadPrincipal` narrow to a
//! specific variant and reject the other.
//!
//! # Resolution
//!
//! Under `workloads(..)` the extractors resolve through the
//! [`WorkloadSteps`](super::WorkloadSteps) it holds, whose answer is kept for
//! the request in the level's check: each credential is presented to its
//! resolver once however many extractors and limiters ask, and not at all
//! when none does. There is no session there, so no person.
//!
//! At a session level the extractors resolve through the
//! [`SessionPrincipals`](super::SessionPrincipals) the session assembly was
//! given: the request's session, read afresh by each extractor through
//! [`SessionResolver`], then the workload steps, whose answer is kept for
//! the request, so each credential is presented to its resolver once
//! however many extractors ask, and not at all when none does. A request
//! the session step refuses presents no workload credential. A credential
//! a step refuses refuses the request in each extractor, and so do two
//! credentials that resolve to different principals. A later extractor
//! takes the answer the steps gave the first: a credential a gate rewrote
//! after that is not presented again.
//!
//! # Naming
//!
//! Wrappers are named `Auth*` to parallel
//! [`crate::AuthSession`], the existing extractor pattern.
//! Foreign-type orphan rules forbid implementing
//! [`axum::extract::FromRequestParts`] directly on
//! [`axess_identity::Principal`] from inside axess-core (both types are
//! foreign); the local newtype absorbs that constraint while
//! [`std::ops::Deref`] keeps access ergonomic.

use std::ops::Deref;

use axess_identity::{
    HumanPrincipal, IdentityError, Principal, PrincipalResolver, WorkloadPrincipal,
};
use axum::extract::FromRequestParts;
use axum::http::{StatusCode, request::Parts};
use axum::response::IntoResponse;

use super::session_resolver::SessionResolver;
use crate::AuthSession;
use crate::stack::{HasPrincipals, InSession, Level, StackState};

/// Axum extractor that resolves the calling [`Principal`] (human or
/// workload) for the current request.
///
#[cfg_attr(feature = "testing", doc = "```")]
#[cfg_attr(not(feature = "testing"), doc = "```ignore")]
/// use axess_core::principal::{AuthPrincipal, Principal};
/// # use axess_core::principal::{Issuer, MockResolver, TrustDomain, WorkloadId, WorkloadPrincipal};
/// # use axess_core::stack::{AuthStack, Stacked, level};
/// # use axess_core::{principal::WorkloadSteps, testing::test_edge};
/// # use axum::{Router, body::Body, http::Request, routing::get};
/// # use tower::ServiceExt;
///
/// async fn handler(principal: AuthPrincipal) -> String {
///     match &*principal {
///         Principal::Human(h) => format!("hello {}", h.user_id),
///         Principal::Workload(w) => format!("workload {}", w.workload_id),
///     }
/// }
/// # #[tokio::main]
/// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
/// # let caller = Principal::Workload(WorkloadPrincipal {
/// #     workload_id: WorkloadId::parse("spiffe://example.org/billing/acme")?,
/// #     trust_domain: TrustDomain::new("example.org")?,
/// #     issuer: Issuer::Cli,
/// #     tenant_id: axess_identity::testing::tenant("acme"),
/// #     tenant_slug: "acme".into(),
/// #     service_name: "billing".into(),
/// #     attributes: Default::default(),
/// # });
/// # let steps = WorkloadSteps::new(move |presented| {
/// #     presented.headers().get("x-caller").map(|_| MockResolver::new(caller.clone()))
/// # });
/// # let routes: Router<Stacked<level::Workload>> = Router::new().route("/", get(handler));
/// # let stack = AuthStack::new((), test_edge());
/// # let routes = stack.workloads(steps, routes);
/// # let app = stack.edge(routes).serve().into_test_router(([127, 0, 0, 1], 40_000).into());
/// # let known = Request::get("/").header("x-caller", "billing").body(Body::empty())?;
/// # let answer = app.clone().oneshot(known).await?.into_body();
/// # let answer = axum::body::to_bytes(answer, 1024).await?;
/// # assert_eq!(&answer[..], b"workload spiffe://example.org/billing/acme");
/// # let nobody = app.oneshot(Request::get("/").body(Body::empty())?).await?;
/// # assert_eq!(nobody.status(), 401);
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct AuthPrincipal(pub Principal);

impl AuthPrincipal {
    /// Consume the wrapper and return the underlying [`Principal`].
    pub fn into_inner(self) -> Principal {
        self.0
    }
}

impl Deref for AuthPrincipal {
    type Target = Principal;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Axum extractor that narrows to a human principal: it runs the
/// principal steps as [`AuthPrincipal`] does, and admits the
/// principal the request resolves to when it is a human. A request that
/// resolves to a workload is rejected with [`PrincipalRejection::WrongKind`].
#[derive(Debug, Clone)]
pub struct AuthHumanPrincipal(pub HumanPrincipal);

impl AuthHumanPrincipal {
    /// Consume the wrapper and return the underlying [`HumanPrincipal`].
    pub fn into_inner(self) -> HumanPrincipal {
        self.0
    }
}

impl Deref for AuthHumanPrincipal {
    type Target = HumanPrincipal;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Axum extractor that narrows to a workload principal: it runs the
/// principal steps as [`AuthPrincipal`] does, and admits the
/// principal the request resolves to when it is a workload. A request that
/// resolves to a human is rejected with [`PrincipalRejection::WrongKind`].
#[derive(Debug, Clone)]
pub struct AuthWorkloadPrincipal(pub WorkloadPrincipal);

impl AuthWorkloadPrincipal {
    /// Consume the wrapper and return the underlying [`WorkloadPrincipal`].
    pub fn into_inner(self) -> WorkloadPrincipal {
        self.0
    }
}

impl Deref for AuthWorkloadPrincipal {
    type Target = WorkloadPrincipal;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Reason a principal extractor refused the request.
///
/// `Clone`, so the refusal the workload steps gave a request is handed to
/// every extractor that reads it.
#[derive(Debug, Clone)]
pub enum PrincipalRejection {
    /// The request carries no session from the stack's session layer, no
    /// workload check under `workloads(..)`, or an edge with a certificate
    /// source left no certificate slot: a layer rebuilt it without its
    /// extensions. An adopter wiring error, not a caller fault: logged at
    /// `error`, and surfaces as 500, as
    /// [`crate::session::extractor::SessionMissing`] does.
    SessionLayerMissing,

    /// No principal could be resolved for this request; typically the
    /// caller is unauthenticated. Surfaces as 401.
    NotAuthenticated,

    /// A principal was resolved but its kind (human vs. workload) does
    /// not match the extractor used, or a workload step's resolver answered
    /// a human. Surfaces as 403.
    WrongKind,

    /// A workload step's resolver refused the credential the request
    /// presented with an [`IdentityError`] other than `NotAuthenticated`
    /// (a malformed SPIFFE ID, a trust domain it does not accept).
    /// Surfaces as 401 to fail closed.
    Identity(IdentityError),

    /// Two steps resolved the credentials the request
    /// presented to different principals: a signed-in session and a
    /// workload credential, or two workload credentials of different
    /// workloads. The request is not admitted as either. Surfaces as 401.
    ConflictingCredentials,

    /// Whose the request is could not be found out: the session it brought
    /// could not be checked
    /// ([`ReadOnlySession::is_unverified`](crate::session::ReadOnlySession::is_unverified)),
    /// or a workload step's resolver answered
    /// [`IdentityError::Unavailable`]. The request is not admitted, and the
    /// caller is not told that it is unauthenticated. Surfaces as 503 with a
    /// `Retry-After`.
    Unavailable,
}

impl IntoResponse for PrincipalRejection {
    fn into_response(self) -> axum::response::Response {
        let (status, msg): (StatusCode, &'static str) = match self {
            Self::SessionLayerMissing => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "session layer not installed",
            ),
            Self::NotAuthenticated => (StatusCode::UNAUTHORIZED, "not authenticated"),
            Self::WrongKind => (StatusCode::FORBIDDEN, "principal kind mismatch"),
            Self::Identity(_) => (StatusCode::UNAUTHORIZED, "identity resolution failed"),
            Self::ConflictingCredentials => (StatusCode::UNAUTHORIZED, "conflicting credentials"),
            Self::Unavailable => return crate::unavailable::response(),
        };
        (status, msg).into_response()
    }
}

/// Which principals an extractor admits.
#[derive(Clone, Copy)]
enum Wanted {
    /// Either kind.
    Any,
    /// A human.
    Human,
    /// A workload.
    Workload,
}

impl Wanted {
    fn admits(self, principal: &Principal) -> bool {
        match self {
            Self::Any => true,
            Self::Human => matches!(principal, Principal::Human(_)),
            Self::Workload => matches!(principal, Principal::Workload(_)),
        }
    }
}

/// Whether two resolved principals are the same principal: the same user
/// of the same tenant, or the same workload of the same tenant. Attributes
/// are not compared, as two resolvers of one workload may read different
/// ones.
pub(super) fn same_principal(a: &Principal, b: &Principal) -> bool {
    match (a, b) {
        (Principal::Human(a), Principal::Human(b)) => {
            a.user_id == b.user_id && a.tenant_id == b.tenant_id
        }
        (Principal::Workload(a), Principal::Workload(b)) => {
            a.workload_id == b.workload_id && a.tenant_id == b.tenant_id
        }
        _ => false,
    }
}

/// The principal of a request at level `L`, admitted when `wanted` admits
/// its kind and refused as [`PrincipalRejection::WrongKind`] otherwise: at
/// a session level what [`session_principal`] answers, at the workload
/// level what the workload check's steps answered for the request.
async fn resolve_principal<L: Level>(
    parts: &Parts,
    wanted: Wanted,
) -> Result<Principal, PrincipalRejection> {
    let resolved = if crate::stack::in_session::<L>() {
        session_principal(parts).await?
    } else {
        super::checked_workload(parts).await?
    };
    match resolved {
        Some(principal) if wanted.admits(&principal) => Ok(principal),
        Some(_) => Err(PrincipalRejection::WrongKind),
        None => Err(PrincipalRejection::NotAuthenticated),
    }
}

/// The principal of a request at a session level: the session step, read
/// afresh, its refusal returned before the workload steps are asked; then
/// the workload steps' answer, kept for the request in the session handle,
/// so each credential is presented once however many readers ask, and not
/// at all when none does. Two different principals refuse the request as
/// [`PrincipalRejection::ConflictingCredentials`].
async fn session_principal(parts: &Parts) -> Result<Option<Principal>, PrincipalRejection> {
    // The type guarantees the session layer at a session level; a request
    // without its handle is the defensive branch, and no workload step can
    // run without the handle either, since their answer is kept in it.
    let Ok(session) = AuthSession::from_carrier(parts) else {
        tracing::error!(
            target: "axess::principal",
            "a principal reader found no session from the stack's session layer: a layer \
             rebuilt the request without its extensions; answering 500"
        );
        return Err(PrincipalRejection::SessionLayerMissing);
    };
    // Who the session is could not be asked. A workload credential beside it
    // does not decide for the request: whether the two are one principal
    // cannot be told.
    if session.is_unverified().await {
        return Err(PrincipalRejection::Unavailable);
    }
    let handle = session.handle().clone();
    let from_session = match SessionResolver::new(session).resolve().await {
        Ok(principal) => Some(principal),
        // A session that is not authenticated presents no one; a workload
        // step may.
        Err(IdentityError::NotAuthenticated) => None,
        Err(other) => return Err(PrincipalRejection::Identity(other)),
    };
    let shared = handle.shared().await;
    let steps = &shared.principals;
    let from_workloads = if steps.has_workloads() {
        handle.workload_answer(|| steps.resolve(parts)).await?
    } else {
        None
    };
    match (from_session, from_workloads) {
        (Some(first), Some(second)) if !same_principal(&first, &second) => {
            tracing::warn!(
                "two credentials of one request resolved to different principals; refused"
            );
            Err(PrincipalRejection::ConflictingCredentials)
        }
        (Some(principal), _) | (None, Some(principal)) => Ok(Some(principal)),
        (None, None) => Ok(None),
    }
}

impl<S> FromRequestParts<S> for AuthPrincipal
where
    S: StackState<Level: HasPrincipals>,
{
    type Rejection = PrincipalRejection;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        resolve_principal::<S::Level>(parts, Wanted::Any)
            .await
            .map(AuthPrincipal)
    }
}

impl<S> FromRequestParts<S> for AuthHumanPrincipal
where
    S: StackState<Level: InSession>,
{
    type Rejection = PrincipalRejection;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        match resolve_principal::<S::Level>(parts, Wanted::Human).await? {
            Principal::Human(h) => Ok(AuthHumanPrincipal(h)),
            Principal::Workload(_) => Err(PrincipalRejection::WrongKind),
        }
    }
}

impl<S> FromRequestParts<S> for AuthWorkloadPrincipal
where
    S: StackState<Level: HasPrincipals>,
{
    type Rejection = PrincipalRejection;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        match resolve_principal::<S::Level>(parts, Wanted::Workload).await? {
            Principal::Workload(w) => Ok(AuthWorkloadPrincipal(w)),
            Principal::Human(_) => Err(PrincipalRejection::WrongKind),
        }
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod steps_tests;

#[cfg(all(test, feature = "jwt-svid", feature = "local-idp", feature = "memory"))]
mod presentation_tests;
