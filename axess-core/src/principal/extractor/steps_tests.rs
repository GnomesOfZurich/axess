//! The extractors over every set of principals a session assembly can
//! hold: the session alone, the session and a workload step, and the
//! session and two workload steps. A request presents a workload credential
//! in the `x-workload` header (and, for the second step, in
//! `x-workload-2`): `acme` is admitted, `beta` is another workload, `bad`
//! and `anon` are refused, `human` makes the resolver answer a human, and
//! `down` finds the resolver without an answer.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::http::{Request, StatusCode};

use super::*;
use crate::principal::{Presented, SessionPrincipals, WorkloadSteps};
use crate::session::data::SessionData;
use crate::session::layer::{HandleShared, SessionHandle, SessionInner};
use crate::testing::MockResolver;
use crate::{AuthState, CliResolver, TenantId, TrustDomain, UserId};
use axess_rng::SystemRng;

const HEADER: &str = "x-workload";
const SECOND_HEADER: &str = "x-workload-2";

fn acme() -> TenantId {
    TenantId::from_bytes([7u8; 16])
}

fn workload_resolver(presented: &Presented<'_>) -> Option<MockResolver> {
    resolver_for(presented, HEADER)
}

fn second_resolver(presented: &Presented<'_>) -> Option<MockResolver> {
    resolver_for(presented, SECOND_HEADER)
}

/// The workload of tenant acme whose service is `service`.
fn acme_workload(service: &str) -> Principal {
    let cli = CliResolver::builder()
        .trust_domain(TrustDomain::new("example.org").expect("a trust domain"))
        .service_name(service)
        .tenant_id(acme())
        .tenant_slug("acme")
        .build()
        .expect("a workload");
    Principal::Workload(cli.workload().clone())
}

fn resolver_for(presented: &Presented<'_>, header: &str) -> Option<MockResolver> {
    let shown = presented.headers().get(header)?.to_str().ok()?;
    Some(match shown {
        "acme" => MockResolver::new(acme_workload("billing")),
        "beta" => MockResolver::new(acme_workload("reports")),
        "human" => MockResolver::new(Principal::Human(HumanPrincipal {
            user_id: UserId::from_bytes([1u8; 16]),
            tenant_id: acme(),
            session_key: None,
            impersonator: None,
            attributes: Default::default(),
        })),
        "down" => MockResolver::unavailable("the agent did not answer"),
        "bad" => MockResolver::invalid_component("not a workload of this domain"),
        _ => MockResolver::not_authenticated(),
    })
}

/// The state of a guarded route, where the principals are read.
fn guarded() -> crate::stack::Stacked<crate::stack::level::Guarded> {
    crate::stack::Stacked::new(())
}

/// What a request carries: the principals of its session layer, its
/// session (none: the defensive branch of a missing handle), a workload
/// credential and a second one.
struct Shape {
    principals: fn() -> SessionPrincipals,
    session: Option<SessionData>,
    workload: Option<&'static str>,
    second: Option<&'static str>,
}

impl Default for Shape {
    fn default() -> Self {
        Self {
            principals: SessionPrincipals::session,
            session: Some(guest()),
            workload: None,
            second: None,
        }
    }
}

/// Request parts whose session handle shares `principals`, the way the
/// session layer builds them.
fn parts_with(
    principals: SessionPrincipals,
    session: Option<SessionData>,
    workload: Option<&str>,
    second: Option<&str>,
) -> Parts {
    let mut request = Request::builder().uri("/");
    if let Some(value) = workload {
        request = request.header(HEADER, value);
    }
    if let Some(value) = second {
        request = request.header(SECOND_HEADER, value);
    }
    if let Some(data) = session {
        let inner = SessionInner {
            data: data.into(),
            shared: HandleShared::new(
                Arc::new(SystemRng),
                principals.into_steps(
                    #[cfg(feature = "mtls")]
                    crate::principal::read_chain::<std::net::SocketAddr>,
                ),
                None,
                None,
                None,
            ),
            ..SessionInner::detached(Arc::new(SystemRng))
        };
        request = request.extension(SessionHandle::new(inner));
    }
    request.body(()).expect("a request").into_parts().0
}

fn parts(shape: Shape) -> Parts {
    parts_with(
        (shape.principals)(),
        shape.session,
        shape.workload,
        shape.second,
    )
}

fn signed_in() -> SessionData {
    SessionData {
        auth_state: AuthState::Authenticated {
            user_id: UserId::new(&SystemRng),
            tenant_id: acme(),
            authn_time: axess_clock::testing::MockClock::reference_time(),
            signed_in_at: axess_clock::testing::MockClock::reference_time(),
            factors_completed: Vec::new(),
            impersonator: None,
            ldap_groups: None,
            assurance: Vec::new(),
        },
        ..SessionData::default()
    }
}

fn guest() -> SessionData {
    SessionData::default()
}

fn session_and_workload() -> SessionPrincipals {
    SessionPrincipals::session_and(WorkloadSteps::new(workload_resolver))
}

fn session_and_two_workloads() -> SessionPrincipals {
    SessionPrincipals::session_and(WorkloadSteps::new(workload_resolver).and(second_resolver))
}

/// What each of the three extractors answers for one request: `"human"`,
/// `"workload"`, or the rejection's status.
async fn answers(shape: impl Fn() -> Shape) -> [String; 3] {
    fn rejected(rejection: PrincipalRejection) -> String {
        rejection.into_response().status().as_u16().to_string()
    }
    let any = match AuthPrincipal::from_request_parts(&mut parts(shape()), &guarded()).await {
        Ok(p) => match p.into_inner() {
            Principal::Human(_) => "human".to_string(),
            Principal::Workload(w) => {
                assert_eq!(w.tenant_id, acme());
                "workload".to_string()
            }
        },
        Err(e) => rejected(e),
    };
    let human = match AuthHumanPrincipal::from_request_parts(&mut parts(shape()), &guarded()).await
    {
        Ok(_) => "human".to_string(),
        Err(e) => rejected(e),
    };
    let workload =
        match AuthWorkloadPrincipal::from_request_parts(&mut parts(shape()), &guarded()).await {
            Ok(w) => {
                assert_eq!(w.tenant_slug, "acme");
                "workload".to_string()
            }
            Err(e) => rejected(e),
        };
    [any, human, workload]
}

fn expect(any: &str, human: &str, workload: &str) -> [String; 3] {
    [any.to_string(), human.to_string(), workload.to_string()]
}

#[tokio::test]
async fn the_session_alone_decides_and_a_workload_credential_is_not_read() {
    let shape = || Shape {
        session: Some(signed_in()),
        workload: Some("acme"),
        ..Default::default()
    };
    assert_eq!(answers(shape).await, expect("human", "human", "403"));
    let guest_with_credential = || Shape {
        workload: Some("acme"),
        ..Default::default()
    };
    assert_eq!(
        answers(guest_with_credential).await,
        expect("401", "401", "401")
    );
}

#[tokio::test]
async fn a_request_without_its_session_handle_answers_500() {
    for principals in [SessionPrincipals::session, session_and_workload] {
        let shape = || Shape {
            principals,
            session: None,
            workload: Some("acme"),
            ..Default::default()
        };
        assert_eq!(answers(shape).await, expect("500", "500", "500"));
    }
}

#[tokio::test]
async fn a_guest_with_a_workload_credential_is_the_workload() {
    let admitted = || Shape {
        principals: session_and_workload,
        workload: Some("acme"),
        ..Default::default()
    };
    assert_eq!(
        answers(admitted).await,
        expect("workload", "403", "workload")
    );

    let nothing_presented = || Shape {
        principals: session_and_workload,
        ..Default::default()
    };
    assert_eq!(
        answers(nothing_presented).await,
        expect("401", "401", "401")
    );
}

#[tokio::test]
async fn a_refused_workload_credential_refuses_the_request() {
    for presented in ["bad", "anon"] {
        let shape = || Shape {
            principals: session_and_workload,
            workload: Some(presented),
            ..Default::default()
        };
        assert_eq!(answers(shape).await, expect("401", "401", "401"));
    }
    let mut request = parts(Shape {
        principals: session_and_workload,
        workload: Some("bad"),
        ..Default::default()
    });
    let rejection = AuthWorkloadPrincipal::from_request_parts(&mut request, &guarded())
        .await
        .expect_err("refused");
    assert!(
        matches!(
            rejection,
            PrincipalRejection::Identity(IdentityError::InvalidComponent(_))
        ),
        "{rejection:?}"
    );
}

#[tokio::test]
async fn the_session_and_a_workload_step_both_run() {
    // A workload credential and a signed-in session are two principals:
    // none of the three admits either.
    let both = || Shape {
        principals: session_and_workload,
        session: Some(signed_in()),
        workload: Some("acme"),
        ..Default::default()
    };
    assert_eq!(answers(both).await, expect("401", "401", "401"));

    let session_only = || Shape {
        principals: session_and_workload,
        session: Some(signed_in()),
        ..Default::default()
    };
    assert_eq!(answers(session_only).await, expect("human", "human", "403"));

    // The credential beside a signed-in session is read, and its refusal
    // refuses the request in all three.
    let bad_beside_session = || Shape {
        principals: session_and_workload,
        session: Some(signed_in()),
        workload: Some("bad"),
        ..Default::default()
    };
    assert_eq!(
        answers(bad_beside_session).await,
        expect("401", "401", "401")
    );
}

/// A workload step that answers a human is refused, and the error line
/// keeps fixed words, so an alert written on them matches.
#[tokio::test]
async fn a_workload_step_that_answers_a_human_is_refused() {
    let capture = axess_testing::mock_tracing::TracingCapture::install();
    let shape = || Shape {
        principals: session_and_workload,
        workload: Some("human"),
        ..Default::default()
    };
    assert_eq!(answers(shape).await, expect("403", "403", "403"));
    assert!(
        capture.contains_at_level(
            tracing::Level::ERROR,
            "a workload step of the principal chain resolved a human; refused"
        ),
        "{:?}",
        capture.events()
    );
}

/// Every shape in which a step refuses the credential the request
/// presents, beside a step that resolves someone.
fn refused_shapes() -> Vec<Shape> {
    let mut shapes = Vec::new();
    for presented in ["bad", "anon", "human"] {
        for session in [signed_in(), guest()] {
            shapes.push(Shape {
                principals: session_and_workload,
                session: Some(session),
                workload: Some(presented),
                ..Default::default()
            });
        }
        // A second workload step that resolves acme does not outweigh a
        // first one that refuses, nor the other way round.
        shapes.push(Shape {
            principals: session_and_two_workloads,
            workload: Some(presented),
            second: Some("acme"),
            ..Default::default()
        });
        shapes.push(Shape {
            principals: session_and_two_workloads,
            workload: Some("acme"),
            second: Some(presented),
            ..Default::default()
        });
    }
    shapes
}

/// The rejection a refused shape gets, by what the step was shown.
fn refusal_status(shape: &Shape) -> StatusCode {
    if shape.workload == Some("human") || shape.second == Some("human") {
        StatusCode::FORBIDDEN
    } else {
        StatusCode::UNAUTHORIZED
    }
}

#[tokio::test]
async fn every_extractor_refuses_a_request_whose_credential_a_step_refuses() {
    for shape in refused_shapes() {
        let want = refusal_status(&shape);
        let (principals, session, workload, second) = (
            shape.principals,
            shape.session,
            shape.workload,
            shape.second,
        );
        let fresh = || parts_with(principals(), session.clone(), workload, second);
        let any = AuthPrincipal::from_request_parts(&mut fresh(), &guarded())
            .await
            .expect_err("a refused credential refuses the request");
        let human = AuthHumanPrincipal::from_request_parts(&mut fresh(), &guarded())
            .await
            .expect_err("a signed-in session beside a refused credential is not admitted");
        let workload = AuthWorkloadPrincipal::from_request_parts(&mut fresh(), &guarded())
            .await
            .expect_err("a refused credential refuses the request");
        for rejection in [any, human, workload] {
            assert_eq!(rejection.into_response().status(), want);
        }
    }
}

#[tokio::test]
async fn every_extractor_refuses_two_credentials_of_different_principals() {
    let conflicting = [
        Shape {
            principals: session_and_workload,
            session: Some(signed_in()),
            workload: Some("acme"),
            ..Default::default()
        },
        Shape {
            principals: session_and_two_workloads,
            workload: Some("acme"),
            second: Some("beta"),
            ..Default::default()
        },
    ];
    for shape in conflicting {
        let (principals, session, workload, second) = (
            shape.principals,
            shape.session,
            shape.workload,
            shape.second,
        );
        let fresh = || parts_with(principals(), session.clone(), workload, second);
        let any = AuthPrincipal::from_request_parts(&mut fresh(), &guarded()).await;
        let human = AuthHumanPrincipal::from_request_parts(&mut fresh(), &guarded()).await;
        let workload = AuthWorkloadPrincipal::from_request_parts(&mut fresh(), &guarded()).await;
        for rejection in [
            any.expect_err("two principals"),
            human.expect_err("two principals"),
            workload.expect_err("two principals"),
        ] {
            assert!(
                matches!(rejection, PrincipalRejection::ConflictingCredentials),
                "{rejection:?}"
            );
        }
    }
}

#[tokio::test]
async fn two_credentials_of_one_workload_admit_it() {
    let shape = || Shape {
        principals: session_and_two_workloads,
        workload: Some("acme"),
        second: Some("acme"),
        ..Default::default()
    };
    assert_eq!(answers(shape).await, expect("workload", "403", "workload"));
}

#[test]
fn every_rejection_keeps_its_status() {
    assert_eq!(
        PrincipalRejection::Identity(IdentityError::NotAuthenticated)
            .into_response()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        PrincipalRejection::ConflictingCredentials
            .into_response()
            .status(),
        StatusCode::UNAUTHORIZED
    );
}

/// A resolver that did not answer has refused no one: every extractor answers
/// 503 with a `Retry-After`, whoever the session is.
#[tokio::test]
async fn every_extractor_answers_503_when_a_step_has_no_answer() {
    for session in [signed_in as fn() -> SessionData, guest] {
        let shape = || Shape {
            principals: session_and_workload,
            session: Some(session()),
            workload: Some("down"),
            ..Default::default()
        };
        assert_eq!(answers(shape).await, expect("503", "503", "503"));
    }
    let response = PrincipalRejection::Unavailable.into_response();
    assert!(
        response
            .headers()
            .contains_key(axum::http::header::RETRY_AFTER)
    );
}

/// A session that could not be checked is not a guest's: neither the
/// extractors nor the session's own resolver call the caller unauthenticated,
/// and a workload credential beside it does not decide for the request.
#[tokio::test]
async fn a_session_that_could_not_be_checked_answers_503() {
    for workload in [None, Some("acme")] {
        let unverified = || {
            let mut parts = parts_with(session_and_workload(), None, workload, None);
            let inner = SessionInner::detached_unverified();
            parts.extensions.insert(SessionHandle::new(inner));
            parts
        };
        assert!(matches!(
            AuthPrincipal::from_request_parts(&mut unverified(), &guarded()).await,
            Err(PrincipalRejection::Unavailable)
        ));
        let session = AuthSession::from_carrier(&unverified()).expect("a session");
        assert!(matches!(
            SessionResolver::new(session).resolve().await,
            Err(IdentityError::Unavailable(_))
        ));
    }
}

#[test]
fn the_principals_list_their_workload_steps() {
    assert_eq!(
        format!("{:?}", session_and_two_workloads()),
        "SessionPrincipals { workload_steps: 2 }"
    );
    assert_eq!(
        format!("{:?}", SessionPrincipals::session()),
        "SessionPrincipals { workload_steps: 0 }"
    );
}

// ── One presentation per request ─────────────────────────────────────────────

/// The session and a workload step that counts each time it is shown a
/// request, with the count.
fn counting() -> (SessionPrincipals, Arc<AtomicUsize>) {
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    let principals =
        SessionPrincipals::session_and(WorkloadSteps::new(move |p: &Presented<'_>| {
            seen.fetch_add(1, Ordering::SeqCst);
            workload_resolver(p)
        }));
    (principals, count)
}

#[tokio::test]
async fn a_request_presents_its_workload_credential_once_however_many_readers_ask() {
    let (principals, count) = counting();
    let mut request = parts_with(principals, Some(guest()), Some("acme"), None);
    for _ in 0..2 {
        AuthPrincipal::from_request_parts(&mut request, &guarded())
            .await
            .expect("the workload");
        AuthWorkloadPrincipal::from_request_parts(&mut request, &guarded())
            .await
            .expect("the workload");
    }
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_kept_refusal_is_handed_to_every_reader() {
    let (principals, count) = counting();
    let mut request = parts_with(principals, Some(guest()), Some("bad"), None);
    for _ in 0..3 {
        let rejection = AuthPrincipal::from_request_parts(&mut request, &guarded())
            .await
            .expect_err("refused");
        assert!(
            matches!(
                rejection,
                PrincipalRejection::Identity(IdentityError::InvalidComponent(_))
            ),
            "{rejection:?}"
        );
    }
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_request_no_reader_asks_presents_nothing() {
    let (principals, count) = counting();
    let request = parts_with(principals, Some(guest()), Some("acme"), None);
    drop(request);
    assert_eq!(count.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn the_session_is_read_afresh_by_each_reader() {
    let (principals, count) = counting();
    let mut request = parts_with(principals, Some(guest()), None, None);
    AuthPrincipal::from_request_parts(&mut request, &guarded())
        .await
        .expect_err("a guest presenting nothing");
    // A sign-in after the first reader is what a later reader sees.
    let handle = request
        .extensions
        .get::<SessionHandle>()
        .cloned()
        .expect("handle");
    handle.0.write().await.data = signed_in().into();
    let human = AuthHumanPrincipal::from_request_parts(&mut request, &guarded())
        .await
        .expect("the signed-in human");
    assert_eq!(human.tenant_id, acme());
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_refusing_session_step_returns_before_the_workload_steps() {
    // At a session level the session step refuses only where the request
    // carries no session handle, and the workload answer is kept in that
    // handle: no workload step runs.
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    let principals =
        SessionPrincipals::session_and(WorkloadSteps::new(move |p: &Presented<'_>| {
            seen.fetch_add(1, Ordering::SeqCst);
            workload_resolver(p)
        }));
    let mut request = parts_with(principals, None, Some("acme"), None);
    let rejection = AuthPrincipal::from_request_parts(&mut request, &guarded())
        .await
        .expect_err("no session handle");
    assert!(
        matches!(rejection, PrincipalRejection::SessionLayerMissing),
        "{rejection:?}"
    );
    assert_eq!(count.load(Ordering::SeqCst), 0);
}
