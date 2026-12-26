//! The gates axess decides on the session, on their service alone: what
//! each admits, what it answers the rest, and the one write a live gate
//! makes.

use super::*;
use crate::authn::service::AuthnService;
use crate::session::layer::{SessionHandle, SessionInner};
use crate::session::store::MemorySessionRegistry;
use crate::stack::{Edge, Guarded};
use crate::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axum::body::Body;
use axum::http::header;
use tower::ServiceExt;

fn guest() -> AuthSession {
    let inner = SessionInner::detached(Arc::new(axess_rng::SystemRng));
    AuthSession::from_handle(SessionHandle::new(inner))
}

async fn signed_in() -> AuthSession {
    let session = guest();
    session
        .set_authenticated(
            axess_identity::testing::user("u-gate"),
            axess_identity::testing::tenant("t-gate"),
            axess_clock::testing::MockClock::reference_time(),
        )
        .await;
    session
}

/// `gate` around a handler that answers `ok`, at the guarded level.
async fn answer<K: 'static>(gate: &AuthGate<false, K>, session: Option<&AuthSession>) -> Response {
    let inner = tower::service_fn(|_: Request| async {
        Ok::<_, Infallible>(Response::new(Body::from("ok")))
    });
    let service =
        <AuthGate<false, K> as IntoGate<Guarded, Edge, ()>>::wrap(gate, inner, sealed::Token(()));
    let mut request = axum::http::Request::get("/page?x=1")
        .body(Body::empty())
        .unwrap();
    if let Some(session) = session {
        request.extensions_mut().insert(session.handle().clone());
    }
    let Ok(response) = service.oneshot(request).await;
    response
}

#[tokio::test]
async fn the_authenticated_gate_admits_a_signed_in_session_alone() {
    let gate = AuthGate::authenticated();
    let admitted = answer(&gate, Some(&signed_in().await)).await;
    assert_eq!(admitted.status(), StatusCode::OK);
    let refused = answer(&gate, Some(&guest())).await;
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_partial_gate_admits_neither_a_guest_nor_a_signed_in_session() {
    let gate = AuthGate::partial();
    for session in [guest(), signed_in().await] {
        assert_eq!(
            answer(&gate, Some(&session)).await.status(),
            StatusCode::UNAUTHORIZED
        );
    }
}

#[tokio::test]
async fn a_predicate_gate_answers_its_own_refusal() {
    let gate = AuthGate::predicate(
        |session| Box::pin(async move { session.get_custom("beta").await.is_some() }),
        StatusCode::FORBIDDEN,
    );
    let session = guest();
    assert_eq!(
        answer(&gate, Some(&session)).await.status(),
        StatusCode::FORBIDDEN
    );
    assert!(session.set_custom("beta", serde_json::json!(true)).await);
    assert_eq!(answer(&gate, Some(&session)).await.status(), StatusCode::OK);
}

/// `redirect_to` answers the refused request with the login page, the URI
/// it asked for in the named parameter, in place of the 401 or the answer a
/// predicate was given.
#[tokio::test]
async fn a_gate_with_a_redirect_sends_the_refused_request_to_the_login() {
    let predicate = AuthGate::predicate(|_| Box::pin(async { false }), StatusCode::FORBIDDEN);
    for response in [
        answer(
            &AuthGate::authenticated().redirect_to("/login", "next"),
            Some(&guest()),
        )
        .await,
        answer(&predicate.redirect_to("/login", "next"), Some(&guest())).await,
    ] {
        assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
        let location = response.headers()[header::LOCATION].to_str().unwrap();
        assert_eq!(location, "/login?next=%2Fpage%3Fx%3D1");
    }
}

/// A login URL no browser can be sent to is refused where the gate is built.
#[test]
#[should_panic(expected = "neither a path nor a URL")]
fn a_login_url_that_names_no_page_is_refused_when_the_gate_is_built() {
    drop(AuthGate::authenticated().redirect_to("login", "next"));
}

/// A request that reaches a gate without the session the stack's session
/// layer leaves on it is answered 500, and the handler is not run.
#[tokio::test]
async fn a_gate_without_a_session_answers_500() {
    let response = answer(&AuthGate::authenticated(), None).await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

/// The live gate that refuses a revoked session also ends it: the session
/// is cleared and its id rotated, so the stored row stops saying
/// `Authenticated` and the cookie stops matching it.
#[tokio::test]
async fn the_live_gate_clears_and_rotates_a_revoked_session() {
    // Registered nowhere: the registry does not hold the session.
    let validator = AuthnService::builder(MockIdentityStore::new(), MockFactorStore::new())
        .with_registry(MemorySessionRegistry::new())
        .build()
        .session_validator();
    let session = signed_in().await;
    let old = session.session_key().await;
    let response = answer(&AuthGate::live(validator), Some(&session)).await;

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(!session.is_authenticated().await, "the session is cleared");
    assert_ne!(session.session_key().await, old, "the id is rotated");
}
