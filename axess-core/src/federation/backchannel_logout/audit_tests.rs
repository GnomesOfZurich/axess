//! The audit hook: one report per session a logout token ends, none for a
//! token that ends nothing, and a failing sink does not undo the logout.

use super::*;
use crate::session::id::{SessionId, SessionKey};
use crate::session::store::{MemorySessionRegistry, SessionRegistry, SessionRegistryAdapter};
use crate::testing::mock_random::MockRng;
use axess_factors::oauth::MockOAuthProvider;
use axess_factors::oidc::logout_token::BACKCHANNEL_LOGOUT_EVENT;
use axum::extract::{Form, State};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use std::sync::Mutex;

const ISS: &str = "https://audit.example.com";

/// Collects what it is told; answers `Err` when `fail` is set.
struct Collect {
    ended: Mutex<Vec<IdpSessionEnded>>,
    fail: bool,
}

impl LogoutAudit for Collect {
    fn session_ended<'a>(
        &'a self,
        ended: &'a IdpSessionEnded,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            self.ended.lock().unwrap().push(ended.clone());
            if self.fail {
                Err("sink down".to_string())
            } else {
                Ok(())
            }
        })
    }
}

fn token(extra: serde_json::Value) -> String {
    let mut payload = serde_json::json!({
        "iss": ISS,
        "aud": "client-a",
        "iat": axess_clock::testing::MockClock::reference_time().unix_seconds(),
        "events": { BACKCHANNEL_LOGOUT_EVENT: {} },
    });
    payload
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    let header = serde_json::json!({"alg": "none", "typ": "JWT"});
    format!(
        "{}.{}.",
        URL_SAFE_NO_PAD.encode(header.to_string().as_bytes()),
        URL_SAFE_NO_PAD.encode(payload.to_string().as_bytes()),
    )
}

/// What the sink was told, whether both sessions ended, the answer, and the
/// two sessions' keys.
async fn run(fail: bool) -> (Vec<IdpSessionEnded>, bool, StatusCode, [SessionKey; 2]) {
    let registry = MemorySessionRegistry::new();
    let sid_map = SidMap::new();
    let providers: Vec<Arc<dyn OAuthProvider>> = vec![Arc::new(
        MockOAuthProvider::new("app-a")
            .with_issuer(ISS)
            .with_client_id("client-a"),
    )];
    let sink = Arc::new(Collect {
        ended: Mutex::new(Vec::new()),
        fail,
    });
    let handler = BackChannelLogoutHandler::new(
        &providers,
        Arc::new(SessionRegistryAdapter(registry.clone())),
        sid_map.clone(),
        Arc::new(axess_clock::testing::MockClock::at_reference()),
    )
    .expect("handler")
    .with_audit(sink.clone());

    let rng = MockRng::new(5);
    let (x, y) = (
        SessionKey::of(&SessionId::new(&rng)),
        SessionKey::of(&SessionId::new(&rng)),
    );
    let user = axess_identity::testing::user("user-1");
    for s in [&x, &y] {
        registry
            .register(&user, s, crate::Admission::immediate())
            .await
            .unwrap();
        sid_map.register_subject_session(ISS, "idp-sub", None, None, user, *s);
    }

    // No `sid`: both sessions of the subject end, and both are reported.
    let status = BackChannelLogoutHandler::handle_outcome(
        State(handler),
        Form(LogoutParams {
            logout_token: token(serde_json::json!({ "sub": "idp-sub", "jti": "j1" })),
        }),
    )
    .await
    .unwrap_or_else(|s| s);
    let both_ended = !registry.is_valid(&user, &x).await.unwrap()
        && !registry.is_valid(&user, &y).await.unwrap();
    let reported = sink.ended.lock().unwrap().clone();
    (reported, both_ended, status, [x, y])
}

#[tokio::test]
async fn every_session_a_logout_ends_is_reported_once() {
    let (reported, both_ended, status, mut keys) = run(false).await;
    assert_eq!(status, StatusCode::OK);
    assert!(both_ended);
    assert_eq!(reported.len(), 2, "one report per session");
    assert!(reported.iter().all(|e| e.iss == ISS));
    let mut named: Vec<SessionKey> = reported.iter().map(|e| e.session_key).collect();
    named.sort();
    keys.sort();
    assert_eq!(
        named, keys,
        "each report names the key the registry was asked to end"
    );
}

#[tokio::test]
async fn a_failing_sink_does_not_undo_the_logout() {
    let (reported, both_ended, status, _) = run(true).await;
    assert_eq!(status, StatusCode::OK, "the IdP is not told to retry");
    assert!(
        both_ended,
        "the sessions are ended before the sink is asked"
    );
    assert_eq!(reported.len(), 2, "each report is still attempted");
}

/// The service's hook writes a `SessionInvalidated` row for the user and the
/// session, with no acting administrator.
#[tokio::test]
async fn the_service_hook_writes_a_session_invalidated_row() {
    use crate::authn::event::AuthEventType;
    use crate::authn::service::AuthnService;
    use crate::testing::mock_authn::{MockFactorStore, MockIdentityStore};

    let record = crate::testing::user_record_at(
        "u1",
        "t1",
        axess_clock::testing::MockClock::reference_time(),
    );
    let user = record.id;
    let identity = MockIdentityStore::new().with_user(record);
    let authn = AuthnService::builder(identity.clone(), MockFactorStore::new())
        .with_clock(axess_clock::testing::MockClock::at_reference())
        .build();
    let rng = MockRng::new(9);
    let session_id = SessionKey::of(&SessionId::new(&rng));

    authn
        .backchannel_logout_audit()
        .session_ended(&IdpSessionEnded {
            iss: ISS.to_string(),
            user_id: user,
            session_key: session_id,
        })
        .await
        .expect("audit");

    let rows = identity.events();
    let row = rows
        .iter()
        .find(|e| e.event_type == AuthEventType::SessionInvalidated)
        .expect("a SessionInvalidated row");
    assert_eq!(row.user_id, Some(user));
    assert_eq!(row.session_key, Some(session_id));
    assert!(row.actor_id.is_none());
}

/// A logout the IdP sends through the stack, from a peer the edge resolves,
/// writes its row with no client address and the source `unknown`: the
/// request comes from the IdP, not from the user whose session it ends.
#[tokio::test]
async fn a_logout_sent_through_the_stack_records_no_client() {
    use crate::authn::event::{AuthEventType, IpSource};
    use crate::authn::service::AuthnService;
    use crate::stack::{AuthStack, Sessionless, Stacked};
    use crate::testing::fixtures::TEST_PEER;
    use crate::testing::mock_authn::{MockFactorStore, MockIdentityStore};
    use tower::ServiceExt;

    let record = crate::testing::user_record_at(
        "u1",
        "t1",
        axess_clock::testing::MockClock::reference_time(),
    );
    let user = record.id;
    let identity = MockIdentityStore::new().with_user(record);
    let authn = AuthnService::builder(identity.clone(), MockFactorStore::new())
        .with_clock(axess_clock::testing::MockClock::at_reference())
        .build();

    let registry = MemorySessionRegistry::new();
    let sid_map = SidMap::new();
    let providers: Vec<Arc<dyn OAuthProvider>> = vec![Arc::new(
        MockOAuthProvider::new("app-a")
            .with_issuer(ISS)
            .with_client_id("client-a"),
    )];
    let handler = BackChannelLogoutHandler::new(
        &providers,
        Arc::new(SessionRegistryAdapter(registry.clone())),
        sid_map.clone(),
        Arc::new(axess_clock::testing::MockClock::at_reference()),
    )
    .expect("handler")
    .with_audit(authn.backchannel_logout_audit());
    let session = SessionKey::of(&SessionId::new(&MockRng::new(5)));
    registry
        .register(&user, &session, crate::Admission::immediate())
        .await
        .unwrap();
    sid_map.register_subject_session(ISS, "idp-sub", None, None, user, session);

    let routes: axum::Router<Stacked<Sessionless>> = axum::Router::new()
        .route(
            "/logout",
            axum::routing::post(BackChannelLogoutHandler::handle_backchannel_logout),
        )
        .with_state(handler);
    let app = AuthStack::new((), crate::testing::test_edge())
        .edge(routes)
        .serve()
        .into_test_router(TEST_PEER);
    let body = format!(
        "logout_token={}",
        token(serde_json::json!({ "sub": "idp-sub", "jti": "j-stack" }))
    );
    let answer = app
        .oneshot(
            axum::http::Request::post("/logout")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(axum::body::Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(answer.status(), StatusCode::OK);
    assert!(!registry.is_valid(&user, &session).await.unwrap());

    let rows = identity.events();
    let row = rows
        .iter()
        .find(|e| e.event_type == AuthEventType::SessionInvalidated)
        .expect("a SessionInvalidated row");
    assert_eq!(row.ip_source, IpSource::Unknown);
    assert_eq!(row.ip_address, None);
}
