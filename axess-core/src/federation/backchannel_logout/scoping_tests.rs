//! A `sid` ends one session, providers sharing an issuer, and a full replay
//! log. Unsigned tokens are used throughout: the mock provider skips
//! signature verification.

use super::*;
use crate::session::id::{SessionId, SessionKey};
use crate::session::store::{MemorySessionRegistry, SessionRegistry, SessionRegistryAdapter};
use crate::testing::mock_random::MockRng;
use axess_factors::oauth::MockOAuthProvider;
use axess_factors::oidc::logout_token::BACKCHANNEL_LOGOUT_EVENT;
use axum::extract::{Form, State};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

const ISS: &str = "https://shared.example.com";

fn token(client_id: &str, extra: serde_json::Value) -> String {
    let mut payload = serde_json::json!({
        "iss": ISS,
        "aud": client_id,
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

fn handler(registry: &MemorySessionRegistry, sid_map: SidMap) -> BackChannelLogoutHandler {
    let providers: Vec<Arc<dyn OAuthProvider>> = vec![
        Arc::new(
            MockOAuthProvider::new("app-a")
                .with_issuer(ISS)
                .with_client_id("client-a"),
        ),
        Arc::new(
            MockOAuthProvider::new("app-b")
                .with_issuer(ISS)
                .with_client_id("client-b"),
        ),
    ];
    BackChannelLogoutHandler::new(
        &providers,
        Arc::new(SessionRegistryAdapter(registry.clone())),
        sid_map,
        Arc::new(axess_clock::testing::MockClock::at_reference()),
    )
    .expect("handler")
}

async fn post(h: &BackChannelLogoutHandler, t: String) -> Result<StatusCode, StatusCode> {
    BackChannelLogoutHandler::handle_outcome(
        State(h.clone()),
        Form(LogoutParams { logout_token: t }),
    )
    .await
}

/// A token with both `sub` and `sid` ends the session the `sid` maps to and
/// leaves the subject\'s other session alone.
#[tokio::test]
async fn a_token_with_sub_and_sid_ends_only_the_sid_session() {
    let registry = MemorySessionRegistry::new();
    let sid_map = SidMap::new();
    let h = handler(&registry, sid_map.clone());
    let rng = MockRng::new(3);
    let (x, y) = (
        SessionKey::of(&SessionId::new(&rng)),
        SessionKey::of(&SessionId::new(&rng)),
    );
    let user = axess_identity::testing::user("user-1");
    let sub = "idp-subject-s";
    for s in [&x, &y] {
        registry
            .register(&user, s, crate::Admission::immediate())
            .await
            .unwrap();
        sid_map.register_subject_session(ISS, sub, None, None, user, *s);
    }
    sid_map.insert(
        (ISS.to_string(), "sid-x".to_string()),
        sub,
        None,
        user,
        x,
        axess_clock::testing::MockClock::reference_time(),
    );

    let t = token(
        "client-a",
        serde_json::json!({ "sub": sub, "sid": "sid-x", "jti": "j1" }),
    );
    assert_eq!(post(&h, t).await, Ok(StatusCode::OK));

    assert!(!registry.is_valid(&user, &x).await.unwrap(), "X ended");
    assert!(registry.is_valid(&user, &y).await.unwrap(), "Y survives");

    // With no `sid` the whole subject goes.
    let t = token("client-a", serde_json::json!({ "sub": sub, "jti": "j2" }));
    assert_eq!(post(&h, t).await, Ok(StatusCode::OK));
    assert!(!registry.is_valid(&user, &y).await.unwrap());
}

/// A `sid` whose session has ended already still names that one session: the
/// person signed out here first and the provider's notice comes after. The
/// token ends nothing more, whatever `sub` it carries.
#[tokio::test]
async fn a_sid_whose_session_ended_already_ends_no_other_session() {
    let registry = MemorySessionRegistry::new();
    let sid_map = SidMap::new();
    let h = handler(&registry, sid_map.clone());
    let rng = MockRng::new(3);
    let (x, y) = (
        SessionKey::of(&SessionId::new(&rng)),
        SessionKey::of(&SessionId::new(&rng)),
    );
    let user = axess_identity::testing::user("user-1");
    let sub = "idp-subject-s";
    for s in [&x, &y] {
        registry
            .register(&user, s, crate::Admission::immediate())
            .await
            .unwrap();
        sid_map.register_subject_session(ISS, sub, None, None, user, *s);
    }
    sid_map.insert(
        (ISS.to_string(), "sid-x".to_string()),
        sub,
        None,
        user,
        x,
        axess_clock::testing::MockClock::reference_time(),
    );
    registry.invalidate_session(&user, &x).await.unwrap();

    let t = token(
        "client-a",
        serde_json::json!({ "sub": sub, "sid": "sid-x", "jti": "j1" }),
    );
    assert_eq!(post(&h, t).await, Ok(StatusCode::OK));

    assert!(registry.is_valid(&user, &y).await.unwrap(), "Y survives");
}

/// Sessions X, under `sid-x`, and Y of one subject, registered and on record.
async fn two_sessions_of_one_subject(
    registry: &MemorySessionRegistry,
    sid_map: &SidMap,
) -> (crate::authn::ids::UserId, SessionKey, SessionKey) {
    let rng = MockRng::new(3);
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
        sid_map.register_subject_session(ISS, "idp-subject-s", None, None, user, *s);
    }
    sid_map.insert(
        (ISS.to_string(), "sid-x".to_string()),
        "idp-subject-s",
        None,
        user,
        x,
        axess_clock::testing::MockClock::reference_time(),
    );
    (user, x, y)
}

/// The provider tells every client of the ended session, and sends a notice
/// it got no answer to again under a new `jti`. Every one of them is about
/// the same session, so none after the first widens to the subject.
#[tokio::test]
async fn a_second_token_for_an_ended_sid_ends_no_other_session() {
    let registry = MemorySessionRegistry::new();
    let sid_map = SidMap::new();
    let h = handler(&registry, sid_map.clone());
    let (user, x, y) = two_sessions_of_one_subject(&registry, &sid_map).await;

    for (client, jti) in [("client-a", "j1"), ("client-b", "j2"), ("client-a", "j3")] {
        let t = token(
            client,
            serde_json::json!({ "sub": "idp-subject-s", "sid": "sid-x", "jti": jti }),
        );
        assert_eq!(post(&h, t).await, Ok(StatusCode::OK));
        assert!(!registry.is_valid(&user, &x).await.unwrap(), "X ended");
        assert!(
            registry.is_valid(&user, &y).await.unwrap(),
            "Y survives {jti}"
        );
    }
}

/// The front channel ends the session in the person's browser, and the back
/// channel's token for the same session follows.
#[tokio::test]
async fn a_token_after_the_front_channel_ended_its_sid_ends_no_other_session() {
    let registry = MemorySessionRegistry::new();
    let sid_map = SidMap::new();
    let h = handler(&registry, sid_map.clone());
    let (user, x, y) = two_sessions_of_one_subject(&registry, &sid_map).await;
    crate::federation::frontchannel_logout::FrontChannelLogoutHandler::new_unbound(
        sid_map.clone(),
        Arc::new(SessionRegistryAdapter(registry.clone())),
        [ISS.to_string()].into_iter().collect(),
    )
    .end_by_sid(ISS, "sid-x", None)
    .await;
    assert!(!registry.is_valid(&user, &x).await.unwrap(), "X ended");

    let t = token(
        "client-a",
        serde_json::json!({ "sub": "idp-subject-s", "sid": "sid-x", "jti": "j1" }),
    );
    assert_eq!(post(&h, t).await, Ok(StatusCode::OK));
    assert!(registry.is_valid(&user, &y).await.unwrap(), "Y survives");
}

/// Two providers of one issuer both verify tokens addressed to their own
/// client id; neither replaces the other, and an unknown client id is refused.
#[tokio::test]
async fn providers_sharing_an_issuer_each_verify_their_own_tokens() {
    let registry = MemorySessionRegistry::new();
    let h = handler(&registry, SidMap::new());
    assert_eq!(
        post(
            &h,
            token("client-a", serde_json::json!({"sid": "s", "jti": "a1"}))
        )
        .await,
        Ok(StatusCode::OK),
        "the first provider\'s client id"
    );
    assert_eq!(
        post(
            &h,
            token("client-b", serde_json::json!({"sid": "s", "jti": "b1"}))
        )
        .await,
        Ok(StatusCode::OK)
    );
    assert_eq!(
        post(
            &h,
            token("client-c", serde_json::json!({"sid": "s", "jti": "c1"}))
        )
        .await,
        Err(StatusCode::BAD_REQUEST)
    );
}

/// A replay log full of live entries answers a new token with a retryable 503
/// and forgets none: the oldest token is still a replay.
#[tokio::test]
async fn a_full_replay_log_answers_503_and_still_catches_the_oldest_replay() {
    let registry = MemorySessionRegistry::new();
    let h = handler(&registry, SidMap::new());
    let now = h.clock.now();
    for n in 0..JTI_CACHE_MAX {
        let jti = format!("fill-{n}");
        assert_eq!(
            h.replay.record(ISS, &jti, now).await.unwrap(),
            Recorded::New
        );
        h.replay.settle(ISS, &jti).await.unwrap();
    }

    let fresh = token("client-a", serde_json::json!({"sid": "s", "jti": "new"}));
    assert_eq!(post(&h, fresh).await, Err(StatusCode::SERVICE_UNAVAILABLE));

    let replay = token("client-a", serde_json::json!({"sid": "s", "jti": "fill-0"}));
    assert_eq!(
        post(&h, replay).await,
        Err(StatusCode::BAD_REQUEST),
        "the oldest live entry is still a replay"
    );
}

/// A token addressed to two clients of one issuer names the one it is for in
/// `azp` (OIDC Core section 2). The provider of that client verifies it,
/// though another provider's client id comes first in `aud`.
#[tokio::test]
async fn azp_picks_the_provider_among_the_clients_in_aud() {
    let registry = MemorySessionRegistry::new();
    let sid_map = SidMap::new();
    let h = handler(&registry, sid_map.clone());
    let rng = MockRng::new(5);
    let session = SessionKey::of(&SessionId::new(&rng));
    let user = axess_identity::testing::user("user-2");
    registry
        .register(&user, &session, crate::Admission::immediate())
        .await
        .unwrap();
    sid_map.insert(
        (ISS.to_string(), "sid-b".to_string()),
        "idp-subject-b",
        None,
        user,
        session,
        axess_clock::testing::MockClock::reference_time(),
    );

    let t = token(
        "client-a",
        serde_json::json!({
            "aud": ["client-a", "client-b"],
            "azp": "client-b",
            "sid": "sid-b",
            "jti": "azp-1",
        }),
    );
    assert_eq!(post(&h, t).await, Ok(StatusCode::OK));
    assert!(
        !registry.is_valid(&user, &session).await.unwrap(),
        "the session ended"
    );
}
