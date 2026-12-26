//! Tests for the parent `backchannel_logout` module.
//!
//! Lives in a sibling sub-module so the production module stays free of the
//! 390+ lines of fixture scaffolding. Tests reach into the
//! handler's private `registry` and `sid_map` fields, so they stay inside
//! the crate rather than moving to `tests/`. Logout-token claim helpers
//! now live in `axess_factors::oidc::logout_token`
//! micro-carve).

use super::*;
use crate::session::id::{SessionId, SessionKey};
use crate::session::store::{MemorySessionRegistry, SessionRegistry, SessionRegistryAdapter};
use crate::testing::mock_random::MockRng;
use axess_factors::oauth::MockOAuthProvider;
use axess_factors::oidc::logout_token::BACKCHANNEL_LOGOUT_EVENT;
use axess_factors::oidc::logout_token::decode_jwt_payload;
use axum::extract::{Form, State};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

const ISS: &str = "https://test-idp.example.com";

/// Helper: create a handler with a mock provider and memory registry.
fn setup() -> (
    BackChannelLogoutHandler,
    MockOAuthProvider,
    MemorySessionRegistry,
) {
    let provider = MockOAuthProvider::new("test-idp")
        .with_clock(Arc::new(axess_clock::testing::MockClock::at_reference()))
        .with_user("user-123", "alice@example.com", vec![], vec![]);
    let registry = MemorySessionRegistry::new();

    let providers: Vec<Arc<dyn OAuthProvider>> = vec![Arc::new(
        MockOAuthProvider::new("test-idp")
            .with_clock(Arc::new(axess_clock::testing::MockClock::at_reference()))
            .with_user("user-123", "alice@example.com", vec![], vec![]),
    )];

    let handler = BackChannelLogoutHandler::new(
        &providers,
        Arc::new(SessionRegistryAdapter(registry.clone())),
        SidMap::new(),
        Arc::new(axess_clock::testing::MockClock::at_reference()),
    )
    .expect("handler should be created");

    (handler, provider, registry)
}

#[tokio::test]
async fn valid_logout_token_invalidates_user_sessions() {
    let (handler, provider, registry) = setup();

    // Register a session for the user.
    let rng = MockRng::new(42);
    let sid = SessionKey::of(&SessionId::new(&rng));
    let user = axess_identity::testing::user("user-123");
    let user_sub = user.to_string();
    registry
        .register(&user, &sid, crate::Admission::immediate())
        .await
        .unwrap();
    assert!(registry.is_valid(&user, &sid).await.unwrap());

    // Create a valid logout token.
    let token = provider.mock_logout_token(Some(user_sub.as_str()), None);

    // Validate and process.
    let claims = handler.validate_logout_token(&token).await.unwrap();
    assert_eq!(claims.sub.as_deref(), Some(user_sub.as_str()));
    assert!(claims.sid.is_none());

    // Simulate what the handler does.
    if let Some(ref sub) = claims.sub {
        let parsed = crate::authn::ids::UserId::try_new(sub.as_str()).expect("valid sub");
        handler
            .registry
            .invalidate_user(&parsed)
            .await
            .expect("revoke");
    }

    // Session should now be invalidated.
    assert!(!registry.is_valid(&user, &sid).await.unwrap());
}

#[tokio::test]
async fn invalid_token_returns_bad_request() {
    let (handler, _, _) = setup();

    // Malformed JWT.
    let result = handler.validate_logout_token("not-a-jwt").await;
    assert_eq!(result.unwrap_err(), StatusCode::BAD_REQUEST);

    // Valid JWT structure but wrong issuer.
    let wrong_issuer = MockOAuthProvider::new("wrong-idp")
        .with_clock(Arc::new(axess_clock::testing::MockClock::at_reference()))
        .with_issuer("https://evil.example.com")
        .mock_logout_token(Some("user-123"), None);
    let result = handler.validate_logout_token(&wrong_issuer).await;
    assert_eq!(result.unwrap_err(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn missing_events_claim_rejected() {
    let (handler, _, _) = setup();

    // Build a JWT without the events claim.
    let header = serde_json::json!({"alg": "none", "typ": "JWT"});
    let payload = serde_json::json!({
        "iss": "https://test-idp.example.com",
        "aud": "mock-client-id",
        "iat": axess_clock::testing::MockClock::reference_time().unix_seconds(),
        "sub": "user-123",
        "jti": "test-jti"
    });

    let token = format!(
        "{}.{}.",
        URL_SAFE_NO_PAD.encode(header.to_string().as_bytes()),
        URL_SAFE_NO_PAD.encode(payload.to_string().as_bytes()),
    );

    let result = handler.validate_logout_token(&token).await;
    assert_eq!(result.unwrap_err(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn mock_generates_parseable_logout_token() {
    let provider = MockOAuthProvider::new("test-idp")
        .with_clock(Arc::new(axess_clock::testing::MockClock::at_reference()));

    // With sub only.
    let token = provider.mock_logout_token(Some("user-456"), None);
    let payload = decode_jwt_payload(&token).unwrap();
    assert_eq!(payload["sub"].as_str(), Some("user-456"));
    assert!(payload.get("sid").is_none());
    assert_eq!(
        payload["iss"].as_str(),
        Some("https://test-idp.example.com")
    );
    assert_eq!(payload["aud"].as_str(), Some("mock-client-id"));
    assert!(
        payload["events"]
            .as_object()
            .unwrap()
            .contains_key(BACKCHANNEL_LOGOUT_EVENT)
    );

    // With both sub and sid.
    let token = provider.mock_logout_token(Some("user-456"), Some("sess-789"));
    let payload = decode_jwt_payload(&token).unwrap();
    assert_eq!(payload["sub"].as_str(), Some("user-456"));
    assert_eq!(payload["sid"].as_str(), Some("sess-789"));

    // With sid only.
    let token = provider.mock_logout_token(None, Some("sess-only"));
    let payload = decode_jwt_payload(&token).unwrap();
    assert!(payload.get("sub").is_none());
    assert_eq!(payload["sid"].as_str(), Some("sess-only"));
}

#[tokio::test]
async fn missing_sub_and_sid_rejected() {
    let (handler, _, _) = setup();

    // Build a JWT with neither sub nor sid.
    let header = serde_json::json!({"alg": "none", "typ": "JWT"});
    let payload = serde_json::json!({
        "iss": "https://test-idp.example.com",
        "aud": "mock-client-id",
        "iat": axess_clock::testing::MockClock::reference_time().unix_seconds(),
        "jti": "test-jti",
        "events": {
            "http://schemas.openid.net/event/backchannel-logout": {}
        }
    });

    let token = format!(
        "{}.{}.",
        URL_SAFE_NO_PAD.encode(header.to_string().as_bytes()),
        URL_SAFE_NO_PAD.encode(payload.to_string().as_bytes()),
    );

    let result = handler.validate_logout_token(&token).await;
    assert_eq!(result.unwrap_err(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn nonce_in_token_rejected() {
    let (handler, _, _) = setup();

    // Build a JWT with a nonce (forbidden in logout tokens).
    let header = serde_json::json!({"alg": "none", "typ": "JWT"});
    let payload = serde_json::json!({
        "iss": "https://test-idp.example.com",
        "aud": "mock-client-id",
        "iat": axess_clock::testing::MockClock::reference_time().unix_seconds(),
        "sub": "user-123",
        "jti": "test-jti",
        "nonce": "should-not-be-here",
        "events": {
            "http://schemas.openid.net/event/backchannel-logout": {}
        }
    });

    let token = format!(
        "{}.{}.",
        URL_SAFE_NO_PAD.encode(header.to_string().as_bytes()),
        URL_SAFE_NO_PAD.encode(payload.to_string().as_bytes()),
    );

    let result = handler.validate_logout_token(&token).await;
    assert_eq!(result.unwrap_err(), StatusCode::BAD_REQUEST);
}

// ── Penetration-style tests ──────────────────────────────────────────────

/// Token with wrong `aud` (different client ID) must be rejected.
#[tokio::test]
async fn wrong_audience_rejected() {
    let (handler, _, _) = setup();

    let header = serde_json::json!({"alg": "none", "typ": "JWT"});
    let payload = serde_json::json!({
        "iss": "https://test-idp.example.com",
        "aud": "wrong-client-id",
        "iat": axess_clock::testing::MockClock::reference_time().unix_seconds(),
        "sub": "user-123",
        "jti": "test-jti",
        "events": {
            "http://schemas.openid.net/event/backchannel-logout": {}
        }
    });

    let token = format!(
        "{}.{}.",
        URL_SAFE_NO_PAD.encode(header.to_string().as_bytes()),
        URL_SAFE_NO_PAD.encode(payload.to_string().as_bytes()),
    );

    let result = handler.validate_logout_token(&token).await;
    assert_eq!(result.unwrap_err(), StatusCode::BAD_REQUEST);
}

/// Token with `iat` outside the ±5-minute window must be rejected.
#[tokio::test]
async fn stale_iat_rejected() {
    let (handler, _, _) = setup();

    // 10 minutes in the past.
    let stale_iat = axess_clock::testing::MockClock::reference_time().unix_seconds() - 600;

    let header = serde_json::json!({"alg": "none", "typ": "JWT"});
    let payload = serde_json::json!({
        "iss": "https://test-idp.example.com",
        "aud": "mock-client-id",
        "iat": stale_iat,
        "sub": "user-123",
        "jti": "test-jti",
        "events": {
            "http://schemas.openid.net/event/backchannel-logout": {}
        }
    });

    let token = format!(
        "{}.{}.",
        URL_SAFE_NO_PAD.encode(header.to_string().as_bytes()),
        URL_SAFE_NO_PAD.encode(payload.to_string().as_bytes()),
    );

    let result = handler.validate_logout_token(&token).await;
    assert_eq!(result.unwrap_err(), StatusCode::BAD_REQUEST);
}

/// Token with `iat` in the future (>5 min) must be rejected.
#[tokio::test]
async fn future_iat_rejected() {
    let (handler, _, _) = setup();

    let future_iat = axess_clock::testing::MockClock::reference_time().unix_seconds() + 600;

    let header = serde_json::json!({"alg": "none", "typ": "JWT"});
    let payload = serde_json::json!({
        "iss": "https://test-idp.example.com",
        "aud": "mock-client-id",
        "iat": future_iat,
        "sub": "user-123",
        "jti": "test-jti",
        "events": {
            "http://schemas.openid.net/event/backchannel-logout": {}
        }
    });

    let token = format!(
        "{}.{}.",
        URL_SAFE_NO_PAD.encode(header.to_string().as_bytes()),
        URL_SAFE_NO_PAD.encode(payload.to_string().as_bytes()),
    );

    let result = handler.validate_logout_token(&token).await;
    assert_eq!(result.unwrap_err(), StatusCode::BAD_REQUEST);
}

/// `sid`-only logout (no `sub`) invalidates the specific session via SidMap.
#[tokio::test]
async fn sid_only_logout_invalidates_session() {
    let registry = MemorySessionRegistry::new();
    let sid_map: SidMap = SidMap::new();

    let rng = MockRng::new(42);
    let session_id = SessionKey::of(&SessionId::new(&rng));
    let user_id = axess_identity::testing::user("user-123");

    // Register in registry and sid map.
    registry
        .register(&user_id, &session_id, crate::Admission::immediate())
        .await
        .unwrap();
    let key: SidKey = (
        "https://test-idp.example.com".to_string(),
        "oidc-sid-abc".to_string(),
    );
    sid_map.insert(
        key.clone(),
        "idp-subject",
        None,
        user_id,
        session_id,
        axess_clock::testing::MockClock::reference_time(),
    );

    let providers: Vec<Arc<dyn OAuthProvider>> = vec![Arc::new(
        MockOAuthProvider::new("test-idp")
            .with_clock(Arc::new(axess_clock::testing::MockClock::at_reference()))
            .with_user("user-123", "alice@example.com", vec![], vec![]),
    )];
    let handler = BackChannelLogoutHandler::new(
        &providers,
        Arc::new(SessionRegistryAdapter(registry.clone())),
        sid_map.clone(),
        Arc::new(axess_clock::testing::MockClock::at_reference()),
    )
    .expect("handler should be created");

    // Create a token with sid only, no sub.
    let provider = MockOAuthProvider::new("test-idp")
        .with_clock(Arc::new(axess_clock::testing::MockClock::at_reference()));
    let token = provider.mock_logout_token(None, Some("oidc-sid-abc"));

    let claims = handler.validate_logout_token(&token).await.unwrap();
    assert!(claims.sub.is_none());
    assert_eq!(claims.sid.as_deref(), Some("oidc-sid-abc"));

    assert_eq!(
        handler.end_by_sid(&claims).await,
        SidOutcome::Ended(session_id)
    );

    // The session has ended. The sid still names it, so that another token
    // for it is not taken for one about the subject.
    assert!(!registry.is_valid(&user_id, &session_id).await.unwrap());
    assert!(handler.sid_map.get(&key, None).await.unwrap().is_some());
    assert_eq!(
        handler.end_by_sid(&claims).await,
        SidOutcome::Gone(session_id)
    );
}

/// Oversized JWT is rejected before parsing (R2-4: DoS prevention).
#[tokio::test]
async fn oversized_logout_token_rejected() {
    let (handler, _, _) = setup();
    // 16 KiB token; exceeds MAX_LOGOUT_TOKEN_BYTES (8 KiB).
    let huge_token = format!("aaa.{}.bbb", "A".repeat(16 * 1024));
    let result = handler.validate_logout_token(&huge_token).await;
    assert_eq!(result.unwrap_err(), StatusCode::BAD_REQUEST);
}

/// IAT 10 minutes in the future is rejected (R2-10: tightened tolerance).
#[tokio::test]
async fn future_iat_beyond_60s_rejected() {
    let (handler, _, _) = setup();
    // 90 seconds in the future; within old tolerance but beyond new ±60s.
    let future_iat = axess_clock::testing::MockClock::reference_time().unix_seconds() + 90;
    let header = serde_json::json!({"alg": "none", "typ": "JWT"});
    let payload = serde_json::json!({
        "iss": "https://test-idp.example.com",
        "aud": "mock-client-id",
        "iat": future_iat,
        "sub": "user-123",
        "jti": "test-jti",
        "events": { BACKCHANNEL_LOGOUT_EVENT: {} }
    });
    let token = format!(
        "{}.{}.",
        URL_SAFE_NO_PAD.encode(header.to_string().as_bytes()),
        URL_SAFE_NO_PAD.encode(payload.to_string().as_bytes()),
    );
    let result = handler.validate_logout_token(&token).await;
    assert_eq!(result.unwrap_err(), StatusCode::BAD_REQUEST);
}

/// IAT 30 seconds in the future is accepted (within ±60s clock skew).
#[tokio::test]
async fn future_iat_within_60s_accepted() {
    let (handler, _, _) = setup();
    let future_iat = axess_clock::testing::MockClock::reference_time().unix_seconds() + 30;
    let header = serde_json::json!({"alg": "none", "typ": "JWT"});
    let payload = serde_json::json!({
        "iss": "https://test-idp.example.com",
        "aud": "mock-client-id",
        "iat": future_iat,
        "sub": "user-123",
        "jti": "test-jti",
        "events": { BACKCHANNEL_LOGOUT_EVENT: {} }
    });
    let token = format!(
        "{}.{}.",
        URL_SAFE_NO_PAD.encode(header.to_string().as_bytes()),
        URL_SAFE_NO_PAD.encode(payload.to_string().as_bytes()),
    );
    let result = handler.validate_logout_token(&token).await;
    assert!(result.is_ok());
}

// ── The jti cache: its size, and a replayed token ───────────────────

/// `JTI_CACHE_MAX` is exactly 16 KiB. Pins `16 * 1024` against
/// `+` (1040) and `/` (0) mutations: both would silently change the
/// replay-cache capacity ceiling.
#[test]
fn jti_cache_max_is_sixteen_kib() {
    assert_eq!(
        JTI_CACHE_MAX, 16384,
        "JTI_CACHE_MAX must be 16 * 1024 = 16384"
    );
}

/// the public `handle_backchannel_logout` entry point must
/// drive the underlying registry. A successful 200 response without
/// session invalidation is silent failure. Pins
/// `handle_backchannel_logout -> Ok(Default::default())` (which would
/// short-circuit with 200 OK) by asserting both the response code AND
/// the side effect on the registry.
///
/// Also pins replay detection (`admit_jti`, and the replay log's record
/// of the pair, its retention cutoff and its bound): a second call with
/// the same `(issuer, jti)` pair within the IAT window must be rejected as
/// replay. A change that stops the pair being recorded, forgets it inside
/// its window or refuses the first delivery is one the two calls observe
/// (the second succeeds when it must be rejected, or the first is rejected
/// when it must succeed).
#[tokio::test]
async fn handler_invalidates_session_and_rejects_jti_replay() {
    let registry = MemorySessionRegistry::new();
    let providers: Vec<Arc<dyn OAuthProvider>> = vec![Arc::new(
        MockOAuthProvider::new("test-idp")
            .with_clock(Arc::new(axess_clock::testing::MockClock::at_reference()))
            .with_user("user-123", "alice@example.com", vec![], vec![]),
    )];
    let sid_map: SidMap = SidMap::new();
    let handler = BackChannelLogoutHandler::new(
        &providers,
        Arc::new(SessionRegistryAdapter(registry.clone())),
        sid_map.clone(),
        Arc::new(axess_clock::testing::MockClock::at_reference()),
    )
    .expect("handler should be created");

    // Register a session that the logout must invalidate, signed in through
    // the issuer that sends the token.
    let rng = MockRng::new(42);
    let session_id = SessionKey::of(&SessionId::new(&rng));
    let user_id = axess_identity::testing::user("user-123");
    registry
        .register(&user_id, &session_id, crate::Admission::immediate())
        .await
        .unwrap();
    sid_map.insert(
        (ISS.to_string(), "some-sid".to_string()),
        &user_id.to_string(),
        None,
        user_id,
        session_id,
        axess_clock::testing::MockClock::reference_time(),
    );
    assert!(registry.is_valid(&user_id, &session_id).await.unwrap());

    // Build a sub-only logout token (jti embedded in the mock).
    let provider = MockOAuthProvider::new("test-idp")
        .with_clock(Arc::new(axess_clock::testing::MockClock::at_reference()));
    let user_sub = user_id.to_string();
    let token = provider.mock_logout_token(Some(user_sub.as_str()), None);

    // First call: must return 200 AND invalidate the registry session.
    let response = BackChannelLogoutHandler::handle_backchannel_logout(
        State(handler.clone()),
        Form(LogoutParams {
            logout_token: token.clone(),
        }),
    )
    .await;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "first handler call must return 200 OK"
    );
    assert_eq!(
        response.headers().get(axum::http::header::CACHE_CONTROL),
        Some(&axum::http::HeaderValue::from_static("no-store")),
        "the logout endpoint answers with Cache-Control: no-store (OIDC Back-Channel Logout 2.8)"
    );
    assert!(
        !registry.is_valid(&user_id, &session_id).await.unwrap(),
        "handle_backchannel_logout must invalidate the user's session; \
         a 200 response without registry side effect is silent failure"
    );

    // Second call with the same token (same issuer+jti): must be
    // rejected as replay. This is the assertion that fails when
    // `admit_jti` does not record the pair, or when the replay log's
    // cutoff drops an entry still inside its window.
    let result = BackChannelLogoutHandler::handle_backchannel_logout(
        State(handler.clone()),
        Form(LogoutParams {
            logout_token: token,
        }),
    )
    .await;
    assert_eq!(
        result.status(),
        StatusCode::BAD_REQUEST,
        "same (issuer, jti) within IAT window must be rejected as replay"
    );
    assert_eq!(
        result.headers().get(axum::http::header::CACHE_CONTROL),
        Some(&axum::http::HeaderValue::from_static("no-store")),
        "a refusal is not cacheable either"
    );
}

// ── issuer scoping, non-UUID subs, jti ───────────────────────────────────────

/// Unsigned logout token with the given extra claims (the mock provider
/// skips signature verification).
fn raw_token(extra: serde_json::Value) -> String {
    let mut payload = serde_json::json!({
        "iss": ISS,
        "aud": "mock-client-id",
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

async fn post(handler: &BackChannelLogoutHandler, token: String) -> Result<StatusCode, StatusCode> {
    BackChannelLogoutHandler::handle_outcome(
        State(handler.clone()),
        Form(LogoutParams {
            logout_token: token,
        }),
    )
    .await
}

fn handler_with(registry: &MemorySessionRegistry, sid_map: SidMap) -> BackChannelLogoutHandler {
    let providers: Vec<Arc<dyn OAuthProvider>> = vec![Arc::new(
        MockOAuthProvider::new("test-idp")
            .with_clock(Arc::new(axess_clock::testing::MockClock::at_reference())),
    )];
    BackChannelLogoutHandler::new(
        &providers,
        Arc::new(SessionRegistryAdapter(registry.clone())),
        sid_map,
        Arc::new(axess_clock::testing::MockClock::at_reference()),
    )
    .expect("handler")
}

/// A `sub` equal to a local user id does not log that user out when the
/// user never signed in through the issuer that sent the token.
#[tokio::test]
async fn sub_does_not_log_out_a_user_who_never_signed_in_through_the_issuer() {
    let registry = MemorySessionRegistry::new();
    let sid_map: SidMap = SidMap::new();
    let handler = handler_with(&registry, sid_map.clone());
    let rng = MockRng::new(7);
    let session_id = SessionKey::of(&SessionId::new(&rng));
    let victim = axess_identity::testing::user("user-123");
    registry
        .register(&victim, &session_id, crate::Admission::immediate())
        .await
        .unwrap();
    // The victim signed in through a different issuer.
    sid_map.insert(
        ("https://other-idp.example.com".to_string(), "s".to_string()),
        &victim.to_string(),
        None,
        victim,
        session_id,
        axess_clock::testing::MockClock::reference_time(),
    );

    let token = raw_token(serde_json::json!({ "sub": victim.to_string(), "jti": "j1" }));
    assert_eq!(post(&handler, token).await, Ok(StatusCode::OK));
    assert!(registry.is_valid(&victim, &session_id).await.unwrap());
}

/// A numeric (non-UUID) `sub` must not stop the `sid` logout in the same
/// token, and must not be answered with 400.
#[tokio::test]
async fn non_uuid_sub_does_not_block_sid_logout() {
    let registry = MemorySessionRegistry::new();
    let sid_map: SidMap = SidMap::new();
    let handler = handler_with(&registry, sid_map.clone());
    let rng = MockRng::new(8);
    let session_id = SessionKey::of(&SessionId::new(&rng));
    let user = axess_identity::testing::user("user-123");
    registry
        .register(&user, &session_id, crate::Admission::immediate())
        .await
        .unwrap();
    sid_map.insert(
        (ISS.to_string(), "sid-1".to_string()),
        "idp-subject",
        None,
        user,
        session_id,
        axess_clock::testing::MockClock::reference_time(),
    );

    let token = raw_token(serde_json::json!({
        "sub": "104857612345678901234", "sid": "sid-1", "jti": "j2"
    }));
    assert_eq!(post(&handler, token).await, Ok(StatusCode::OK));
    assert!(!registry.is_valid(&user, &session_id).await.unwrap());
}

/// A logout token without `jti` cannot be replay-protected and is refused.
#[tokio::test]
async fn logout_token_without_jti_is_rejected() {
    let registry = MemorySessionRegistry::new();
    let handler = handler_with(&registry, SidMap::new());
    let token = raw_token(serde_json::json!({ "sid": "sid-1" }));
    assert_eq!(post(&handler, token).await, Err(StatusCode::BAD_REQUEST));
}

/// A `sub` ends only the sessions the sending issuer established; a
/// session of the same user from another login path survives.
#[tokio::test]
async fn sub_ends_only_the_sessions_the_issuer_established() {
    let registry = MemorySessionRegistry::new();
    let sid_map: SidMap = SidMap::new();
    let handler = handler_with(&registry, sid_map.clone());
    let rng = MockRng::new(9);
    let via_issuer = SessionKey::of(&SessionId::new(&rng));
    let via_other_issuer = SessionKey::of(&SessionId::new(&rng));
    let via_password = SessionKey::of(&SessionId::new(&rng));
    let user = axess_identity::testing::user("user-123");
    for id in [&via_issuer, &via_other_issuer, &via_password] {
        registry
            .register(&user, id, crate::Admission::immediate())
            .await
            .unwrap();
    }
    let now = axess_clock::testing::MockClock::reference_time();
    sid_map.insert(
        (ISS.to_string(), "a".into()),
        &user.to_string(),
        None,
        user,
        via_issuer,
        now,
    );
    sid_map.insert(
        ("https://other-idp.example.com".to_string(), "b".into()),
        &user.to_string(),
        None,
        user,
        via_other_issuer,
        now,
    );

    let token = raw_token(serde_json::json!({ "sub": user.to_string(), "jti": "j9" }));
    assert_eq!(post(&handler, token).await, Ok(StatusCode::OK));

    assert!(!registry.is_valid(&user, &via_issuer).await.unwrap());
    assert!(registry.is_valid(&user, &via_other_issuer).await.unwrap());
    assert!(registry.is_valid(&user, &via_password).await.unwrap());
}

/// A token whose `iat` is the furthest accepted into the future stays
/// acceptable for `MAX_IAT_AGE` after that `iat`, which is longer than
/// `MAX_IAT_AGE` after it first arrived. Its `jti` must be remembered
/// for the whole span, or the token replays once the first sighting ages out.
#[tokio::test]
async fn jti_is_remembered_for_the_whole_span_a_token_stays_acceptable() {
    use axess_clock::testing::MockClock;
    use axess_factors::oidc::logout_token::{JTI_RETENTION, MAX_IAT_FUTURE};

    let registry = MemorySessionRegistry::new();
    let clock = MockClock::at_reference();
    let providers: Vec<Arc<dyn OAuthProvider>> = vec![Arc::new(
        MockOAuthProvider::new("test-idp").with_clock(Arc::new(clock.clone())),
    )];
    let handler = BackChannelLogoutHandler::new(
        &providers,
        Arc::new(SessionRegistryAdapter(registry.clone())),
        SidMap::new(),
        Arc::new(clock.clone()),
    )
    .expect("handler");
    assert!(JTI_RETENTION > std::time::Duration::from_secs(300) + MAX_IAT_FUTURE);

    let iat = clock.now().unix_seconds() + i64::try_from(MAX_IAT_FUTURE.as_secs()).unwrap();
    let token = raw_token(serde_json::json!({ "sid": "s", "jti": "edge", "iat": iat }));
    assert_eq!(post(&handler, token.clone()).await, Ok(StatusCode::OK));

    // 350 s later the token's iat is 290 s old, so it is still acceptable;
    // the first sighting is 350 s old, past the old 300 s retention.
    clock.advance_secs(350);
    assert_eq!(
        post(&handler, token.clone()).await,
        Err(StatusCode::BAD_REQUEST),
        "the replay is refused while the token's iat is still acceptable"
    );

    // Once the iat itself is stale the token is refused on age instead.
    clock.advance_secs(100);
    assert_eq!(post(&handler, token).await, Err(StatusCode::BAD_REQUEST));
}

/// The age of an `iat` is judged in whole seconds, so a token stays
/// acceptable through the whole of its last second, and its `jti` is
/// remembered as long.
#[tokio::test]
async fn jti_is_remembered_through_the_last_second_a_token_is_acceptable() {
    use axess_clock::testing::MockClock;

    let clock = MockClock::at_reference();
    let providers: Vec<Arc<dyn OAuthProvider>> = vec![Arc::new(
        MockOAuthProvider::new("test-idp").with_clock(Arc::new(clock.clone())),
    )];
    let handler = BackChannelLogoutHandler::new(
        &providers,
        Arc::new(SessionRegistryAdapter(MemorySessionRegistry::new())),
        SidMap::new(),
        Arc::new(clock.clone()),
    )
    .expect("handler");
    let iat = clock.now().unix_seconds() + 60;
    let token = raw_token(serde_json::json!({ "sid": "s", "jti": "edge", "iat": iat }));
    assert_eq!(post(&handler, token.clone()).await, Ok(StatusCode::OK));

    clock.advance(axess_clock::SignedDuration::milliseconds(360_500));

    assert_eq!(post(&handler, token).await, Err(StatusCode::BAD_REQUEST));
}

/// Forgetting a pair removes that pair's place in the arrival order and no
/// other. Recorded again, it stays a replay for its own window, and the
/// pairs beside it (another `jti` of the issuer, the same `jti` of another
/// issuer) still age out.
#[test]
fn forgetting_a_pair_leaves_every_other_pair_its_place_in_the_order() {
    const OTHER_ISS: &str = "https://other-idp.example.com";
    let at = |secs: i64| {
        axess_clock::Timestamp::from_unix_seconds(1_700_000_000 + secs).expect("a valid instant")
    };
    let log = jti_log::JtiLog::new(16);
    for (iss, jti) in [(ISS, "j1"), (ISS, "j2"), (OTHER_ISS, "j1")] {
        assert_eq!(log.record(iss, jti, at(0), at(-300)), Recorded::New);
        log.settle(iss, jti);
    }

    assert!(log.forget(ISS, "j1"));
    assert_eq!(log.record(ISS, "j1", at(10), at(-300)), Recorded::New);
    log.settle(ISS, "j1");

    // The three pairs of the first instant are past the cutoff, and `j1` as
    // recorded again is not.
    assert_eq!(log.record(ISS, "fresh", at(20), at(5)), Recorded::New);
    assert_eq!(
        log.record(ISS, "j1", at(21), at(5)),
        Recorded::Replay,
        "the pair recorded again aged out with its first record"
    );
    assert_eq!(log.len(), 2, "the pairs beside it did not age out");
}
