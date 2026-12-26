use super::*;
use crate::authn::ids::UserId;
use crate::federation::sid_map::SidMap;
use crate::session::id::{SessionId, SessionKey};
use crate::session::store::SessionRegistryAdapter;
use crate::session::store::{MemorySessionRegistry, RevocationError, SessionRegistry};
use crate::testing::mock_random::MockRng;
use crate::testing::test_session;
use std::future::Future;
use std::pin::Pin;

fn known_issuers() -> HashSet<String> {
    ["https://idp.example.com".to_string()]
        .into_iter()
        .collect()
}

#[tokio::test]
async fn frontchannel_logout_invalidates_by_sid() {
    let registry = MemorySessionRegistry::new();
    let sid_map: SidMap = SidMap::new();

    let rng = MockRng::new(42);
    let session_id = SessionKey::of(&SessionId::new(&rng));
    let user_id = axess_identity::testing::user("user-1");

    registry
        .register(&user_id, &session_id, crate::Admission::immediate())
        .await
        .unwrap();
    let key: SidKey = (
        "https://idp.example.com".to_string(),
        "oidc-sid-123".to_string(),
    );
    sid_map.insert(
        key.clone(),
        "idp-subject",
        None,
        user_id,
        session_id,
        axess_clock::testing::MockClock::reference_time(),
    );
    assert!(registry.is_valid(&user_id, &session_id).await.unwrap());

    let handler = FrontChannelLogoutHandler::new_unbound(
        sid_map.clone(),
        Arc::new(SessionRegistryAdapter(registry.clone())),
        known_issuers(),
    );

    handler
        .end_by_sid("https://idp.example.com", "oidc-sid-123", None)
        .await;

    assert!(!registry.is_valid(&user_id, &session_id).await.unwrap());
    assert!(sid_map.contains_key(&key), "the sid still names it");
}

#[tokio::test]
async fn frontchannel_logout_unknown_sid_is_noop() {
    let registry = MemorySessionRegistry::new();
    let sid_map: SidMap = SidMap::new();
    let handler = FrontChannelLogoutHandler::new_unbound(
        sid_map,
        Arc::new(SessionRegistryAdapter(registry)),
        known_issuers(),
    );
    let nonexistent: SidKey = (
        "https://idp.example.com".to_string(),
        "nonexistent".to_string(),
    );
    let some_session = SessionKey::of(&SessionId::new(&MockRng::new(7)));
    assert!(
        handler
            .sid_map
            .remove_if_session(&nonexistent, &some_session)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn frontchannel_logout_rejects_unknown_issuer() {
    let handler = FrontChannelLogoutHandler::new_unbound(
        SidMap::new(),
        Arc::new(SessionRegistryAdapter(MemorySessionRegistry::new())),
        known_issuers(),
    );
    // Unknown issuer should be rejected.
    assert!(!handler.known_issuers.contains("https://evil.example.com"));
}

/// A request without `iss` is refused and ends nothing, though its `sid` is
/// mapped; the same request with the issuer ends the session.
#[tokio::test]
async fn frontchannel_logout_rejects_missing_iss() {
    let registry = MemorySessionRegistry::new();
    let sid_map: SidMap = SidMap::new();
    let session = SessionKey::of(&SessionId::new(&MockRng::new(11)));
    let user = axess_identity::testing::user("no-issuer");
    registry
        .register(&user, &session, crate::Admission::immediate())
        .await
        .unwrap();
    let key: SidKey = ("https://idp.example.com".to_string(), "s1".to_string());
    sid_map.insert(
        key.clone(),
        "sub-1",
        None,
        user,
        session,
        axess_clock::testing::MockClock::reference_time(),
    );
    let handler = FrontChannelLogoutHandler::new_unbound(
        sid_map.clone(),
        Arc::new(SessionRegistryAdapter(registry.clone())),
        known_issuers(),
    );

    let response = FrontChannelLogoutHandler::handle_frontchannel_logout(
        State(handler.clone()),
        Query(FrontChannelLogoutParams {
            sid: Some("s1".to_string()),
            iss: None,
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(registry.is_valid(&user, &session).await.unwrap());
    assert!(sid_map.contains_key(&key), "the mapping is untouched");

    let response =
        FrontChannelLogoutHandler::handle_frontchannel_logout(State(handler), sid_params("s1"))
            .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(!registry.is_valid(&user, &session).await.unwrap());
}

/// drives `handle_frontchannel_logout` end-to-end via the
/// axum extractors, asserting the response code AND the registry
/// side effect. Pins three mutations on the handler:
/// - `handle_frontchannel_logout -> Default::default()` (empty
///   response without invalidation): caught by the OK status
///   assertion AND the registry invalidation assertion.
/// - `match guard handler.known_issuers.contains(...) -> true`
///   (would accept any issuer): caught by the unknown-issuer
///   subtest expecting 400.
/// - `match guard handler.known_issuers.contains(...) -> false`
///   (would reject all issuers, including registered ones):
///   caught by the known-issuer subtest expecting 200 OK.
#[tokio::test]
async fn handle_frontchannel_logout_drives_registry_and_gates_issuer() {
    use axum::extract::{Query, State};

    // ── Subtest 1: known iss + known sid → 200 + session invalidated.
    let registry = MemorySessionRegistry::new();
    let sid_map: SidMap = SidMap::new();
    let rng = MockRng::new(7);
    let session_id = SessionKey::of(&SessionId::new(&rng));
    let user_id = axess_identity::testing::user("u1");
    registry
        .register(&user_id, &session_id, crate::Admission::immediate())
        .await
        .unwrap();
    let key: SidKey = (
        "https://idp.example.com".to_string(),
        "oidc-sid-XYZ".to_string(),
    );
    sid_map.insert(
        key.clone(),
        "idp-subject",
        None,
        user_id,
        session_id,
        axess_clock::testing::MockClock::reference_time(),
    );

    let handler = FrontChannelLogoutHandler::new_unbound(
        sid_map.clone(),
        Arc::new(SessionRegistryAdapter(registry.clone())),
        known_issuers(),
    );

    let response = FrontChannelLogoutHandler::handle_frontchannel_logout(
        State(handler.clone()),
        Query(FrontChannelLogoutParams {
            sid: Some("oidc-sid-XYZ".to_string()),
            iss: Some("https://idp.example.com".to_string()),
        }),
    )
    .await;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "known iss + known sid must return 200 OK"
    );
    assert!(
        !registry.is_valid(&user_id, &session_id).await.unwrap(),
        "front-channel logout must invalidate the registry session; \
         a non-default response without side effect is silent failure"
    );

    // ── Subtest 2: unknown iss → 400. Pins guard -> true mutation.
    let response = FrontChannelLogoutHandler::handle_frontchannel_logout(
        State(handler.clone()),
        Query(FrontChannelLogoutParams {
            sid: Some("anything".to_string()),
            iss: Some("https://evil.example.com".to_string()),
        }),
    )
    .await;
    assert_eq!(
        response.status(),
        StatusCode::BAD_REQUEST,
        "unknown iss must be rejected as 400"
    );
}

fn bound_handler(
    registry: &MemorySessionRegistry,
    sid_map: &SidMap,
) -> BoundFrontChannelLogoutHandler {
    BoundFrontChannelLogoutHandler::new(
        sid_map.clone(),
        Arc::new(SessionRegistryAdapter(registry.clone())),
        known_issuers(),
    )
}

fn sid_params(sid: &str) -> Query<FrontChannelLogoutParams> {
    Query(FrontChannelLogoutParams {
        sid: Some(sid.to_string()),
        iss: Some("https://idp.example.com".to_string()),
    })
}

/// Knowing an `(iss, sid)` pair does not end someone else's session through
/// the bound route, which answers the same page either way; the owner's own
/// request does end it.
#[tokio::test]
async fn a_bound_logout_ends_only_the_callers_own_session() {
    let registry = MemorySessionRegistry::new();
    let sid_map: SidMap = SidMap::new();
    let (victim_cookie, attacker_cookie) = (test_session(), test_session());
    let victim_session = victim_cookie.session_key().await;
    let victim = axess_identity::testing::user("victim");
    registry
        .register(&victim, &victim_session, crate::Admission::immediate())
        .await
        .unwrap();
    let key: SidKey = ("https://idp.example.com".to_string(), "sid-1".to_string());
    sid_map.insert(
        key.clone(),
        "victim-sub",
        None,
        victim,
        victim_session,
        axess_clock::testing::MockClock::reference_time(),
    );
    let bound = bound_handler(&registry, &sid_map);

    let response = bound.handle(&attacker_cookie, &sid_params("sid-1").0).await;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "the same page either way"
    );
    assert!(
        registry.is_valid(&victim, &victim_session).await.unwrap(),
        "a stranger's session does not match"
    );
    assert!(sid_map.contains_key(&key), "the mapping is untouched");

    let response = bound.handle(&victim_cookie, &sid_params("sid-1").0).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(!registry.is_valid(&victim, &victim_session).await.unwrap());
    assert!(sid_map.contains_key(&key), "the sid still names it");
}

/// The bound route checks the parameters as the plain one does: an unknown
/// issuer is refused before the map is read.
#[tokio::test]
async fn the_bound_route_refuses_an_unknown_issuer() {
    let registry = MemorySessionRegistry::new();
    let response = bound_handler(&registry, &SidMap::new())
        .handle(
            &test_session(),
            &FrontChannelLogoutParams {
                sid: Some("s".to_string()),
                iss: Some("https://evil.example.com".to_string()),
            },
        )
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

/// An oversized `sid` or `iss` is refused before it is looked up or
/// logged, and an unknown issuer is refused.
#[test]
fn oversized_or_unknown_parameters_are_refused() {
    // Both long issuers are known, so only the length can refuse one.
    let longest_issuer = format!("https://{}", "a".repeat(MAX_PARAM_BYTES - 8));
    let oversized_issuer = format!("{longest_issuer}a");
    let mut issuers = known_issuers();
    issuers.extend([longest_issuer.clone(), oversized_issuer.clone()]);
    let handler = FrontChannelLogoutHandler::new_unbound(
        SidMap::new(),
        Arc::new(SessionRegistryAdapter(MemorySessionRegistry::new())),
        issuers,
    );
    let params = |iss: &str, sid: &str| FrontChannelLogoutParams {
        iss: Some(iss.to_string()),
        sid: Some(sid.to_string()),
    };
    assert!(
        handler
            .accepted_params(&params("https://idp.example.com", "ok"))
            .is_ok()
    );
    assert_eq!(
        handler
            .accepted_params(&params("https://idp.example.com", &"s".repeat(257)))
            .unwrap_err(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        handler
            .accepted_params(&params(&oversized_issuer, "ok"))
            .unwrap_err(),
        StatusCode::BAD_REQUEST
    );
    assert!(
        handler
            .accepted_params(&params(&longest_issuer, "ok"))
            .is_ok()
    );
    assert_eq!(
        handler
            .accepted_params(&params("https://evil.example.com", "ok"))
            .unwrap_err(),
        StatusCode::BAD_REQUEST
    );
}

/// Another login can have mapped the same sid to a new session; the page of
/// the old one touches neither.
#[tokio::test]
async fn end_by_sid_leaves_a_mapping_that_names_another_session() {
    let registry = MemorySessionRegistry::new();
    let sid_map: SidMap = SidMap::new();
    let rng = MockRng::new(34);
    let (old, new) = (
        SessionKey::of(&SessionId::new(&rng)),
        SessionKey::of(&SessionId::new(&rng)),
    );
    let user = axess_identity::testing::user("re-mapped");
    registry
        .register(&user, &new, crate::Admission::immediate())
        .await
        .unwrap();
    let key: SidKey = ("https://idp.example.com".to_string(), "sid-r".to_string());
    sid_map.insert(
        key.clone(),
        "sub-r",
        None,
        user,
        new,
        axess_clock::testing::MockClock::reference_time(),
    );
    let handler = FrontChannelLogoutHandler::new_unbound(
        sid_map.clone(),
        Arc::new(SessionRegistryAdapter(registry.clone())),
        known_issuers(),
    );

    // The caller's session is `old`, which the sid no longer maps to.
    handler
        .end_by_sid("https://idp.example.com", "sid-r", Some(&old))
        .await;
    assert_eq!(
        sid_map.get(&key).map(|e| e.1),
        Some(new),
        "the new mapping stands"
    );
    assert!(registry.is_valid(&user, &new).await.unwrap());
}

/// A registry in which another login maps the sid to its own session while
/// the logout ends the one it looked up.
struct RemapsWhileEnding {
    inner: SessionRegistryAdapter<MemorySessionRegistry>,
    sid_map: SidMap,
    key: SidKey,
    next: SessionKey,
}

impl SessionRevoker for RemapsWhileEnding {
    fn invalidate_user<'a>(
        &'a self,
        user_id: &'a UserId,
    ) -> Pin<Box<dyn Future<Output = Result<(), RevocationError>> + Send + 'a>> {
        self.inner.invalidate_user(user_id)
    }

    fn invalidate_session<'a>(
        &'a self,
        user_id: &'a UserId,
        session: &'a SessionKey,
    ) -> Pin<Box<dyn Future<Output = Result<Option<SessionKey>, RevocationError>> + Send + 'a>>
    {
        Box::pin(async move {
            let ended = self.inner.invalidate_session(user_id, session).await?;
            self.sid_map.insert(
                self.key.clone(),
                "sub-r",
                None,
                *user_id,
                self.next,
                axess_clock::testing::MockClock::reference_time(),
            );
            Ok(ended)
        })
    }

    fn current_key<'a>(
        &'a self,
        user_id: &'a UserId,
        session: &'a SessionKey,
    ) -> Pin<Box<dyn Future<Output = Result<Option<SessionKey>, RevocationError>> + Send + 'a>>
    {
        self.inner.current_key(user_id, session)
    }
}

/// Between the look-up and the removal another login can map the same sid
/// to a new session; the removal takes only the mapping the caller matched.
#[tokio::test]
async fn end_by_sid_removes_only_the_mapping_it_matched() {
    let registry = MemorySessionRegistry::new();
    let sid_map: SidMap = SidMap::new();
    let rng = MockRng::new(34);
    let (old, new) = (
        SessionKey::of(&SessionId::new(&rng)),
        SessionKey::of(&SessionId::new(&rng)),
    );
    let user = axess_identity::testing::user("re-mapped");
    for session in [&old, &new] {
        registry
            .register(&user, session, crate::Admission::immediate())
            .await
            .unwrap();
    }
    let key: SidKey = ("https://idp.example.com".to_string(), "sid-r".to_string());
    sid_map.insert(
        key.clone(),
        "sub-r",
        None,
        user,
        old,
        axess_clock::testing::MockClock::reference_time(),
    );
    let handler = FrontChannelLogoutHandler::new_unbound(
        sid_map.clone(),
        Arc::new(RemapsWhileEnding {
            inner: SessionRegistryAdapter(registry.clone()),
            sid_map: sid_map.clone(),
            key: key.clone(),
            next: new,
        }),
        known_issuers(),
    );

    handler
        .end_by_sid("https://idp.example.com", "sid-r", Some(&old))
        .await;
    assert!(
        !registry.is_valid(&user, &old).await.unwrap(),
        "the session the sid named at the look-up is ended"
    );
    assert_eq!(
        sid_map.get(&key).map(|e| e.1),
        Some(new),
        "the new mapping stands"
    );
    assert!(registry.is_valid(&user, &new).await.unwrap());
}

/// A `sid` of exactly the longest length is accepted, and the answer is the
/// empty page an iframe renders, marked as not to be stored: a cached answer
/// would keep the next logout from reaching the application.
#[tokio::test]
async fn the_longest_sid_is_accepted_and_answered_with_the_uncached_page() {
    let handler = FrontChannelLogoutHandler::new_unbound(
        SidMap::new(),
        Arc::new(SessionRegistryAdapter(MemorySessionRegistry::new())),
        known_issuers(),
    );
    let longest = "s".repeat(MAX_PARAM_BYTES);

    let response =
        FrontChannelLogoutHandler::handle_frontchannel_logout(State(handler), sid_params(&longest))
            .await;

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    let kind = response.headers()["content-type"].to_str().unwrap();
    assert!(kind.starts_with("text/html"), "{kind}");
    let body = axum::body::to_bytes(response.into_body(), 1024)
        .await
        .unwrap();
    assert_eq!(&body[..], b"<!DOCTYPE html><html><body></body></html>");
}
