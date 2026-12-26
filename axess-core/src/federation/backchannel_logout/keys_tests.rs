//! What the endpoint answers when it cannot read a logout token: a key set
//! that could not be fetched says nothing about the token, so the provider is
//! asked to send it again, and a `sid` that is no name is not an absent one.

use super::*;
use crate::session::id::{SessionId, SessionKey};
use crate::session::store::{MemorySessionRegistry, SessionRegistry, SessionRegistryAdapter};
use crate::testing::mock_random::MockRng;
use axess_factors::oauth::{DpopSigner, OAuthClaims, OAuthError, RefreshOutcome, UserInfoClaims};
use axess_factors::oidc::logout_token::BACKCHANNEL_LOGOUT_EVENT;
use axum::extract::{Form, State};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::json;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};

const ISS: &str = "https://rotating.example.com";
const CLIENT: &str = "client-rotating";

type Answer<'a, T> = Pin<Box<dyn Future<Output = Result<T, OAuthError>> + Send + 'a>>;

/// A provider that has rotated to a key the cached set does not hold, whose
/// key set can be fetched only while `reachable`.
struct Rotated {
    name: Arc<str>,
    reachable: Arc<AtomicBool>,
    /// The keys were fetched moments ago, so a fetch is left out and answers
    /// as if it had been made.
    held_back: Arc<AtomicBool>,
    fetched: AtomicBool,
}

impl OAuthProvider for Rotated {
    fn name(&self) -> &Arc<str> {
        &self.name
    }
    fn scopes(&self) -> &[String] {
        &[]
    }
    fn ceremony_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(600)
    }
    fn binds_to_dpop(&self) -> bool {
        false
    }
    fn issuer(&self) -> Option<&str> {
        Some(ISS)
    }
    fn client_id(&self) -> Option<&str> {
        Some(CLIENT)
    }
    fn verify_logout_jwt(&self, token: &str) -> Result<serde_json::Value, OAuthError> {
        if !self.fetched.load(Ordering::SeqCst) {
            return Err(OAuthError::UnknownKid("new".into()));
        }
        let payload = token.split('.').nth(1).expect("a payload");
        let payload = URL_SAFE_NO_PAD.decode(payload).expect("base64");
        Ok(serde_json::from_slice(&payload).expect("JSON"))
    }
    fn refresh_jwks<'a>(&'a self) -> Answer<'a, ()> {
        Box::pin(async move {
            if !self.reachable.load(Ordering::SeqCst) {
                return Err(OAuthError::Discovery("unreachable".into()));
            }
            let fetches = !self.held_back.load(Ordering::SeqCst);
            self.fetched.fetch_or(fetches, Ordering::SeqCst);
            Ok(())
        })
    }
    fn refresh_token_unchecked<'a>(
        &'a self,
        _: &'a str,
        _: Option<&'a str>,
        _: Option<DpopSigner<'a>>,
    ) -> Answer<'a, RefreshOutcome> {
        Box::pin(async { Err(OAuthError::Config("not this".into())) })
    }
    fn exchange_code<'a>(
        &'a self,
        _: &'a str,
        _: String,
        _: String,
        _: Option<DpopSigner<'a>>,
    ) -> Answer<'a, OAuthClaims> {
        Box::pin(async { Err(OAuthError::Config("not this".into())) })
    }
    fn fetch_userinfo_unchecked<'a>(
        &'a self,
        _: &'a str,
        _: Option<DpopSigner<'a>>,
    ) -> Answer<'a, UserInfoClaims> {
        Box::pin(async { Err(OAuthError::Config("not this".into())) })
    }
}

struct World {
    handler: BackChannelLogoutHandler,
    registry: MemorySessionRegistry,
    reachable: Arc<AtomicBool>,
    held_back: Arc<AtomicBool>,
    user: UserId,
    sessions: [SessionKey; 2],
}

/// Two sessions of one subject, `sid-0` and `sid-1`.
async fn world() -> World {
    let registry = MemorySessionRegistry::new();
    let sid_map = SidMap::new();
    let rng = MockRng::new(31);
    let user = axess_identity::testing::user("alice");
    let sessions = [(); 2].map(|()| SessionKey::of(&SessionId::new(&rng)));
    for (n, session) in sessions.iter().enumerate() {
        registry
            .register(&user, session, crate::Admission::immediate())
            .await
            .unwrap();
        sid_map.insert(
            (ISS.to_string(), format!("sid-{n}")),
            "subject",
            None,
            user,
            *session,
            axess_clock::testing::MockClock::reference_time(),
        );
    }
    let reachable = Arc::new(AtomicBool::new(true));
    let held_back = Arc::new(AtomicBool::new(false));
    let provider: Arc<dyn OAuthProvider> = Arc::new(Rotated {
        name: "rotating".into(),
        reachable: reachable.clone(),
        held_back: held_back.clone(),
        fetched: AtomicBool::new(false),
    });
    let handler = BackChannelLogoutHandler::new(
        &[provider],
        Arc::new(SessionRegistryAdapter(registry.clone())),
        sid_map,
        Arc::new(axess_clock::testing::MockClock::at_reference()),
    )
    .expect("handler");
    World {
        handler,
        registry,
        reachable,
        held_back,
        user,
        sessions,
    }
}

impl World {
    async fn post(&self, extra: serde_json::Value) -> StatusCode {
        let mut payload = json!({
            "iss": ISS,
            "aud": CLIENT,
            "iat": axess_clock::testing::MockClock::reference_time().unix_seconds(),
            "events": { BACKCHANNEL_LOGOUT_EVENT: {} },
        });
        let claims = payload.as_object_mut().unwrap();
        claims.extend(extra.as_object().unwrap().clone());
        let part = |v: serde_json::Value| URL_SAFE_NO_PAD.encode(v.to_string());
        let logout_token = format!("{}.{}.", part(json!({"alg": "none"})), part(payload));
        BackChannelLogoutHandler::handle_outcome(
            State(self.handler.clone()),
            Form(LogoutParams { logout_token }),
        )
        .await
        .unwrap_or_else(|refused| refused)
    }

    async fn live(&self) -> [bool; 2] {
        let mut live = [false; 2];
        for (n, session) in self.sessions.iter().enumerate() {
            live[n] = self.registry.is_valid(&self.user, session).await.unwrap();
        }
        live
    }
}

/// A token whose key could not be fetched may well be good. `400` would say
/// that it is not, and the provider would never send it again.
#[tokio::test]
async fn a_token_whose_key_cannot_be_fetched_is_asked_for_again() {
    let world = world().await;
    let token = json!({ "sid": "sid-0", "jti": "j1" });
    world.reachable.store(false, Ordering::SeqCst);
    assert_eq!(
        world.post(token.clone()).await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(world.live().await, [true, true]);
    world.reachable.store(true, Ordering::SeqCst);
    assert_eq!(world.post(token).await, StatusCode::OK);
    assert_eq!(world.live().await, [false, true]);
}

/// A key the provider rotated in moments after the last fetch is not seen
/// until the next one: the token is asked for again, not refused for good.
#[tokio::test]
async fn a_token_under_a_key_newer_than_the_last_fetch_is_asked_for_again() {
    let world = world().await;
    let token = json!({ "sid": "sid-0", "jti": "j1" });
    world.held_back.store(true, Ordering::SeqCst);
    assert_eq!(
        world.post(token.clone()).await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(world.live().await, [true, true]);
    world.held_back.store(false, Ordering::SeqCst);
    assert_eq!(world.post(token).await, StatusCode::OK);
    assert_eq!(world.live().await, [false, true]);
}

/// A token names the session it ends by `sid`. One whose `sid` is no string,
/// or an empty one, names a session in a way nobody can read: it is refused,
/// and does not count as a token that names none, which ends them all.
#[tokio::test]
async fn a_sid_that_is_no_name_does_not_end_every_session_of_the_subject() {
    for sid in [json!(7), json!(null), json!(["sid-0"]), json!("")] {
        let world = world().await;
        let answer = world
            .post(json!({ "sub": "subject", "sid": sid, "jti": "j1" }))
            .await;
        assert_eq!(
            (answer, world.live().await),
            (StatusCode::BAD_REQUEST, [true, true]),
            "sid: {sid}"
        );
    }
    // A `sub` nobody can read is refused as well, whatever the `sid` says:
    // the logout meant one of two people.
    for sub in [json!(7), json!(null), json!("")] {
        let world = world().await;
        let answer = world
            .post(json!({ "sub": sub, "sid": "sid-0", "jti": "j1" }))
            .await;
        assert_eq!(
            (answer, world.live().await),
            (StatusCode::BAD_REQUEST, [true, true]),
            "sub: {sub}"
        );
    }
    // Without the claim the token is about the subject, and ends both.
    let world = world().await;
    let answer = world.post(json!({ "sub": "subject", "jti": "j1" })).await;
    assert_eq!(
        (answer, world.live().await),
        (StatusCode::OK, [false, false])
    );
}

/// The log says so when a token's subject had no session to end, and only
/// then: a token that ended a session by its `sid` did its work.
#[tokio::test]
async fn a_subject_with_nothing_to_end_is_logged_and_no_other() {
    for (token, logged) in [
        (json!({ "sub": "nobody", "jti": "j1" }), true),
        (json!({ "sub": "subject", "jti": "j1" }), false),
        (
            json!({ "sub": "nobody", "sid": "sid-0", "jti": "j1" }),
            false,
        ),
    ] {
        let world = world().await;
        let capture = axess_testing::mock_tracing::TracingCapture::install();
        assert_eq!(world.post(token.clone()).await, StatusCode::OK);
        let said = capture.contains("no session of this subject that the token is about");
        assert_eq!(said, logged, "{token}");
    }
}
