//! A session whose store fails one write, or whose custom data is cleared for
//! its size, while a login completes: the completion takes what the callback
//! left as one step, so it never passes the check for a logout that arrived
//! in between.

#![cfg(all(feature = "oauth", feature = "testing", feature = "memory"))]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axess_clock::Clock as _;
use axess_core::authn::ids::UserId;
use axess_core::authn::service::{AuthnService, OAuthCallbackRoute};
use axess_core::authn::{AuditContext, RequestAudit};
use axess_core::federation::sid_store::SidStore;
use axess_core::session::extractor::AuthSession;
use axess_core::session::store::{
    ConditionalUpdate, CycleOutcome, MemorySessionRegistry, MemorySessionStore, SessionStore,
};
use axess_core::session::{SessionData, SessionKey, Sessions, UnrecordedSessionEnds};
use axess_core::testing::fixtures as common;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_factors::oauth::{
    MockOAuthProvider, OAuthClaims, OAuthLoginOptions, OAuthProvider, keys,
};
use axum::{
    Router,
    body::Body,
    http::{Request, header},
    routing::get,
};
use tower::ServiceExt;

/// A store whose next conditional write fails once `fail` is set.
#[derive(Clone)]
struct FailsOnce {
    inner: MemorySessionStore,
    fail: Arc<AtomicBool>,
}

#[derive(Debug, thiserror::Error)]
#[error("the store did not answer")]
struct Unanswered;

impl SessionStore for FailsOnce {
    type Error = Unanswered;

    /// The store did not answer, which says nothing about a row.
    fn is_unreadable_row(_: &Self::Error) -> bool {
        false
    }

    async fn find_sessions_for_user(
        &self,
        user: &UserId,
        limit: usize,
    ) -> Result<Vec<(SessionKey, SessionData)>, Unanswered> {
        self.inner
            .find_sessions_for_user(user, limit)
            .await
            .map_err(|_| Unanswered)
    }

    async fn load(&self, key: &SessionKey) -> Result<Option<SessionData>, Unanswered> {
        self.inner.load(key).await.map_err(|_| Unanswered)
    }

    async fn save(
        &self,
        key: &SessionKey,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<(), Unanswered> {
        self.inner
            .save(key, data, ttl)
            .await
            .map_err(|_| Unanswered)
    }

    async fn delete(&self, key: &SessionKey) -> Result<(), Unanswered> {
        self.inner.delete(key).await.map_err(|_| Unanswered)
    }

    async fn cycle(
        &self,
        old: &SessionKey,
        new: &SessionKey,
        data: &SessionData,
        ttl: Duration,
        require_old: bool,
    ) -> Result<CycleOutcome, Unanswered> {
        self.inner
            .cycle(old, new, data, ttl, require_old)
            .await
            .map_err(|_| Unanswered)
    }

    async fn update(
        &self,
        key: &SessionKey,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<bool, Unanswered> {
        self.inner
            .update(key, data, ttl)
            .await
            .map_err(|_| Unanswered)
    }

    async fn update_if_revision(
        &self,
        key: &SessionKey,
        expected_revision: u64,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<ConditionalUpdate, Unanswered> {
        if self.fail.swap(false, Ordering::SeqCst) {
            return Err(Unanswered);
        }
        self.inner
            .update_if_revision(key, expected_revision, data, ttl)
            .await
            .map_err(|_| Unanswered)
    }

    async fn prune_expired(&self) -> Result<u64, Unanswered> {
        self.inner.prune_expired().await.map_err(|_| Unanswered)
    }
}

/// Send `path` with the cookie of `jar`, keep the one answered, and return
/// the body.
async fn send(app: &Router, path: &str, jar: &mut Option<String>) -> String {
    let mut request = Request::get(path);
    if let Some(cookie) = jar.as_deref() {
        request = request.header(header::COOKIE, cookie);
    }
    let answer = app
        .clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    if let Some(set) = answer.headers().get(header::SET_COOKIE) {
        *jar = set.to_str().unwrap().split(';').next().map(str::to_owned);
    }
    let body = axum::body::to_bytes(answer.into_body(), 1 << 16)
        .await
        .unwrap();
    String::from_utf8(body.to_vec()).unwrap()
}

/// What happens to the session while its login completes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Meanwhile {
    Nothing,
    /// The first conditional write of the store fails.
    WriteFails,
    /// The session was stored with more custom data than it may hold now.
    TooMuchData,
}

/// Why a completion is to be refused, if it is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Refusal {
    None,
    /// The provider sent a logout after the callback.
    LoggedOut,
    /// The login was begun in another tenant than the user's.
    OtherTenant,
}

/// The answer of a completion with `meanwhile` that `refusal` applies to.
async fn completion(meanwhile: Meanwhile, refusal: Refusal) -> String {
    let clock = common::test_clock();
    let registry = MemorySessionRegistry::new().with_clock(Arc::new(clock.clone()));
    let provider = MockOAuthProvider::new("idp")
        .with_clock(Arc::new(clock.clone()))
        .with_user("idp-alice", "alice@example.org", vec![], vec![]);
    let issuer = provider.issuer().expect("an issuer").to_string();
    let service = AuthnService::builder(
        MockIdentityStore::new()
            .with_clock(clock.clone())
            .with_tenant(common::test_tenant())
            .with_user(common::test_user("u1", "alice")),
        MockFactorStore::new(),
    )
    .with_clock(clock.clone())
    .with_registry(registry.clone())
    .with_oauth_provider(provider)
    .build();
    let sids = service.sid_map();
    let authn =
        Arc::new(service.with_audit_context(RequestAudit::for_test(AuditContext::default())));
    let store = FailsOnce {
        inner: MemorySessionStore::new().with_clock(Arc::new(clock.clone())),
        fail: Arc::default(),
    };
    let held: Arc<Mutex<Option<OAuthClaims>>> = Arc::default();

    let begin = {
        let authn = authn.clone();
        move |session: AuthSession| async move {
            let options = OAuthLoginOptions::default();
            match refusal {
                Refusal::OtherTenant => {
                    let other = common::tid("other");
                    authn
                        .begin_oauth_login_in_tenant("idp", &options, &other, &session)
                        .await
                }
                _ => authn.begin_oauth_login("idp", &options, &session).await,
            }
            .expect("begin");
            "begun"
        }
    };
    let callback = {
        let (authn, held) = (authn.clone(), held.clone());
        move |session: AuthSession| async move {
            let state = session.get_custom(keys::CSRF_STATE).await.expect("state");
            let claims = authn
                .finish_oauth_login(
                    OAuthCallbackRoute::global("idp"),
                    "code",
                    state.as_str().unwrap(),
                    None,
                    &session,
                )
                .await
                .expect("finish");
            *held.lock().unwrap() = Some(claims);
            "finished"
        }
    };
    let complete = {
        let held = held.clone();
        move |session: AuthSession| async move {
            let claims = held.lock().unwrap().clone().expect("claims");
            let user = common::test_user("u1", "alice");
            let draft = session.get_custom("draft").await;
            assert_eq!(draft.is_some(), meanwhile == Meanwhile::TooMuchData);
            let done = authn.complete_oauth_login(&user, &claims, &session).await;
            format!("{} {}", done.is_ok(), session.is_authenticated().await)
        }
    };
    let sessions = || {
        Sessions::new(
            store.clone(),
            axess_core::testing::test_signing_key(46),
            registry.clone().handle(),
            UnrecordedSessionEnds::insecure(),
        )
        .with_clock(clock.clone())
        .with_secure(false)
    };
    let app = common::serve_session_only(
        Router::new()
            .route("/begin", get(begin))
            .route("/callback", get(callback))
            .route("/complete", get(complete)),
        sessions(),
    );
    let draft = |session: AuthSession| async move {
        let draft = "x".repeat(70 * 1024);
        match session.set_custom("draft", draft.into()).await {
            true => "kept",
            false => "refused",
        }
    };
    let higher = common::serve_session_only(
        Router::new().route("/draft", get(draft)),
        sessions().with_max_custom_bytes(100 * 1024),
    );

    let mut jar = None;
    assert_eq!(send(&app, "/begin", &mut jar).await, "begun");
    assert_eq!(send(&app, "/callback", &mut jar).await, "finished");
    if meanwhile == Meanwhile::TooMuchData {
        assert_eq!(send(&higher, "/draft", &mut jar).await, "kept");
    }
    clock.advance_secs(1);
    if refusal == Refusal::LoggedOut {
        SidStore::note_logout(&sids, &issuer, None, Some("idp-alice"), None, clock.now())
            .await
            .expect("noted");
        clock.advance_secs(1);
    }
    store
        .fail
        .store(meanwhile == Meanwhile::WriteFails, Ordering::SeqCst);
    send(&app, "/complete", &mut jar).await
}

#[tokio::test]
async fn a_completion_with_nothing_in_its_way_stands() {
    assert_eq!(
        completion(Meanwhile::Nothing, Refusal::None).await,
        "true true"
    );
}

#[tokio::test]
async fn a_logout_since_the_callback_refuses_the_completion() {
    assert_eq!(
        completion(Meanwhile::Nothing, Refusal::LoggedOut).await,
        "false false"
    );
}

/// The control of the refusals under `TooMuchData`: the data alone refuses
/// nothing.
#[tokio::test]
async fn oversized_custom_data_alone_refuses_nothing() {
    let answer = completion(Meanwhile::TooMuchData, Refusal::None).await;
    assert_eq!(answer, "true true");
}

#[tokio::test]
async fn a_failed_write_never_skips_the_check_for_a_logout() {
    assert_eq!(
        completion(Meanwhile::WriteFails, Refusal::LoggedOut).await,
        "false false"
    );
}

#[tokio::test]
async fn oversized_custom_data_never_skips_the_check_for_a_logout() {
    let answer = completion(Meanwhile::TooMuchData, Refusal::LoggedOut).await;
    assert_eq!(answer, "false false");
}

#[tokio::test]
async fn a_user_of_another_tenant_is_refused() {
    let answer = completion(Meanwhile::Nothing, Refusal::OtherTenant).await;
    assert_eq!(answer, "false false");
}

#[tokio::test]
async fn oversized_custom_data_never_skips_the_check_of_the_tenant() {
    let answer = completion(Meanwhile::TooMuchData, Refusal::OtherTenant).await;
    assert_eq!(answer, "false false");
}
