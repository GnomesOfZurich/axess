//! A login whose session store fails once, as the login is claimed at its end:
//! the request leaves the session as it was, and the browser that sends the
//! step again is signed in. And the one session a sign-out does not reach: that
//! of a login another request finished since the sign-out read the session.

#![cfg(all(feature = "testing", feature = "memory"))]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axess_core::authn::factor::{FactorCredential, ZeroizedString};
use axess_core::authn::ids::UserId;
use axess_core::authn::service::{AuthnService, FactorOutcome};
use axess_core::authn::{AuditContext, AuthnError, RequestAudit};
use axess_core::blocking::KdfExecutor;
use axess_core::session::extractor::AuthSession;
use axess_core::session::store::{
    ConditionalUpdate, CycleOutcome, MemorySessionRegistry, MemorySessionStore, SessionStore,
};
use axess_core::session::{SessionData, SessionId, SessionKey, Sessions, UnrecordedSessionEnds};
use axess_core::testing::MockClock;
use axess_core::testing::fixtures as common;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axum::{
    Router,
    body::Body,
    http::{Request, header},
    routing::get,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use tokio::sync::Notify;
use tower::ServiceExt;

/// How the store fails its next conditional write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fails {
    /// Nothing is written.
    Before,
    /// The row is written, and the answer is lost.
    After,
}

/// A store whose next conditional write fails as `next` says.
#[derive(Clone)]
struct FailsOnce {
    rows: MemorySessionStore,
    next: Arc<Mutex<Option<Fails>>>,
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
        let found = self.rows.find_sessions_for_user(user, limit).await;
        found.map_err(|_| Unanswered)
    }

    async fn load(&self, key: &SessionKey) -> Result<Option<SessionData>, Unanswered> {
        self.rows.load(key).await.map_err(|_| Unanswered)
    }

    async fn save(
        &self,
        key: &SessionKey,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<(), Unanswered> {
        let saved = self.rows.save(key, data, ttl).await;
        saved.map_err(|_| Unanswered)
    }

    async fn delete(&self, key: &SessionKey) -> Result<(), Unanswered> {
        self.rows.delete(key).await.map_err(|_| Unanswered)
    }

    async fn cycle(
        &self,
        old: &SessionKey,
        new: &SessionKey,
        data: &SessionData,
        ttl: Duration,
        require_old: bool,
    ) -> Result<CycleOutcome, Unanswered> {
        let cycled = self.rows.cycle(old, new, data, ttl, require_old).await;
        cycled.map_err(|_| Unanswered)
    }

    async fn update(
        &self,
        key: &SessionKey,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<bool, Unanswered> {
        let updated = self.rows.update(key, data, ttl).await;
        updated.map_err(|_| Unanswered)
    }

    async fn update_if_revision(
        &self,
        key: &SessionKey,
        expected_revision: u64,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<ConditionalUpdate, Unanswered> {
        let fails = self.next.lock().unwrap().take();
        if fails == Some(Fails::Before) {
            return Err(Unanswered);
        }
        let updated = self
            .rows
            .update_if_revision(key, expected_revision, data, ttl)
            .await;
        match fails {
            Some(_) => Err(Unanswered),
            None => updated.map_err(|_| Unanswered),
        }
    }

    async fn prune_expired(&self) -> Result<u64, Unanswered> {
        self.rows.prune_expired().await.map_err(|_| Unanswered)
    }
}

struct World {
    app: Router,
    store: FailsOnce,
    clock: MockClock,
    /// The request of `/sign-out` has read its session.
    read: Arc<Notify>,
    /// It may go on.
    go_on: Arc<Notify>,
}

impl World {
    fn new() -> Self {
        let clock = common::test_clock();
        let registry = MemorySessionRegistry::new().with_clock(Arc::new(clock.clone()));
        let service = AuthnService::builder(
            MockIdentityStore::new()
                .with_clock(clock.clone())
                .with_default_tenant(common::test_tenant())
                .with_user(common::test_user("u1", "alice")),
            MockFactorStore::new()
                .with_factor(common::user_scope(), common::password_config("Sample2+"))
                .with_method(&common::uid("u1"), common::password_method()),
        )
        .with_clock(clock.clone())
        .with_registry(registry.clone())
        .with_kdf_executor(Arc::new(KdfExecutor::inline()))
        .allow_plaintext_factor_secrets()
        .build();
        let service =
            Arc::new(service.with_audit_context(RequestAudit::for_test(AuditContext::default())));
        let begin = {
            let service = service.clone();
            move |session: AuthSession| async move {
                let begun = service.begin_login("alice", "default", &session).await;
                begun.map_or("refused", |_| "begun")
            }
        };
        let verify = {
            let service = service.clone();
            move |session: AuthSession| async move {
                let password = FactorCredential::Password(ZeroizedString::new("Sample2+"));
                match service.verify_factor(&password, &session).await {
                    Ok(FactorOutcome::Authenticated) => "signed in",
                    Err(AuthnError::ExternalService(_)) => "not answered",
                    Err(AuthnError::NoFlow) => "no flow",
                    _ => "something else",
                }
            }
        };
        let (read, go_on) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        let sign_out = {
            let (read, go_on) = (read.clone(), go_on.clone());
            move |session: AuthSession| async move {
                read.notify_one();
                go_on.notified().await;
                match service.logout(&session).await {
                    Ok(()) => "signed out",
                    Err(_) => "refused",
                }
            }
        };
        let who = |session: AuthSession| async move {
            match session.is_authenticated().await {
                true => "alice",
                false => "guest",
            }
        };
        let store = FailsOnce {
            rows: MemorySessionStore::new().with_clock(Arc::new(clock.clone())),
            next: Arc::default(),
        };
        let sessions = Sessions::new(
            store.clone(),
            axess_core::testing::test_signing_key(47),
            registry.handle(),
            UnrecordedSessionEnds::insecure(),
        )
        .with_clock(clock.clone())
        .with_secure(false);
        let app = common::serve_session_only(
            Router::new()
                .route("/begin", get(begin))
                .route("/verify", get(verify))
                .route("/sign-out", get(sign_out))
                .route("/who", get(who)),
            sessions,
        );
        Self {
            app,
            store,
            clock,
            read,
            go_on,
        }
    }

    /// Open `path` with `cookie`: the body, and the cookie the answer sets.
    async fn open(&self, path: &str, cookie: Option<&str>) -> (String, Option<String>) {
        let mut request = Request::get(path);
        if let Some(cookie) = cookie {
            request = request.header(header::COOKIE, cookie);
        }
        let request = request.body(Body::empty()).unwrap();
        let answer = self.app.clone().oneshot(request).await.unwrap();
        let set = answer
            .headers()
            .get(header::SET_COOKIE)
            .map(|set| set.to_str().unwrap().split(';').next().unwrap().to_owned());
        let body = axum::body::to_bytes(answer.into_body(), 1 << 16)
            .await
            .unwrap();
        (String::from_utf8(body.to_vec()).unwrap(), set)
    }

    /// The cookie of a browser that has named its user, and is asked for the
    /// password.
    async fn at_the_password(&self) -> String {
        let (begun, cookie) = self.open("/begin", None).await;
        assert_eq!(begun, "begun");
        cookie.expect("a session")
    }

    /// The stored row of `cookie`.
    async fn row(&self, cookie: &str) -> SessionData {
        let signed = cookie.split_once('=').expect("a cookie").1;
        let id = URL_SAFE_NO_PAD.decode(signed.split('.').next().unwrap());
        let id = SessionId::from_bytes(id.unwrap().try_into().expect("16 bytes"));
        let row = self.store.rows.load(&SessionKey::of(&id)).await.unwrap();
        row.expect("the row stands")
    }
}

/// The claim is not written: the login answers an outage, sets no cookie and
/// leaves the row as it was, and the same password signs in at once.
#[tokio::test]
async fn a_password_whose_claim_was_not_written_can_be_sent_again() {
    let world = World::new();
    let cookie = world.at_the_password().await;
    let before = world.row(&cookie).await;
    *world.store.next.lock().unwrap() = Some(Fails::Before);

    let (answer, set) = world.open("/verify", Some(&cookie)).await;
    assert_eq!((answer.as_str(), set), ("not answered", None));
    let after = world.row(&cookie).await;
    assert_eq!(after.revision, before.revision);
    assert_eq!(
        serde_json::to_value(&after).unwrap(),
        serde_json::to_value(&before).unwrap()
    );

    let (answer, set) = world.open("/verify", Some(&cookie)).await;
    assert_eq!(answer, "signed in");
    let (who, _) = world.open("/who", set.as_deref()).await;
    assert_eq!(who, "alice");
}

/// The claim is written and the answer lost: nobody finishes the login until
/// the claim has lapsed, and then the same password signs in.
#[tokio::test]
async fn a_password_whose_claim_lost_its_answer_can_be_sent_again_half_a_minute_later() {
    let world = World::new();
    let cookie = world.at_the_password().await;
    *world.store.next.lock().unwrap() = Some(Fails::After);

    for (seconds, answers) in [(0, "not answered"), (29, "no flow"), (1, "signed in")] {
        world.clock.advance_secs(seconds);
        let (answer, set) = world.open("/verify", Some(&cookie)).await;
        assert_eq!(answer, answers);
        assert_eq!(set.is_some(), answers == "signed in", "{answers}");
    }
}

/// A sign-out that read the session in the middle of a login, which another
/// request then finished, knows no entry of the session that login made: it
/// stays signed in.
#[tokio::test]
async fn a_sign_out_does_not_reach_a_login_finished_since_it_read_the_session() {
    let world = World::new();
    let cookie = world.at_the_password().await;
    let sign_in = async {
        world.read.notified().await;
        let signed_in = world.open("/verify", Some(&cookie)).await;
        world.go_on.notify_one();
        signed_in
    };
    let ((out, _), (answer, set)) = tokio::join!(world.open("/sign-out", Some(&cookie)), sign_in);

    assert_eq!((out.as_str(), answer.as_str()), ("signed out", "signed in"));
    let (who, _) = world.open("/who", set.as_deref()).await;
    assert_eq!(who, "alice");
}
