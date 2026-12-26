//! A step-up whose stamp is gone from the session's row while no request
//! finishes it: the store took the stamp out and its answer never arrived. The
//! step is refused, and is not left open for good.

#![cfg(all(feature = "testing", feature = "memory"))]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axess_core::authn::factor::{FactorCredential, FactorKind, ZeroizedString};
use axess_core::authn::ids::UserId;
use axess_core::authn::service::{AuthnService, FactorOutcome, RequestAuthnService};
use axess_core::authn::{AuditContext, RequestAudit};
use axess_core::blocking::KdfExecutor;
use axess_core::session::extractor::AuthSession;
use axess_core::session::store::{
    ConditionalUpdate, CycleOutcome, MemorySessionRegistry, MemorySessionStore, SessionStore,
};
use axess_core::session::{SessionData, SessionKey, Sessions, UnrecordedSessionEnds};
use axess_core::testing::fixtures as common;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axum::{
    Router,
    body::Body,
    http::{Request, header},
    routing::get,
};
use tower::ServiceExt;

#[derive(Debug, thiserror::Error)]
#[error("the store did not answer")]
struct Unanswered;

/// A memory store that makes one conditional write and loses its answer.
#[derive(Clone)]
struct LosesAnAnswer {
    inner: MemorySessionStore,
    next: Arc<AtomicBool>,
}

impl SessionStore for LosesAnAnswer {
    type Error = Unanswered;

    fn is_unreadable_row(_: &Self::Error) -> bool {
        // The store did not answer, which says nothing about a row.
        false
    }

    async fn find_sessions_for_user(
        &self,
        user: &UserId,
        limit: usize,
    ) -> Result<Vec<(SessionKey, SessionData)>, Unanswered> {
        let found = self.inner.find_sessions_for_user(user, limit).await;
        found.map_err(|_| Unanswered)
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
        let saved = self.inner.save(key, data, ttl).await;
        saved.map_err(|_| Unanswered)
    }

    async fn delete(&self, key: &SessionKey) -> Result<(), Unanswered> {
        self.inner.delete(key).await.map_err(|_| Unanswered)
    }

    async fn update(
        &self,
        key: &SessionKey,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<bool, Unanswered> {
        let updated = self.inner.update(key, data, ttl).await;
        updated.map_err(|_| Unanswered)
    }

    async fn update_if_revision(
        &self,
        key: &SessionKey,
        expected_revision: u64,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<ConditionalUpdate, Unanswered> {
        let updated = self
            .inner
            .update_if_revision(key, expected_revision, data, ttl)
            .await;
        if self.next.swap(false, Ordering::SeqCst) {
            return Err(Unanswered);
        }
        updated.map_err(|_| Unanswered)
    }

    async fn cycle(
        &self,
        old: &SessionKey,
        new: &SessionKey,
        data: &SessionData,
        ttl: Duration,
        require_old: bool,
    ) -> Result<CycleOutcome, Unanswered> {
        let cycled = self.inner.cycle(old, new, data, ttl, require_old).await;
        cycled.map_err(|_| Unanswered)
    }

    async fn prune_expired(&self) -> Result<u64, Unanswered> {
        self.inner.prune_expired().await.map_err(|_| Unanswered)
    }
}

type Service = Arc<RequestAuthnService<MockIdentityStore, MockFactorStore>>;

/// Open `path` as a browser that keeps the cookie it is given in `jar`.
async fn open(app: &Router, jar: &mut Option<String>, path: &str) -> String {
    let mut request = Request::get(path);
    if let Some(cookie) = jar.as_ref() {
        request = request.header(header::COOKIE, cookie);
    }
    let request = request.body(Body::empty()).unwrap();
    let answer = app.clone().oneshot(request).await.unwrap();
    if let Some(set) = answer.headers().get(header::SET_COOKIE) {
        let pair = set.to_str().unwrap().split(';').next().unwrap();
        *jar = Some(pair.to_owned());
    }
    let body = axum::body::to_bytes(answer.into_body(), 1 << 16).await;
    String::from_utf8(body.unwrap().to_vec()).unwrap()
}

#[tokio::test]
async fn a_step_up_whose_stamp_was_lost_does_not_stay_open_past_its_time() {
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
    let service: Service =
        Arc::new(service.with_audit_context(RequestAudit::for_test(AuditContext::default())));
    let begin = {
        let service = service.clone();
        move |session: AuthSession| async move {
            let begun = service.begin_login("alice", "default", &session).await;
            begun.map_or("refused", |_| "begun")
        }
    };
    let step_up = {
        let service = service.clone();
        move |session: AuthSession| async move {
            let factors = vec![FactorKind::Password];
            let begun = service.begin_step_up(&session, factors).await;
            begun.map_or("refused", |_| "begun")
        }
    };
    let verify = move |session: AuthSession| async move {
        let password = FactorCredential::Password(ZeroizedString::new("Sample2+"));
        match service.verify_factor(&password, &session).await {
            Ok(FactorOutcome::Authenticated) => "signed in",
            _ => "refused",
        }
    };
    let state = |session: AuthSession| async move {
        if session.step_up_pending().await {
            "step-up open"
        } else if session.is_authenticated().await {
            "signed in"
        } else {
            "guest"
        }
    };
    let next = Arc::new(AtomicBool::new(false));
    let store = LosesAnAnswer {
        inner: MemorySessionStore::new().with_clock(Arc::new(clock.clone())),
        next: next.clone(),
    };
    let app = common::serve_session_only(
        Router::new()
            .route("/begin", get(begin))
            .route("/verify", get(verify))
            .route("/step-up", get(step_up))
            .route("/state", get(state)),
        Sessions::new(
            store,
            axess_core::testing::test_signing_key(52),
            registry.handle(),
            UnrecordedSessionEnds::insecure(),
        )
        .with_clock(clock.clone())
        .with_secure(false),
    );
    let mut jar = None;
    assert_eq!(open(&app, &mut jar, "/begin").await, "begun");
    assert_eq!(open(&app, &mut jar, "/verify").await, "signed in");
    assert_eq!(open(&app, &mut jar, "/step-up").await, "begun");

    next.store(true, Ordering::SeqCst);
    assert_eq!(open(&app, &mut jar, "/verify").await, "refused");
    assert!(
        !next.load(Ordering::SeqCst),
        "the write that takes the stamp"
    );

    // Past the ten minutes a login or step-up may take, the next try ends it.
    clock.advance_secs(11 * 60);
    assert_eq!(open(&app, &mut jar, "/verify").await, "refused");
    assert_ne!(open(&app, &mut jar, "/state").await, "step-up open");
}
