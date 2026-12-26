//! The session service around inner services a router never builds: one
//! that fails, one that is not ready, and a request future dropped off
//! every runtime context.

use super::*;
use crate::session::extractor::AuthSession;
use crate::session::store::MemorySessionStore;
use axess_testing::readiness::{NotReady, Unready, poll_ready_once};
use std::sync::Mutex;
use std::time::Duration;

/// The session layer of the test sessions over `store`.
fn layer<St: SessionStore>(store: St) -> SessionsLayer<St> {
    crate::testing::test_sessions(store)
        .with_secure(false)
        .into_layer(crate::principal::PrincipalSteps::session_only())
        .expect("the test settings stand")
}

/// A handler that changes the session and then fails still has the change
/// stored by the time its error reaches the caller: the finalize is awaited,
/// not left to a task that may not have run yet.
#[tokio::test]
async fn a_failing_handler_has_its_session_stored_before_the_error_returns() {
    let store = MemorySessionStore::new();
    let seen: Arc<Mutex<Option<crate::session::id::SessionKey>>> = Arc::default();
    let failing = {
        let seen = seen.clone();
        tower::service_fn(move |req: Request<Body>| {
            let seen = seen.clone();
            async move {
                let (parts, _) = req.into_parts();
                let session =
                    AuthSession::from_carrier(&parts).expect("the session layer is outside");
                assert!(session.set_custom("flag", serde_json::json!(true)).await);
                *seen.lock().unwrap() = Some(session.peek_session_key().await);
                Err::<Response<Body>, std::io::Error>(std::io::Error::other("handler failed"))
            }
        })
    };
    let request = Request::get("/").body(Body::empty()).unwrap();
    let answer = tower::ServiceExt::oneshot(layer(store.clone()).layer(failing), request).await;
    assert!(answer.is_err(), "the handler's error is passed on");

    let key = seen.lock().unwrap().expect("the handler ran");
    let row = store
        .load(&key)
        .await
        .unwrap()
        .expect("the session was stored");
    assert_eq!(
        row.custom.get("flag"),
        Some(&serde_json::json!(true)),
        "the session change was stored before the error returned"
    );
}

/// The session service passes its inner service's readiness on: pending
/// while the inner service is pending, and its error when it fails.
#[test]
fn the_session_service_passes_readiness_through() {
    let layer = layer(MemorySessionStore::new());

    let inner = Unready::<Response<Body>>::pending();
    let mut service = layer.layer(inner.clone());
    assert!(poll_ready_once::<_, Request<Body>>(&mut service).is_pending());
    assert_eq!(inner.polls(), 1, "the inner service was asked");

    let inner = Unready::<Response<Body>>::failing();
    let mut service = layer.layer(inner.clone());
    assert_eq!(
        poll_ready_once::<_, Request<Body>>(&mut service),
        Poll::Ready(Err(NotReady::Failed)),
    );
    assert_eq!(inner.polls(), 1, "the inner service was asked");
}

/// A request future that a server drops on a thread outside every runtime,
/// while the runtime the sessions were built in still runs, has its
/// session finished there: what its handler wrote is stored.
#[test]
fn a_request_dropped_off_every_runtime_context_is_finished_on_the_sessions_runtime() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let store = MemorySessionStore::new();
    // Built inside the runtime, as an application builds its stack.
    let layer = runtime.block_on(async { layer(store.clone()) });

    let seen: Arc<Mutex<Option<crate::session::id::SessionKey>>> = Arc::default();
    let reached = Arc::new(tokio::sync::Notify::new());
    let stalled = {
        let (seen, reached) = (seen.clone(), reached.clone());
        tower::service_fn(move |req: Request<Body>| {
            let (seen, reached) = (seen.clone(), reached.clone());
            async move {
                let (parts, _) = req.into_parts();
                let session =
                    AuthSession::from_carrier(&parts).expect("the session layer is outside");
                assert!(session.set_custom("flag", serde_json::json!(true)).await);
                *seen.lock().unwrap() = Some(session.peek_session_key().await);
                reached.notify_one();
                std::future::pending::<Result<Response<Body>, std::convert::Infallible>>().await
            }
        })
    };
    let mut service = layer.layer(stalled);
    let mut request = service.call(Request::get("/").body(Body::empty()).unwrap());
    runtime.block_on(async {
        tokio::select! {
            _ = &mut request => unreachable!("the handler never answers"),
            () = reached.notified() => {}
        }
    });

    // The server drops the future on a thread of its own, outside every
    // runtime context.
    std::thread::spawn(move || drop(request)).join().unwrap();

    let key = seen.lock().unwrap().expect("the handler ran");
    // Another thread finishes it, so the wait is bounded by time: a number
    // of tries can run out before a busy machine runs that thread at all.
    let stored = runtime.block_on(async {
        let written = async {
            loop {
                if let Some(row) = store.load(&key).await.unwrap() {
                    break row;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(60), written).await
    });
    let row = stored.expect("the dropped request's session was finished");
    assert_eq!(row.custom.get("flag"), Some(&serde_json::json!(true)));
}

/// A memory store whose every write panics.
#[derive(Clone)]
struct PanickingStore(MemorySessionStore);

impl PanickingStore {
    fn write<T>() -> T {
        panic!("the session store panicked inside a write")
    }
}

impl SessionStore for PanickingStore {
    type Error = std::convert::Infallible;

    fn is_unreadable_row(_: &Self::Error) -> bool {
        false
    }

    async fn load(
        &self,
        key: &crate::session::id::SessionKey,
    ) -> Result<Option<crate::session::data::SessionData>, Self::Error> {
        self.0.load(key).await
    }
    async fn save(
        &self,
        _: &crate::session::id::SessionKey,
        _: &crate::session::data::SessionData,
        _: std::time::Duration,
    ) -> Result<(), Self::Error> {
        Self::write()
    }
    async fn delete(&self, _: &crate::session::id::SessionKey) -> Result<(), Self::Error> {
        Self::write()
    }
    async fn update(
        &self,
        _: &crate::session::id::SessionKey,
        _: &crate::session::data::SessionData,
        _: std::time::Duration,
    ) -> Result<bool, Self::Error> {
        Self::write()
    }
    async fn update_if_revision(
        &self,
        _: &crate::session::id::SessionKey,
        _: u64,
        _: &crate::session::data::SessionData,
        _: std::time::Duration,
    ) -> Result<crate::session::store::ConditionalUpdate, Self::Error> {
        Self::write()
    }
    async fn cycle(
        &self,
        _: &crate::session::id::SessionKey,
        _: &crate::session::id::SessionKey,
        _: &crate::session::data::SessionData,
        _: std::time::Duration,
        _: bool,
    ) -> Result<crate::session::store::CycleOutcome, Self::Error> {
        Self::write()
    }
    async fn prune_expired(&self) -> Result<u64, Self::Error> {
        Ok(0)
    }
    async fn find_sessions_for_user(
        &self,
        user: &crate::authn::ids::UserId,
        limit: usize,
    ) -> Result<
        Vec<(
            crate::session::id::SessionKey,
            crate::session::data::SessionData,
        )>,
        Self::Error,
    > {
        self.0.find_sessions_for_user(user, limit).await
    }
}

/// A panic inside the spawned finish of a request is not raised again in
/// the request: the handler's response goes out, the panic is logged at
/// error with its text, and, as nothing is known to be stored, no session
/// cookie is set.
#[tokio::test]
async fn a_panic_in_the_spawned_finish_is_logged_and_sets_no_cookie() {
    let capture = axess_testing::mock_tracing::TracingCapture::install();
    let changing = tower::service_fn(|req: Request<Body>| async move {
        let (parts, _) = req.into_parts();
        let session = AuthSession::from_carrier(&parts).expect("the session layer is outside");
        assert!(session.set_custom("flag", serde_json::json!(true)).await);
        Ok::<_, std::convert::Infallible>(Response::new(Body::empty()))
    });
    let store = PanickingStore(MemorySessionStore::new());

    let request = Request::get("/").body(Body::empty()).unwrap();
    let response = tower::ServiceExt::oneshot(layer(store).layer(changing), request)
        .await
        .expect("the handler answered");

    assert_eq!(response.status(), axum::http::StatusCode::OK);
    assert!(
        response
            .headers()
            .get(axum::http::header::SET_COOKIE)
            .is_none(),
        "nothing settled, so no cookie"
    );
    assert!(
        capture.contains_at_level(
            tracing::Level::ERROR,
            "the session store panicked inside a write"
        ),
        "the panic is logged at error with its text: {:?}",
        capture.events()
    );
}

/// A handler that required its session to be stored answers 500 when the
/// spawned finish panicked, as when the store refused the write: the panic
/// stored nothing.
#[tokio::test]
async fn a_panic_in_the_spawned_finish_of_a_required_write_answers_500() {
    let requiring = tower::service_fn(|req: Request<Body>| async move {
        let (parts, _) = req.into_parts();
        let session = AuthSession::from_carrier(&parts).expect("the session layer is outside");
        assert!(session.set_custom("flag", serde_json::json!(true)).await);
        session.must_persist().await;
        Ok::<_, std::convert::Infallible>(Response::new(Body::empty()))
    });
    let store = PanickingStore(MemorySessionStore::new());

    let request = Request::get("/").body(Body::empty()).unwrap();
    let response = tower::ServiceExt::oneshot(layer(store).layer(requiring), request)
        .await
        .expect("the layer answered");

    assert_eq!(
        response.status(),
        axum::http::StatusCode::INTERNAL_SERVER_ERROR
    );
    assert!(
        response
            .headers()
            .get(axum::http::header::SET_COOKIE)
            .is_none(),
        "nothing settled, so no cookie"
    );
}
