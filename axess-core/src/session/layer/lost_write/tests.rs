use super::*;
use crate::testing::RecordingMetrics;
use axess_testing::mock_tracing::TracingCapture;
use std::sync::Arc;
use tracing::Level;

/// Metric sinks, and the recorder of what the session's were told.
fn recording() -> (MetricSinks, Arc<RecordingMetrics>) {
    let recorder = Arc::new(RecordingMetrics::default());
    let sinks = MetricSinks::noop().with_session(recorder.clone());
    (sinks, recorder)
}

/// A store that cannot answer is an outage: a warning, and no fault counted.
#[test]
fn an_outage_is_a_warning() {
    let capture = TracingCapture::install();
    let (metrics, recorder) = recording();
    let outage = std::io::Error::other("connection refused");
    note_lost_write(Some(&metrics), &outage, "the save failed");
    assert!(capture.contains_at_level(Level::WARN, "the save failed"));
    assert!(capture.contains_at_level(Level::WARN, "connection refused"));
    assert!(!capture.contains_at_level(Level::ERROR, ""));
    assert_eq!(recorder.count("session_row_too_large"), 0);
}

/// The refusals of the shipped stores, through the session layer.
#[cfg(any(
    feature = "sqlite",
    feature = "sqlite-unbundled",
    feature = "postgres",
    feature = "mysql",
    feature = "valkey"
))]
mod refusals {
    use super::*;
    use crate::MemorySessionStore;
    use crate::session::data::SessionData;
    use crate::session::id::SessionKey;
    use crate::session::storage::session_codec::SqlStoreError;
    use crate::session::store::{ConditionalUpdate, CycleOutcome, SessionStore};
    use crate::session::{AuthSession, Sessions, SigningKey, UnrecordedSessionEnds};
    use crate::testing::fixtures::serve_session_only;
    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use axum::routing::get;
    use serde_json::json;
    use std::time::Duration;
    use tower::ServiceExt as _;

    const SIZE: usize = 30_001;
    const MAX: usize = 30_000;

    const REFUSED: SqlStoreError = SqlStoreError::PayloadTooLarge {
        size: SIZE,
        max: MAX,
    };

    /// The error of a store wrapped around another.
    #[derive(Debug, thiserror::Error)]
    #[error("the inner store failed")]
    struct Carries(#[source] Box<dyn Error + Send + Sync>);

    /// The sizes are found in the store's error and in one that carries it.
    #[test]
    fn a_refusal_for_size_is_found_behind_the_error_that_carries_it() {
        assert_eq!(row_too_large(&REFUSED), Some((SIZE, MAX)));
        let carried = Carries(Box::new(Carries(Box::new(REFUSED))));
        assert_eq!(row_too_large(&carried), Some((SIZE, MAX)));
        assert_eq!(row_too_large(&SqlStoreError::Unsupported("save")), None);
    }

    /// The Valkey store has a refusal of its own beside its codec's.
    #[cfg(feature = "valkey")]
    #[test]
    fn a_refusal_of_the_valkey_store_is_found() {
        use crate::session::storage::valkey::ValkeyStoreError;
        let own = ValkeyStoreError::PayloadTooLarge {
            size: SIZE,
            max: MAX,
        };
        assert_eq!(row_too_large(&own), Some((SIZE, MAX)));
        let codec = ValkeyStoreError::from(REFUSED);
        assert_eq!(row_too_large(&codec), Some((SIZE, MAX)));
    }

    /// A store that states no largest row and refuses one all the same:
    /// every session that holds [`HEAVY`].
    #[derive(Clone, Default)]
    struct RefusesHeavy(MemorySessionStore);

    const HEAVY: &str = "heavy";

    fn admit(data: &SessionData) -> Result<(), SqlStoreError> {
        match data.custom.get(HEAVY) {
            Some(_) => Err(REFUSED),
            None => Ok(()),
        }
    }

    /// The error type of a memory store, which has none.
    fn never(never: std::convert::Infallible) -> SqlStoreError {
        match never {}
    }

    impl SessionStore for RefusesHeavy {
        type Error = SqlStoreError;
        fn is_unreadable_row(_: &SqlStoreError) -> bool {
            false
        }
        async fn find_sessions_for_user(
            &self,
            user: &crate::authn::ids::UserId,
            limit: usize,
        ) -> Result<Vec<(SessionKey, SessionData)>, Self::Error> {
            let found = self.0.find_sessions_for_user(user, limit).await;
            found.map_err(never)
        }
        async fn load(&self, key: &SessionKey) -> Result<Option<SessionData>, Self::Error> {
            self.0.load(key).await.map_err(never)
        }
        async fn save(
            &self,
            key: &SessionKey,
            data: &SessionData,
            ttl: Duration,
        ) -> Result<(), Self::Error> {
            admit(data)?;
            self.0.save(key, data, ttl).await.map_err(never)
        }
        async fn delete(&self, key: &SessionKey) -> Result<(), Self::Error> {
            self.0.delete(key).await.map_err(never)
        }
        async fn update(
            &self,
            key: &SessionKey,
            data: &SessionData,
            ttl: Duration,
        ) -> Result<bool, Self::Error> {
            admit(data)?;
            self.0.update(key, data, ttl).await.map_err(never)
        }
        async fn update_if_revision(
            &self,
            key: &SessionKey,
            expected: u64,
            data: &SessionData,
            ttl: Duration,
        ) -> Result<ConditionalUpdate, Self::Error> {
            admit(data)?;
            let updated = self.0.update_if_revision(key, expected, data, ttl).await;
            updated.map_err(never)
        }
        async fn cycle(
            &self,
            old: &SessionKey,
            new: &SessionKey,
            data: &SessionData,
            ttl: Duration,
            require_old: bool,
        ) -> Result<CycleOutcome, Self::Error> {
            admit(data)?;
            let cycled = self.0.cycle(old, new, data, ttl, require_old).await;
            cycled.map_err(never)
        }
        async fn prune_expired(&self) -> Result<u64, Self::Error> {
            self.0.prune_expired().await.map_err(never)
        }
    }

    /// Which write of the session the store refuses.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Write {
        /// The first save of a session.
        Save,
        /// The update of a stored one.
        Update,
        /// The rotation of a stored one.
        Rotation,
        /// The write a one-shot read makes while the handler runs.
        Take,
    }

    async fn heavy(session: AuthSession, write: Write, required: bool) -> String {
        assert!(session.set_custom(HEAVY, json!(true)).await);
        if required {
            session.must_persist().await;
        }
        match write {
            Write::Rotation => session.regenerate().await,
            Write::Take => {
                assert_eq!(session.take_custom("ticket").await, None);
                // What the finish then writes is taken.
                assert!(session.remove_custom(HEAVY).await);
            }
            Write::Save | Write::Update => {}
        }
        String::new()
    }

    /// The answer to a request whose session `write` cannot store.
    async fn answer(write: Write, required: bool, metrics: MetricSinks) -> StatusCode {
        let sessions = Sessions::without_registry_insecure(
            RefusesHeavy::default(),
            SigningKey::try_from(crate::testing::test_key(13)).expect("a test key"),
            UnrecordedSessionEnds::insecure(),
        )
        .with_metrics(metrics);
        let app = serve_session_only(
            Router::new()
                .route(
                    "/begin",
                    get(|session: AuthSession| async move {
                        session.set_custom("ticket", json!(1)).await.to_string()
                    }),
                )
                .route(
                    "/heavy",
                    get(move |session: AuthSession| heavy(session, write, required)),
                ),
            sessions,
        );
        let mut request = Request::get("/heavy");
        if write != Write::Save {
            let begin = Request::get("/begin").body(Body::empty()).unwrap();
            let begun = app.clone().oneshot(begin).await.unwrap();
            let cookie = begun.headers()[header::SET_COOKIE].to_str().unwrap();
            let cookie = cookie.split(';').next().unwrap();
            request = request.header(header::COOKIE, cookie);
        }
        let response = app.oneshot(request.body(Body::empty()).unwrap()).await;
        response.unwrap().status()
    }

    /// Every write the store refuses for its size is logged as an error with
    /// both sizes and counted once; a handler that required its session to
    /// be stored answers 500, and one that did not its own answer.
    #[tokio::test]
    async fn a_row_refused_for_its_size_is_a_fault() {
        for write in [Write::Save, Write::Update, Write::Rotation, Write::Take] {
            for required in [true, false] {
                let capture = TracingCapture::install();
                let (metrics, recorder) = recording();
                let status = answer(write, required, metrics).await;
                let of = format!("{write:?}, required {required}");
                let lost = required && write != Write::Take;
                assert_eq!(status == StatusCode::INTERNAL_SERVER_ERROR, lost, "{of}");
                assert_eq!(recorder.count("session_row_too_large"), 1, "{of}");
                let fault = capture.events().into_iter().find(|event| {
                    event.level == Level::ERROR && event.message.contains("refused a session")
                });
                let fault = fault.expect("the fault is logged").message;
                assert!(
                    fault.contains(&format!("size={SIZE}"))
                        && fault.contains(&format!("max={MAX}")),
                    "{of}: {fault}"
                );
                assert!(
                    !capture.contains_at_level(Level::WARN, "failed"),
                    "{of}: no line that reads as an outage: {:?}",
                    capture.events()
                );
            }
        }
    }
}
