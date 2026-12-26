//! A check that could not be made, through `AuthzSession` and the entity
//! cache: it passes nothing, reads as no denial, is recorded as undecided,
//! and leaves nothing behind that a later check would meet.

use std::collections::VecDeque;
use std::error::Error;
use std::sync::{Arc, Mutex};

use axess_testing::mock_tracing::TracingCapture;
use axum::http::{StatusCode, header};
use cedar_policy::{Entities, Schema};

use super::*;
use crate::authz::cache::EntityCache;
use crate::authz::{
    AuthzDecision, AuthzEntityProvider, AuthzError, AuthzStore, NoContext, RequestEntityProvider,
};
use crate::session::layer::{SessionHandle, SessionInner};
use crate::session::{AuthSession, ReadOnlySession};
use crate::testing::mock_policy::MockPolicyEvaluator;

/// Gives the errors of its script in turn, and then the empty set, which is
/// all the mock evaluator needs.
struct Scripted(Mutex<VecDeque<ProviderError>>);

impl Scripted {
    fn new(errors: impl IntoIterator<Item = ProviderError>) -> Self {
        Self(Mutex::new(errors.into_iter().collect()))
    }

    fn answer(&self) -> Result<Entities, ProviderError> {
        match self.0.lock().unwrap().pop_front() {
            Some(error) => Err(error),
            None => Ok(Entities::empty()),
        }
    }
}

impl AuthzEntityProvider for Scripted {
    type ResourceId = String;

    async fn entities_for(
        &self,
        _: &EntityUid,
        _: &String,
        _: &EntityUid,
    ) -> Result<Entities, ProviderError> {
        self.answer()
    }

    async fn entities_for_tenant(
        &self,
        _: &EntityUid,
        _: Option<&str>,
        _: &String,
        _: &EntityUid,
    ) -> Result<Entities, ProviderError> {
        self.answer()
    }

    fn resource_uid(&self, id: &String) -> Result<EntityUid, AuthzError> {
        crate::authz::make_entity_uid("App", "Doc", id)
    }

    fn validate_schema(&self, _: &Schema) -> Result<(), AuthzError> {
        Ok(())
    }
}

impl RequestEntityProvider for Scripted {
    fn entities_for<'a>(
        &'a self,
        _: &'a ReadOnlySession,
        _: &'a EntityUid,
        _: &'a EntityUid,
        _: &'a EntityUid,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Entities, ProviderError>> + Send + 'a>,
    > {
        Box::pin(std::future::ready(self.answer()))
    }
}

fn outage() -> ProviderError {
    ProviderError::undecided("the pool timed out")
}

/// A store whose policies permit everything, over the provider that gives
/// `errors` first.
fn permitting(errors: impl IntoIterator<Item = ProviderError>) -> Arc<AuthzStore<Scripted>> {
    let evaluator = Arc::new(MockPolicyEvaluator::allow_all());
    Arc::new(AuthzStore::try_new(evaluator, Arc::new(Scripted::new(errors)), "App").unwrap())
}

/// The decision events so far whose fields hold `needle`.
fn decisions(capture: &TracingCapture, needle: &str) -> usize {
    capture
        .events()
        .iter()
        .filter(|e| e.target == audit::DECISION_TARGET && e.message.contains(needle))
        .count()
}

/// Every question a session answers says that the check was not made, the
/// policies permitting everything, and the same session passes the same
/// question once the provider answers: no failure is kept.
#[tokio::test]
async fn a_session_whose_provider_failed_passes_the_next_check() {
    let doc = "doc-1".to_string();
    let capture = TracingCapture::install();
    let authz = permitting([outage(), outage(), outage(), outage()])
        .for_user_id("alice")
        .unwrap();
    let undecided = AuthzRefusal::Undecided(AuthzUndecided::Entities);

    assert_eq!(authz.require("View", &doc).await, Err(undecided.clone()));
    assert_eq!(
        authz.require_with_step_up("View", &doc).await,
        Err(undecided)
    );
    assert_eq!(
        authz.is_permitted("View", &doc).await,
        Err(AuthzUndecided::Entities)
    );
    assert_eq!(
        authz.batch_check(&[("View", &doc), ("View", &doc)]).await,
        [
            ("View".to_string(), Err(AuthzUndecided::Entities)),
            ("View".to_string(), Ok(AuthzDecision::Allow)),
        ],
        "a check that failed does not stop the ones after it"
    );
    assert_eq!(authz.require("View", &doc).await, Ok(()));

    assert_eq!(decisions(&capture, "decision=undecided"), 4);
    assert_eq!(decisions(&capture, "reason=entity_provider_error"), 4);
    assert_eq!(decisions(&capture, "decision=deny"), 0);
}

/// A provider that denies is a denial, whatever the policies would permit.
#[tokio::test]
async fn a_provider_that_denies_is_a_denial() {
    let doc = "doc-1".to_string();
    let capture = TracingCapture::install();
    let no = || ProviderError::deny("no document has this id");
    let authz = permitting([no(), no(), no()]).for_user_id("alice").unwrap();

    assert_eq!(authz.require("View", &doc).await, Err(AuthzRefusal::Denied));
    assert_eq!(
        authz.require_with_step_up("View", &doc).await,
        Err(AuthzRefusal::Denied)
    );
    assert_eq!(authz.is_permitted("View", &doc).await, Ok(false));

    assert_eq!(decisions(&capture, "decision=deny"), 3);
    assert_eq!(decisions(&capture, "reason=entity_provider_denied"), 3);
    assert_eq!(decisions(&capture, "decision=undecided"), 0);
}

/// A gate's line carries the target a log filter selects a gate's lines by,
/// and the route; a session's carries the session's target. Neither depends on
/// the provider, which the line names, or on whether it denied or could not
/// answer.
#[test]
fn a_refusal_is_logged_under_the_target_of_who_asked() {
    let uid = |kind: &str| crate::authz::make_entity_uid("App", kind, "x").unwrap();
    let (principal, action, resource) = (uid("User"), uid("Action"), uid("Doc"));
    let asked = Asked {
        principal: &principal,
        action: &action,
        resource: &resource,
    };
    for (route, target) in [
        (Some("/doc/{id}"), "axess_core::authz::gate"),
        (None, "axess_core::authz::session"),
    ] {
        for (provider, name) in [
            (Provider::Entities, "provider=entity provider"),
            (Provider::Context, "provider=context provider"),
        ] {
            for error in [outage(), ProviderError::deny("no document has this id")] {
                let capture = TracingCapture::install();
                provider.refusal(error, &asked, route);
                let events = capture.events();
                let line = events
                    .iter()
                    .find(|e| e.target != audit::DECISION_TARGET)
                    .expect("a line beside the decision event");
                assert_eq!(line.target, target, "{line}");
                assert!(line.message.contains(name), "{name} not in {line}");
                assert_eq!(
                    line.message.contains("route=/doc/{id}"),
                    route.is_some(),
                    "{line}"
                );
            }
        }
    }
}

/// The cache hands either error on as it is, and keeps neither.
#[tokio::test]
async fn the_entity_cache_keeps_no_error() {
    let cache = EntityCache::new(Scripted::new([
        outage(),
        ProviderError::deny("no document has this id"),
    ]));
    let inner = SessionInner::detached(Arc::new(axess_rng::SystemRng));
    let session = AuthSession::from_handle(SessionHandle::new(inner));
    let uid = |kind: &str| crate::authz::make_entity_uid("App", kind, "x").unwrap();
    let (person, doc, view) = (uid("User"), uid("Doc"), uid("Action"));
    let ask = || cache.shared_entities_for(&session, &person, &doc, &view);

    assert!(matches!(ask().await, Err(ProviderError::Undecided(_))));
    assert!(matches!(ask().await, Err(ProviderError::Deny(_))));
    assert!(ask().await.is_ok());
}

/// Authorization is not begun on a session that could not be checked, and the
/// error is not the one of a signed-out caller.
#[tokio::test]
async fn a_session_that_could_not_be_checked_begins_no_authorization() {
    let session = |inner| AuthSession::from_handle(SessionHandle::new(inner));
    let unverified = session(SessionInner::detached_unverified());
    let guest = session(SessionInner::detached(Arc::new(axess_rng::SystemRng)));
    let store = permitting([]);
    assert!(matches!(
        store.for_session(&unverified, NoContext).await,
        Err(AuthzError::SessionUnverified(_))
    ));
    assert!(matches!(
        store.for_session(&guest, NoContext).await,
        Err(AuthzError::NoPrincipal)
    ));
}

/// Every reason answers as a busy service does, and names nothing of what
/// failed.
#[tokio::test]
async fn an_undecided_check_answers_as_a_busy_service() {
    for undecided in [
        AuthzUndecided::Session,
        AuthzUndecided::Entities,
        AuthzUndecided::Context,
    ] {
        let response = AuthzRefusal::from(undecided).into_response();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(response.headers().contains_key(header::RETRY_AFTER));
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(&body[..], br#"{"error":"service busy, retry later"}"#);
    }
}

/// The log reads what failed: the error's own text, and the error itself as
/// the source of the provider's.
#[test]
fn a_provider_error_carries_what_failed() {
    let failed = ProviderError::undecided(std::io::Error::other("connection reset"));
    assert!(failed.to_string().contains("connection reset"));
    let source = failed.source().expect("the error that failed");
    assert!(source.is::<std::io::Error>());
    assert!(
        ProviderError::deny("no such folder")
            .to_string()
            .contains("no such folder")
    );
}
