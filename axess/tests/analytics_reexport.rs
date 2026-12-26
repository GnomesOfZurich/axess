//! The facade re-exports the analytics half of the audit pipeline, which the
//! audit chapter names: the log that hands each recorded event on, its
//! worker, the sink an application writes and the event it takes.
#![cfg(feature = "testing")]

use std::convert::Infallible;
use std::sync::Mutex;

use axess::authn::{
    AnalyticsClosed, AnalyticsWorker, AuditLogWithAnalytics, AuthEvent, AuthEventBuilder,
    AuthEventType, AuthnAnalyticsSink, IdentityAuthnLog, NoopAuthnAnalyticsSink, RichAuthnEvent,
    UserAgentSummary,
};
use axess::testing::{MockClock, MockIdentityStore};

/// Keeps the browser of each event.
#[derive(Default)]
struct Browsers(Mutex<Vec<Option<String>>>);

impl AuthnAnalyticsSink for Browsers {
    type Error = Infallible;

    async fn record_rich(&self, event: RichAuthnEvent) -> Result<(), Infallible> {
        let browser = event.user_agent_summary.and_then(|ua| ua.browser_family);
        self.0.lock().expect("the lock").push(browser);
        Ok(())
    }

    fn name(&self) -> &'static str {
        "browsers"
    }
}

fn store() -> MockIdentityStore {
    MockIdentityStore::new().with_clock(MockClock::at_reference())
}

async fn enrich(event: AuthEvent) -> RichAuthnEvent {
    RichAuthnEvent::from_event(event).with_user_agent_summary(UserAgentSummary {
        browser_family: Some("Firefox".into()),
        ..UserAgentSummary::default()
    })
}

#[tokio::test]
async fn a_recorded_event_reaches_the_analytics_sink_through_the_facade() {
    let (log, worker) = AuditLogWithAnalytics::new(store(), Browsers::default(), enrich);
    let drain = AnalyticsWorker::spawn(worker);

    let event = AuthEventBuilder::success(AuthEventType::LoginAttempt);
    let event = event.build_at(MockClock::reference_time());
    log.record_event(event).await.expect("the store records it");
    log.flush().await.expect("the worker runs");

    let seen = log.sink().0.lock().expect("the lock").clone();
    assert_eq!(seen, [Some("Firefox".to_owned())]);
    log.shutdown().await;
    drain.await.expect("the worker finishes");
}

#[tokio::test]
async fn a_log_without_its_worker_says_so() {
    let (log, worker) = AuditLogWithAnalytics::new(store(), NoopAuthnAnalyticsSink, enrich);
    drop(worker);
    assert_eq!(log.flush().await, Err(AnalyticsClosed));
}
