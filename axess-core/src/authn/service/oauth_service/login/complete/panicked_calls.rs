//! A registry call that panics while a login ends the sessions it owes is
//! read as a failed call: the session is kept for a later logout, and the
//! warning names it, as it does for a call the registry answered with an
//! error.

use super::pending_ends::PendingEnds;
use crate::authn::service::builder::OwedEnds;
use crate::federation::sid_map::SidMap;
use crate::session::id::{SessionId, SessionKey};
use crate::session::store::{SessionRegistry, SessionRegistryHandle};
use crate::testing::registry_double::{RegistryDouble, RegistryOp, Step};
use axess_rng::testing::MockRng;
use axess_testing::mock_tracing::TracingCapture;
use std::sync::Arc;

const ISS: &str = "https://idp.example.com";

/// A registry whose every invalidation panics.
fn panicking() -> RegistryDouble {
    RegistryDouble::new().before(|call, _| async move {
        if call.op() == RegistryOp::InvalidateSession {
            panic!("the registry call panicked");
        }
        Step::Forward
    })
}

#[tokio::test]
async fn a_panicked_registry_call_keeps_the_session_and_the_warning_names_it() {
    let capture = TracingCapture::install();
    let registry = panicking();
    let map = SidMap::new();
    let user = axess_identity::testing::user("alice");
    let aged = SessionKey::of(&SessionId::new(&MockRng::new(17)));
    registry
        .inner()
        .register(&user, &aged, crate::Admission::immediate())
        .await
        .unwrap();
    map.register_subject_session(ISS, "idp-sub", None, None, user, aged);

    let handle: Arc<dyn SessionRegistryHandle> = registry.clone().handle();
    let mut pending = PendingEnds::new(Some(handle), Arc::new(map.clone()), OwedEnds::default());
    pending.age_out((ISS.to_string(), user, aged));
    pending.commit().await;

    assert_eq!(
        map.subject_sessions(ISS, "idp-sub"),
        vec![(user, aged)],
        "the session the registry did not end stays reachable by `sub`"
    );
    let prefix = aged.prefix().to_string();
    let warned = capture.events().into_iter().any(|event| {
        event.level == tracing::Level::WARN
            && event.message.contains("could not end")
            && event.message.contains(&prefix)
    });
    assert!(
        warned,
        "no warning names the session a panicked call left live: {:?}",
        capture.events()
    );
}
