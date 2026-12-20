//! A bounded wait for a source's first value.

use std::time::Duration;

use super::{ID, idle};
use crate::metrics::WorkloadCredentialKind;
use crate::testing::spire_agent::WorkloadApiMethod;
use crate::workload::spire::test_support::{Day, TestCa, World, served};
use crate::workload::spire::{GrpcCode, SpireError};

/// A wait that ends with nothing says what a read says: nothing has been
/// fetched yet. It does not say that a call timed out, which no call did.
#[tokio::test(start_paused = true)]
async fn ready_within_says_nothing_has_been_fetched_while_the_agent_has_not_answered() {
    let world = World::new();
    let client = world.client("example.org");
    // No agent listens yet.
    let x509 = client.watch_x509().expect("inside a runtime");
    let bundles = client.watch_x509_bundles().expect("inside a runtime");
    let jwt_bundles = client.watch_jwt_bundles().expect("inside a runtime");
    let jwt = client.watch_jwt_svid(["api"]).expect("inside a runtime");
    let wait = Duration::from_secs(5);
    let nothing = |kind| Err(SpireError::NotYetFetched(kind));
    assert_eq!(
        x509.ready_within(wait).await,
        nothing(WorkloadCredentialKind::X509Svid)
    );
    assert_eq!(
        bundles.ready_within(wait).await,
        nothing(WorkloadCredentialKind::X509Bundles)
    );
    assert_eq!(
        jwt_bundles.ready_within(wait).await,
        nothing(WorkloadCredentialKind::JwtBundles)
    );
    assert_eq!(
        jwt.ready_within(wait).await,
        nothing(WorkloadCredentialKind::JwtSvid)
    );

    // The watcher goes on asking: once the agent answers, a later wait ends.
    let agent = world.agent();
    let ca = TestCa::new("example.org authority");
    let minted = ca.svid(ID, Day(1), Day(2));
    agent.set_x509_svids(&[served(&minted, &ca.bundle_der())], &[]);
    idle(1).await;
    assert_eq!(x509.ready_within(Duration::from_secs(120)).await, Ok(()));
    assert!(x509.svid().is_ok());
}

/// The agent answers, with an SVID that is not valid yet: the wait ends
/// with nothing fetched, as a read would say.
#[tokio::test(start_paused = true)]
async fn ready_within_on_a_first_svid_that_is_not_valid_yet_says_nothing_has_been_fetched() {
    let world = World::new();
    let agent = world.agent();
    let ca = TestCa::new("example.org authority");
    let early = ca.svid(ID, Day(2), Day(3));
    agent.set_x509_svids(&[served(&early, &ca.bundle_der())], &[]);
    let x509 = world
        .client("example.org")
        .watch_x509()
        .expect("inside a runtime");
    world.recorder.at_least(1, "failed:x509_svid").await;
    assert_eq!(
        x509.ready_within(Duration::from_secs(5)).await,
        Err(SpireError::NotYetFetched(WorkloadCredentialKind::X509Svid))
    );
}

/// The agent answers with a status after which the watcher asks no more:
/// the wait ends with that status, the reason nothing will come.
#[tokio::test(start_paused = true)]
async fn ready_within_on_a_watcher_that_asks_no_more_answers_with_its_reason() {
    let world = World::new();
    let agent = world.agent();
    agent.refuse(
        WorkloadApiMethod::FetchX509Svid,
        3,
        "security header missing from request",
    );
    let x509 = world
        .client("example.org")
        .watch_x509()
        .expect("inside a runtime");
    world.recorder.at_least(1, "stopped:x509_svid").await;
    let answer = x509.ready_within(Duration::from_secs(5)).await;
    assert!(
        matches!(
            answer,
            Err(SpireError::Status {
                code: GrpcCode::InvalidArgument,
                ..
            })
        ),
        "{answer:?}"
    );
}
