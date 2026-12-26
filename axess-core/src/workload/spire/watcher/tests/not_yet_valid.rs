//! An X.509 SVID the agent sends before its `notBefore`: held, and the one
//! the source holds served until the held one is valid.

use axess_clock::Clock as _;

use super::{HOUR, ID, MINUTE, NEVER_STALE, idle, trust_domain};
use crate::metrics::WorkloadCredentialKind;
use crate::testing::spire_agent::{FakeSpireAgent, WorkloadApiMethod};
use crate::workload::spire::test_support::{Day, Minted, TestCa, World, served, settled, within};
use crate::workload::spire::{SpireError, X509Source};

const METHOD: WorkloadApiMethod = WorkloadApiMethod::FetchX509Svid;

fn serve(agent: &FakeSpireAgent, ca: &TestCa, minted: &Minted) {
    agent.set_x509_svids(&[served(minted, &ca.bundle_der())], &[]);
}

fn watch(world: &World) -> X509Source {
    world
        .builder("example.org")
        .with_max_bundle_age(NEVER_STALE)
        .build()
        .watch_x509()
        .expect("inside a runtime")
}

fn leaf(source: &X509Source) -> Vec<u8> {
    source
        .svid()
        .expect("a current SVID")
        .leaf()
        .as_ref()
        .to_vec()
}

#[tokio::test(start_paused = true)]
async fn an_svid_that_is_not_valid_yet_is_held_and_the_previous_one_served() {
    let world = World::new();
    let agent = world.agent();
    let ca = TestCa::new("example.org authority");
    let first = ca.svid(ID, Day(1), Day(3));
    // The agent's next SVID starts on the second of January, a day ahead
    // of the clock.
    let next = ca.svid(ID, Day(2), Day(4));
    serve(&agent, &ca, &first);
    let source = watch(&world);
    within(source.ready()).await;

    serve(&agent, &ca, &next);
    idle(120).await;
    assert_eq!(leaf(&source), first.cert_der, "the held SVID is not served");
    assert_eq!(source.generation(), 1);
    assert_eq!(
        world.recorder.count("failed:x509_svid:serving=true"),
        1,
        "reported once: {:?}",
        world.recorder.lines()
    );

    // At its start the held SVID is taken, without the agent sending it
    // again.
    world.clock.advance_secs(24 * HOUR);
    assert_eq!(within(source.updated(1)).await, 2);
    assert_eq!(leaf(&source), next.cert_der);
    assert_eq!(agent.calls(METHOD), 1, "one stream, and no second ask");
}

#[tokio::test(start_paused = true)]
async fn a_first_svid_that_is_not_valid_yet_is_served_from_its_start() {
    let world = World::new();
    let agent = world.agent();
    let ca = TestCa::new("example.org authority");
    let early = ca.svid(ID, Day(2), Day(3));
    serve(&agent, &ca, &early);
    let source = watch(&world);

    idle(120).await;
    assert_eq!(
        source.svid().err(),
        Some(SpireError::NotYetFetched(WorkloadCredentialKind::X509Svid))
    );
    world.clock.advance_secs(24 * HOUR);
    within(source.ready()).await;
    assert_eq!(leaf(&source), early.cert_der);
    assert_eq!(agent.calls(METHOD), 1);
}

#[tokio::test(start_paused = true)]
async fn an_svid_held_for_later_is_dropped_when_the_agent_withdraws_the_identity() {
    let world = World::new();
    let agent = world.agent();
    let ca = TestCa::new("example.org authority");
    let first = ca.svid(ID, Day(1), Day(3));
    let next = ca.svid(ID, Day(2), Day(4));
    serve(&agent, &ca, &first);
    let source = watch(&world);
    within(source.ready()).await;

    serve(&agent, &ca, &next);
    world.recorder.at_least(1, "failed:x509_svid").await;
    agent.refuse(METHOD, 7, "no identity issued");
    world.recorder.at_least(1, "withdrawn:x509_svid").await;

    // Past the held SVID's start, nothing is served: what the agent
    // withdrew is not brought back by the clock.
    world.clock.advance_secs(24 * HOUR);
    idle(120).await;
    assert_eq!(
        source.svid().err(),
        Some(SpireError::Withdrawn(WorkloadCredentialKind::X509Svid))
    );
}

/// A held answer is what the agent serves now: the bundles that come with
/// it are served at once, beside the SVID the source holds.
#[tokio::test(start_paused = true)]
async fn the_bundles_that_come_with_a_held_svid_are_served_at_once() {
    let world = World::new();
    let agent = world.agent();
    let ca = TestCa::new("example.org authority");
    let partner = TestCa::new("partner.test authority");
    let first = ca.svid(ID, Day(1), Day(3));
    let next = ca.svid(ID, Day(2), Day(4));
    serve(&agent, &ca, &first);
    let source = watch(&world);
    within(source.ready()).await;

    // The agent's next answer federates a partner's trust domain.
    let partner_bundle = partner.bundle_der();
    agent.set_x509_svids(
        &[served(&next, &ca.bundle_der())],
        &[("spiffe://partner.test", partner_bundle.as_slice())],
    );
    world.recorder.at_least(1, "failed:x509_svid").await;
    let bundles = source.bundles().expect("the bundles");
    assert!(
        bundles.get(&trust_domain("partner.test")).is_some(),
        "the partner's bundle is served"
    );
    assert_eq!(leaf(&source), first.cert_der, "the held SVID is not served");
}

/// Each time the agent answers with the held SVID, it confirms the bundles
/// that came with it: a hold longer than the maximum bundle age leaves the
/// bundles served.
#[tokio::test(start_paused = true)]
async fn a_held_answer_confirms_the_bundles_for_as_long_as_it_is_held() {
    let world = World::new();
    let agent = world.agent();
    let ca = TestCa::new("example.org authority");
    let first = ca.svid(ID, Day(1), Day(3));
    let next = ca.svid(ID, Day(2), Day(4));
    serve(&agent, &ca, &first);
    // The default maximum bundle age: one hour, confirmed at 45 minutes.
    let source = world
        .client("example.org")
        .watch_x509()
        .expect("inside a runtime");
    within(source.ready()).await;
    serve(&agent, &ca, &next);
    world.recorder.at_least(1, "failed:x509_svid").await;

    // More than two hours on, the agent answering each confirmation with
    // the held SVID.
    for _ in 0..3 {
        world.clock.advance_secs(46 * MINUTE);
        idle(120).await;
    }
    assert_eq!(source.bundles().err(), None, "the agent confirmed them");
    assert_eq!(world.recorder.count("expired"), 0);
    assert_eq!(leaf(&source), first.cert_der);
}

/// The clock takes a held SVID, the agent does not confirm it: an agent
/// that stopped answering while the SVID was held has confirmed none of
/// the bundles since, and they stay as old as its last answer.
#[tokio::test(start_paused = true)]
async fn taking_a_held_svid_does_not_confirm_the_bundles_again() {
    let world = World::new();
    let agent = world.agent();
    let ca = TestCa::new("example.org authority");
    let first = ca.svid(ID, Day(1), Day(3));
    let next = ca.svid(ID, Day(2), Day(4));
    serve(&agent, &ca, &first);
    let source = world
        .client("example.org")
        .watch_x509()
        .expect("inside a runtime");
    within(source.ready()).await;
    serve(&agent, &ca, &next);
    world.recorder.at_least(1, "failed:x509_svid").await;
    let confirmed_at = source.confirmed_at();

    agent.refuse(METHOD, 14, "the agent is down");
    idle(120).await;
    world.clock.advance_secs(24 * HOUR);
    settled(|| {
        source
            .svid()
            .is_ok_and(|svid| svid.leaf().as_ref() == next.cert_der.as_slice())
    })
    .await;

    assert_eq!(source.confirmed_at(), confirmed_at);
    assert!(
        matches!(source.bundles(), Err(SpireError::Stale(_))),
        "the bundles are a day old: {:?}",
        source.bundles().map(|_| ())
    );
}

/// An agent that answers `PERMISSION_DENIED` and then issues the identity
/// again, with an SVID that is not valid yet: the grace is over, and the
/// SVID the source holds is served past the time the grace would have
/// ended, until the held one is valid.
#[tokio::test(start_paused = true)]
async fn an_identity_issued_again_with_an_svid_not_valid_yet_ends_the_withdrawal() {
    let world = World::new();
    let agent = world.agent();
    let ca = TestCa::new("example.org authority");
    let first = ca.svid(ID, Day(1), Day(3));
    let next = ca.svid(ID, Day(2), Day(4));
    serve(&agent, &ca, &first);
    let source = world
        .builder("example.org")
        .with_max_bundle_age(NEVER_STALE)
        .with_withdrawal_grace(std::time::Duration::from_secs(600))
        .build()
        .watch_x509()
        .expect("inside a runtime");
    within(source.ready()).await;

    agent.refuse(METHOD, 7, "no identity issued");
    world.recorder.at_least(1, "deferred:x509_svid").await;
    serve(&agent, &ca, &next);
    settled(|| {
        world
            .recorder
            .errors()
            .iter()
            .any(|error| error.contains("not valid until"))
    })
    .await;

    // Past the time the grace would have ended.
    world.clock.advance_secs(10 * MINUTE);
    idle(120).await;
    assert_eq!(source.svid().err(), None, "the identity is issued again");
    assert_eq!(leaf(&source), first.cert_der);
    assert_eq!(world.recorder.count("withdrawn"), 0);

    // At its start the held SVID is taken.
    world.clock.advance_secs(24 * HOUR);
    settled(|| {
        source
            .svid()
            .is_ok_and(|svid| svid.leaf().as_ref() == next.cert_der.as_slice())
    })
    .await;
}

/// What the agent sends later and is valid now replaces what is held: the
/// held SVID is not taken at its start over the newer one.
#[tokio::test(start_paused = true)]
async fn a_valid_answer_after_a_held_one_replaces_what_is_held() {
    let world = World::new();
    let agent = world.agent();
    let ca = TestCa::new("example.org authority");
    let first = ca.svid(ID, Day(1), Day(3));
    let next = ca.svid(ID, Day(2), Day(4));
    let renewed = ca.svid(ID, Day(1), Day(4));
    serve(&agent, &ca, &first);
    let source = watch(&world);
    within(source.ready()).await;

    serve(&agent, &ca, &next);
    world.recorder.at_least(1, "failed:x509_svid").await;
    serve(&agent, &ca, &renewed);
    assert_eq!(within(source.updated(1)).await, 2);
    assert_eq!(leaf(&source), renewed.cert_der);

    // Past the start of the SVID that had been held.
    world.clock.advance_secs(24 * HOUR + MINUTE);
    idle(120).await;
    assert_eq!(leaf(&source), renewed.cert_der);
    assert_eq!(source.generation(), 2);
}

/// A held SVID whose validity has ended by the time the clock reaches its
/// start is dropped, and the source goes on serving the one it holds.
#[tokio::test(start_paused = true)]
async fn a_held_svid_that_expires_before_the_clock_reaches_it_is_dropped() {
    let world = World::new();
    let agent = world.agent();
    let ca = TestCa::new("example.org authority");
    let first = ca.svid(ID, Day(1), Day(5));
    let next = ca.svid(ID, Day(2), Day(3));
    serve(&agent, &ca, &first);
    let source = watch(&world);
    within(source.ready()).await;

    serve(&agent, &ca, &next);
    world.recorder.at_least(1, "failed:x509_svid").await;
    // The clock jumps past the whole validity of the held SVID at once.
    world.clock.advance_secs(2 * 24 * HOUR + HOUR);
    idle(120).await;
    assert_eq!(leaf(&source), first.cert_der);
    assert_eq!(source.generation(), 1);
}

/// Taking the held SVID at its start is no word from the agent: the maximum
/// bundle age of the bundles that came with it runs from when the agent sent
/// them, so an agent that is gone since cannot have them served for longer.
#[tokio::test(start_paused = true)]
async fn the_age_of_held_bundles_runs_from_when_the_agent_sent_them() {
    let world = World::new();
    let agent = world.agent();
    let ca = TestCa::new("example.org authority");
    let next = ca.svid(ID, Day(2), Day(4));
    // Half an hour before the SVID the agent serves is valid.
    world.clock.advance_secs(24 * HOUR - 30 * MINUTE);
    let sent_at = world.clock.now();
    serve(&agent, &ca, &next);
    // The default maximum bundle age: one hour.
    let source = world
        .client("example.org")
        .watch_x509()
        .expect("inside a runtime");
    world.recorder.at_least(1, "failed:x509_svid").await;
    drop(agent);
    idle(120).await;

    world.clock.advance_secs(30 * MINUTE);
    within(source.ready()).await;
    assert_eq!(leaf(&source), next.cert_der);
    assert_eq!(source.confirmed_at(), Some(sent_at));
    assert_eq!(source.bundles().err(), None, "sent half an hour ago");

    world.clock.advance_secs(30 * MINUTE);
    assert_eq!(
        source.bundles().err(),
        Some(SpireError::Stale(WorkloadCredentialKind::X509Bundles)),
        "sent an hour ago"
    );
    assert_eq!(leaf(&source), next.cert_der, "the SVID is still valid");
    world.recorder.at_least(1, "expired:x509_bundles").await;
    idle(120).await;
    assert_eq!(world.recorder.count("expired"), 1, "reported once");
}
