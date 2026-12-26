//! A refused login puts back the mapping it displaced, or ends the displaced
//! session: never leaves it live with no `sid` mapping, out of reach of every
//! logout that carries the `sid`.
//!
//! The race: login A displaces session S from `(iss, sid)`; A is refused and
//! unwinds its own mapping; a concurrent login B with the same IdP `sid`
//! takes the vacant key; A's settlement then finds the key taken and cannot
//! put S back. A logout for that `sid` reaches B only.

use super::pending_ends::PendingEnds;
use crate::authn::ids::UserId;
use crate::authn::service::builder::OwedEnds;
use crate::federation::sid_map::{SidKey, SidMap};
use crate::federation::sid_store::SidStore;
use crate::session::id::{SessionId, SessionKey};
use crate::session::store::{SessionRegistry, SessionRegistryHandle};
use crate::testing::registry_double::RegistryDouble;
use axess_clock::Timestamp;
use axess_rng::testing::MockRng;
use std::sync::Arc;

const ISS: &str = "https://idp.example.com";
const SUBJECT: &str = "idp-sub";

fn at() -> Timestamp {
    axess_clock::testing::MockClock::reference_time()
}

fn key() -> SidKey {
    (ISS.to_string(), "sid-1".to_string())
}

/// The three sessions of the race, one user's: S, the displaced one; A, the
/// refused login's; B, the concurrent login's.
struct Race {
    user: UserId,
    displaced: SessionKey,
    refused: SessionKey,
    concurrent: SessionKey,
}

fn race() -> Race {
    let rng = MockRng::new(73);
    Race {
        user: axess_identity::testing::user("alice"),
        displaced: SessionKey::of(&SessionId::new(&rng)),
        refused: SessionKey::of(&SessionId::new(&rng)),
        concurrent: SessionKey::of(&SessionId::new(&rng)),
    }
}

/// Run the race against `store`, with every session live in `registry`, and
/// settle the refused login.
async fn run_race(store: Arc<dyn SidStore>, registry: &RegistryDouble, r: &Race) {
    for s in [&r.displaced, &r.refused, &r.concurrent] {
        registry
            .inner()
            .register(&r.user, s, crate::Admission::immediate())
            .await
            .unwrap();
    }
    store
        .register_subject_session(ISS, SUBJECT, None, None, r.user, r.displaced)
        .await
        .unwrap();
    store
        .insert_displacing(key(), SUBJECT, None, r.user, r.displaced, at())
        .await
        .unwrap();

    // Login A displaces S.
    store
        .register_subject_session(ISS, SUBJECT, None, None, r.user, r.refused)
        .await
        .unwrap();
    let displaced = store
        .insert_displacing(key(), SUBJECT, None, r.user, r.refused, at())
        .await
        .unwrap()
        .expect("A displaces S");
    let handle: Arc<dyn SessionRegistryHandle> = registry.clone().handle();
    let mut pending = PendingEnds::new(Some(handle), store.clone(), OwedEnds::default());
    pending.displace(key(), displaced);

    // A is refused: its own records go first, as the unwind does.
    store.remove_session(&r.refused).await.unwrap();
    // Login B, with the same IdP `sid`, takes the vacant key.
    store
        .register_subject_session(ISS, SUBJECT, None, None, r.user, r.concurrent)
        .await
        .unwrap();
    let taken = store
        .insert_displacing(key(), SUBJECT, None, r.user, r.concurrent, at())
        .await
        .unwrap();
    assert!(taken.is_none(), "the key was vacant when B took it");

    pending.refuse().await;
}

async fn assert_outcome(store: &dyn SidStore, registry: &RegistryDouble, r: &Race) {
    assert_eq!(
        store.get(&key(), None).await.unwrap().map(|entry| entry.1),
        Some(r.concurrent),
        "B keeps the key it took"
    );
    assert!(
        registry
            .inner()
            .is_valid(&r.user, &r.concurrent)
            .await
            .unwrap(),
        "B's session is not ended"
    );
    assert!(
        !registry
            .inner()
            .is_valid(&r.user, &r.displaced)
            .await
            .unwrap(),
        "S is live with no sid mapping: a logout for its sid reaches B only"
    );
}

/// With the in-process map, a refused login whose displaced key a concurrent
/// login took ends the displaced session.
#[tokio::test]
async fn a_refused_login_ends_the_displaced_session_when_a_concurrent_login_took_its_key() {
    let r = race();
    let registry = RegistryDouble::new();
    let map = SidMap::new();
    run_race(Arc::new(map.clone()), &registry, &r).await;
    assert_outcome(&map, &registry, &r).await;
}

/// A refused login that took the `sid` over from a session a logout had ended
/// leaves the `sid` that session's: a token sent again names it, where a `sid`
/// that maps to nothing would end the subject's other sessions.
#[tokio::test]
async fn a_refused_login_leaves_the_sid_to_the_ended_session_it_took_it_from() {
    let r = race();
    let registry = RegistryDouble::new();
    let map = SidMap::new();
    map.register_subject_session(ISS, SUBJECT, None, None, r.user, r.displaced);
    map.insert(key(), SUBJECT, None, r.user, r.displaced, at());
    assert!(map.forget_subject_session(ISS, &r.user, &r.displaced));

    map.register_subject_session(ISS, SUBJECT, None, None, r.user, r.refused);
    let displaced = map.insert_displacing(key(), SUBJECT, None, r.user, r.refused, at());
    let handle: Arc<dyn SessionRegistryHandle> = registry.clone().handle();
    let store: Arc<dyn SidStore> = Arc::new(map.clone());
    let mut pending = PendingEnds::new(Some(handle), store, OwedEnds::default());
    pending.displace(key(), displaced.expect("the ended session's mapping"));
    map.remove_session(&r.refused);
    pending.refuse().await;

    assert_eq!(map.get(&key()).map(|entry| entry.1), Some(r.displaced));
    assert_eq!(map.subject_sessions(ISS, SUBJECT), []);
}

/// The same race against the Valkey store.
#[cfg(feature = "valkey")]
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_a_refused_login_ends_the_displaced_session_when_a_concurrent_login_took_its_key() {
    use crate::federation::valkey_logout::ValkeySidStore;
    use fred::prelude::*;

    let sweep = crate::testing::valkey_sweep::on_node("displaced_taken");
    let url = crate::testing::valkey_sweep::node_url();
    let client = Client::new(Config::from_url(&url).expect("url"), None, None, None);
    client.init().await.expect("connect");
    let store = ValkeySidStore::new(client)
        .with_prefix(sweep.prefix())
        .expect("a prefix with a tag");
    let store = sweep.hold(store);

    let r = race();
    let registry = RegistryDouble::new();
    run_race(Arc::new((*store).clone()), &registry, &r).await;
    assert_outcome(&*store, &registry, &r).await;
}
