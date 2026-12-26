//! Which entries each `invalidate_*` call drops, which it leaves, and the
//! count it answers. A dropped entry and one whose generation moved both
//! rebuild on their next use, so the count and the counter of the cache are
//! what tell an eviction from a stranded entry.

use super::*;
use crate::authz::cache::invalidator::CacheInvalidator;
use crate::authz::cache::test_support::{CountingProvider, guest_session, uid};
use crate::session::AuthSession;
use axess_clock::testing::MockClock;

const ALICE: &str = "App::User::\"alice\"";
const BOB: &str = "App::User::\"bob\"";
const DOC_1: &str = "App::Doc::\"d1\"";
const DOC_2: &str = "App::Doc::\"d2\"";
const VIEW: &str = "App::Action::\"View\"";
const EDIT: &str = "App::Action::\"Edit\"";

/// A session authenticated in the tenant of `label`.
async fn session_in(label: &str) -> AuthSession {
    let session = guest_session();
    session
        .set_authenticated(
            axess_identity::testing::user("cache-user"),
            axess_identity::testing::tenant(label),
            MockClock::reference_time(),
        )
        .await;
    session
}

fn tenant(label: &str) -> String {
    axess_identity::testing::tenant(label).to_string()
}

/// One entry for every request of `requests`, each built once.
async fn filled(
    session: &AuthSession,
    requests: &[(&str, &str, &str)],
) -> EntityCache<CountingProvider> {
    let cache = EntityCache::new(CountingProvider::default());
    fill(&cache, session, requests).await;
    assert_eq!(builds(&cache), requests.len(), "every request built once");
    cache
}

async fn fill(
    cache: &EntityCache<CountingProvider>,
    session: &AuthSession,
    requests: &[(&str, &str, &str)],
) {
    for (principal, resource, action) in requests {
        cache
            .entities_for(session, &uid(principal), &uid(resource), &uid(action))
            .await
            .expect("the provider answers");
    }
}

fn builds(cache: &EntityCache<CountingProvider>) -> usize {
    cache
        .inner()
        .calls
        .load(std::sync::atomic::Ordering::SeqCst)
}

#[tokio::test]
async fn a_principal_is_dropped_with_all_its_entries_and_no_other() {
    let session = guest_session();
    let alices = [
        (ALICE, DOC_1, VIEW),
        (ALICE, DOC_1, EDIT),
        (ALICE, DOC_2, VIEW),
    ];
    let bobs = [(BOB, DOC_1, VIEW)];
    let cache = filled(&session, &[&alices[..], &bobs[..]].concat()).await;

    assert_eq!(cache.invalidate_principal(&uid("App::User::\"carol\"")), 0);
    assert_eq!(cache.invalidate_principal(&uid(ALICE)), 3);
    assert_eq!(cache.stats().invalidations, 3);
    assert_eq!(cache.invalidate_principal(&uid(ALICE)), 0, "none is left");

    fill(&cache, &session, &bobs).await;
    assert_eq!(builds(&cache), 4, "the other principal is served as before");
    fill(&cache, &session, &alices).await;
    assert_eq!(builds(&cache), 7, "each dropped entry is built again");
}

/// The principal is matched as a principal: a resource of the same name
/// is another entry's resource, not its principal.
#[tokio::test]
async fn a_principal_does_not_match_an_entry_it_is_the_resource_of() {
    let session = guest_session();
    let cache = filled(&session, &[(BOB, ALICE, VIEW)]).await;
    assert_eq!(cache.invalidate_principal(&uid(ALICE)), 0);
    assert_eq!(cache.invalidate_principal(&uid(BOB)), 1);
}

#[tokio::test]
async fn a_tenant_is_dropped_alone_and_a_guests_entry_stays() {
    let (one, two, guest) = (
        session_in("one").await,
        session_in("two").await,
        guest_session(),
    );
    let cache = EntityCache::new(CountingProvider::default());
    fill(&cache, &one, &[(ALICE, DOC_1, VIEW), (BOB, DOC_1, VIEW)]).await;
    fill(&cache, &two, &[(ALICE, DOC_1, VIEW)]).await;
    fill(&cache, &guest, &[(ALICE, DOC_1, VIEW)]).await;
    assert_eq!(builds(&cache), 4, "the tenants and the guest share nothing");

    assert_eq!(cache.invalidate_tenant(""), 0, "no tenant is not a tenant");
    assert_eq!(cache.invalidate_tenant(&tenant("three")), 0);
    assert_eq!(cache.invalidate_tenant(&tenant("one")), 2);
    assert_eq!(cache.stats().invalidations, 2);

    fill(&cache, &two, &[(ALICE, DOC_1, VIEW)]).await;
    fill(&cache, &guest, &[(ALICE, DOC_1, VIEW)]).await;
    assert_eq!(
        builds(&cache),
        4,
        "the other tenant and the guest are served"
    );
    fill(&cache, &one, &[(ALICE, DOC_1, VIEW)]).await;
    assert_eq!(builds(&cache), 5, "the tenant's entry is built again");
}

/// An entry is counted once, also when the resource is both its key and an
/// entity of its set, and one that only holds the resource as an entity
/// (here as the principal) is counted too.
#[tokio::test]
async fn a_resource_is_dropped_by_its_key_and_by_the_sets_it_is_in() {
    let session = guest_session();
    let cache = filled(
        &session,
        &[
            (ALICE, DOC_1, VIEW),
            (BOB, DOC_1, VIEW),
            (ALICE, DOC_2, VIEW),
        ],
    )
    .await;
    assert_eq!(cache.invalidate_resource(&uid("App::Doc::\"d3\"")), 0);
    assert_eq!(cache.invalidate_resource(&uid(DOC_1)), 2);
    assert_eq!(cache.stats().invalidations, 2);
    fill(&cache, &session, &[(ALICE, DOC_2, VIEW)]).await;
    assert_eq!(builds(&cache), 3, "the other document is served as before");
    assert_eq!(
        cache.invalidate_resource(&uid(ALICE)),
        1,
        "in the set alone"
    );
}

/// The keyed call drops the principal's entries whatever the rest of the
/// key says, and nobody else's.
#[tokio::test]
async fn the_keyed_call_drops_every_entry_of_the_principal_and_no_other() {
    let session = guest_session();
    let cache = filled(
        &session,
        &[
            (ALICE, DOC_1, VIEW),
            (ALICE, DOC_2, EDIT),
            (BOB, DOC_1, VIEW),
        ],
    )
    .await;
    cache.invalidate(&uid(ALICE), None, &uid(DOC_1), &uid(VIEW));
    assert_eq!(cache.stats().invalidations, 2);
    fill(&cache, &session, &[(BOB, DOC_1, VIEW)]).await;
    assert_eq!(builds(&cache), 3);
}

/// The trait's calls reach the cache's own: each drops what the call of its
/// name drops.
#[tokio::test]
async fn the_invalidator_trait_drops_what_the_inherent_calls_drop() {
    let session = session_in("one").await;
    let requests = [(ALICE, DOC_1, VIEW), (BOB, DOC_1, VIEW), (BOB, DOC_2, VIEW)];
    for (name, dropped) in [("principal", 1), ("tenant", 3), ("resource", 2), ("all", 3)] {
        let cache = filled(&session, &requests).await;
        let done = match name {
            "principal" => CacheInvalidator::invalidate_principal(&cache, &uid(ALICE)).await,
            "tenant" => CacheInvalidator::invalidate_tenant(&cache, &tenant("one")).await,
            "resource" => CacheInvalidator::invalidate_resource(&cache, &uid(DOC_1)).await,
            _ => CacheInvalidator::invalidate_all(&cache).await,
        };
        assert_eq!(done, Ok(()));
        fill(&cache, &session, &requests).await;
        assert_eq!(builds(&cache), requests.len() + dropped, "{name}");
    }
}
