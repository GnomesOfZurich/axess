//! A session the service ends in a request that rotated its key: the
//! registry entry that goes is the one the registry holds, the key the
//! request arrived with, not the key the response would carry.

use std::sync::Arc;

use crate::world::{Browser, Options, World, alice};
use axess_core::authn::event::AuthEventType;
use axess_core::authn::store::IdentityAdmin;
use axess_core::session::SessionKey;

/// A handler rotates the session's key and then logs out, in one request.
/// Under either layer the user's entry is gone afterwards and the next
/// request is a guest's. A layer without a registry moves nothing on a
/// rotation, so only the service's logout can end the entry there.
#[tokio::test]
async fn a_logout_after_a_rotation_in_the_same_request_ends_the_entry_the_registry_holds() {
    for layer_registry in [false, true] {
        let w = World::with(Options {
            layer_registry,
            ..Options::default()
        });
        let mut b = Browser::default();
        assert_eq!(w.get(&mut b, "/login").await, "Authenticated");
        let arrived = w.key(&mut b).await;
        assert_eq!(w.held(&alice()).await, vec![arrived]);

        assert_eq!(w.get(&mut b, "/regenerate-then-logout").await, "out");

        assert!(
            w.held(&alice()).await.is_empty(),
            "layer with a registry: {layer_registry}: the entry is gone"
        );
        assert_eq!(w.get(&mut b, "/whoami").await, "guest");
    }
}

/// A step-up whose audit row cannot be written, under a layer that moves
/// the entry itself: the service ends the entry the registry holds while
/// the request still runs, so a second request with the same cookie is not
/// let through in the meantime.
#[tokio::test]
async fn a_step_up_that_cannot_be_recorded_ends_the_entry_the_registry_holds_at_once() {
    let w = World::new();
    let mut b = Browser::default();
    assert_eq!(w.get(&mut b, "/login").await, "Authenticated");

    assert_eq!(
        w.get(&mut b, "/step-up-unrecorded").await,
        "refused false",
        "the step-up is refused and the entry is gone before the response"
    );

    assert!(w.held(&alice()).await.is_empty(), "not listed");
    assert_eq!(w.get(&mut b, "/whoami").await, "guest");
}

/// A rotation and then a logout in one request, by `regenerate` behind the
/// layer and by the service's `rotate_session`, under a layer with a
/// registry and under one without: the logout's audit row names the key the
/// registry entry it ended was under, which is the key the request arrived
/// with until a move of the registry's own has followed the rotation.
#[tokio::test]
async fn the_logout_row_names_the_key_whose_registry_entry_the_logout_ended() {
    for layer_registry in [false, true] {
        for path in ["/regenerate-then-logout-keys", "/rotate-then-logout-keys"] {
            let w = World::with(Options {
                layer_registry,
                ..Options::default()
            });
            let mut b = Browser::default();
            assert_eq!(w.get(&mut b, "/login").await, "Authenticated");

            let answer = w.get(&mut b, path).await;
            let keys: Vec<SessionKey> = answer
                .split(' ')
                .map(|k| k.parse().unwrap_or_else(|_| panic!("{path}: {answer}")))
                .collect();
            let [held, own] = keys.as_slice() else {
                panic!("{path}: {answer}");
            };

            assert!(
                w.held(&alice()).await.is_empty(),
                "layer with a registry: {layer_registry}, {path}: the entry is gone"
            );
            let rows: Vec<_> = w
                .identity
                .events()
                .into_iter()
                .filter(|e| e.event_type == AuthEventType::LogoutAttempt)
                .collect();
            let [row] = rows.as_slice() else {
                panic!("{path}: one logout row, got {}", rows.len());
            };
            assert_eq!(
                row.session_key.as_ref(),
                Some(held),
                "layer with a registry: {layer_registry}, {path}: the row names the key the \
                 registry entry was under (the session carried {own})"
            );
        }
    }
}

/// The registries a layer and its service have, or not.
const WIRED: [(bool, bool); 3] = [(true, true), (false, true), (false, false)];

/// Two tabs of one browser: one signs out, and its request was already running
/// when others rotated the session, once or several times. The session is
/// logged out wherever it went: the last cookie opens nothing, and no row is
/// left under any key it had.
#[tokio::test]
async fn a_logout_beside_rotations_ends_the_session_where_it_went() {
    for (layer_registry, service_registry) in WIRED {
        for rotations in [1, 3] {
            let w = Arc::new(World::with(Options {
                layer_registry,
                service_registry,
                ..Options::default()
            }));
            let mut tab = Browser::default();
            assert_eq!(w.get(&mut tab, "/login").await, "Authenticated");
            let (parked, mut leaving) = (w.clone(), tab.clone());
            let sign_out = tokio::spawn(async move {
                let answer = parked.get(&mut leaving, "/wait-then-logout").await;
                (answer, leaving)
            });
            w.gate.entered.notified().await;
            let mut keys = vec![w.key(&mut tab).await];
            for _ in 0..rotations {
                assert_eq!(w.get(&mut tab, "/regenerate").await, "regenerated");
                keys.push(w.key(&mut tab).await);
            }
            w.gate.open.notify_one();
            let (answer, _) = sign_out.await.unwrap();
            assert_eq!(answer, "out");

            let case = format!(
                "layer with a registry: {layer_registry}, service with one: \
                 {service_registry}, {rotations} rotations"
            );
            assert!(w.held(&alice()).await.is_empty(), "{case}");
            // `regenerate` moves the entry in the layer's registry alone.
            if layer_registry {
                let events = w.identity.events();
                let logouts = events
                    .iter()
                    .filter(|e| e.event_type == AuthEventType::LogoutAttempt);
                let named: Vec<_> = logouts.map(|e| e.session_key).collect();
                assert_eq!(named, vec![keys.last().copied()], "{case}");
            }
            for key in keys {
                let row = w.row(&key).await;
                let signed_in = row.is_some_and(|row| row.auth_state.is_authenticated());
                assert!(!signed_in, "{case}: a signed-in row is left under {key}");
            }
            assert_eq!(w.get(&mut tab, "/whoami").await, "guest", "{case}");
        }
    }
}

/// The world of a layer without a registry, and alice's browser signed in.
async fn without_a_registry() -> (Arc<World>, Browser) {
    let w = Arc::new(World::with(Options {
        layer_registry: false,
        service_registry: false,
        ..Options::default()
    }));
    let mut tab = Browser::default();
    assert_eq!(w.get(&mut tab, "/login").await, "Authenticated");
    (w, tab)
}

/// Start `/wait-then-validate` for `tab`, and answer once its handler waits.
async fn validation_begun(w: &Arc<World>, tab: &Browser) -> tokio::task::JoinHandle<Browser> {
    let (parked, mut tab) = (w.clone(), tab.clone());
    let asked = tokio::spawn(async move {
        parked.get(&mut tab, "/wait-then-validate").await;
        tab
    });
    w.gate.entered.notified().await;
    asked
}

/// The key a session left opens nothing under a layer without a registry, whose
/// trace of the move stands under it: a request that presents it runs as a
/// guest and sets no cookie.
#[tokio::test]
async fn the_key_a_session_left_opens_nothing() {
    let (w, mut tab) = without_a_registry().await;
    let mut left = tab.clone();
    assert_eq!(w.get(&mut tab, "/regenerate").await, "regenerated");
    assert_eq!(w.get(&mut left, "/whoami").await, "guest");
    assert!(!left.cookie_set);
    assert_eq!(w.get(&mut tab, "/whoami").await, "user");
}

/// A request that only reads is due to refresh the session's row, which another
/// request has moved by then. It sets no cookie, which would take the place of
/// the one that request has set.
#[tokio::test]
async fn an_idle_refresh_of_a_session_that_moved_sets_no_cookie() {
    let (w, mut tab) = without_a_registry().await;
    let asked = validation_begun(&w, &tab).await;
    w.clock.advance_secs(13 * 3600);
    assert_eq!(w.get(&mut tab, "/regenerate").await, "regenerated");
    w.gate.open.notify_one();
    let read = asked.await.unwrap();
    assert_eq!(read.status, Some(axum::http::StatusCode::OK));
    assert!(!read.cookie_set);
    assert_eq!(w.get(&mut tab, "/whoami").await, "user");
}

/// A check that ends the session for a reason of its own, here a person the
/// directory no longer knows, ends it under the key another request moved it to
/// meanwhile, and records it under that key.
#[tokio::test]
async fn an_ending_for_a_reason_of_its_own_follows_the_session() {
    let (w, mut tab) = without_a_registry().await;
    let asked = validation_begun(&w, &tab).await;
    assert_eq!(w.get(&mut tab, "/regenerate").await, "regenerated");
    let key = w.key(&mut tab).await;
    w.identity.delete_user(&alice()).await.unwrap();
    w.gate.open.notify_one();
    let checked = asked.await.unwrap();
    assert_eq!(checked.status, Some(axum::http::StatusCode::UNAUTHORIZED));

    assert!(w.row(&key).await.is_none(), "the moved row is removed");
    let told = w.ends.told();
    assert_eq!(told.len(), 1, "recorded once");
    assert_eq!(told[0].0.session_key, key);
    assert_eq!(told[0].0.reason.as_str(), "session_tenant_not_confirmed");
    assert_eq!(w.get(&mut tab, "/whoami").await, "guest");
}
