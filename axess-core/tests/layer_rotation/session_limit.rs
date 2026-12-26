//! The session limit behind a session layer: a login takes its place among
//! the user's sessions once it stands, under whichever key it was stored, and
//! not before.

use std::sync::Arc;

use crate::world::{Browser, Options, World, alice};

/// The layers a login finishes under.
const LAYERS: [bool; 2] = [false, true];

fn limited(layer_registry: bool, max: usize) -> World {
    World::with(Options {
        layer_registry,
        max_sessions: Some(max),
        ..Options::default()
    })
}

/// A login whose handler rotates the session after it is held to the limit as
/// one that does not: the entry it registered moves on, and the oldest session
/// goes.
#[tokio::test]
async fn a_login_that_rotates_in_the_same_request_is_held_to_the_limit() {
    for layer_registry in LAYERS {
        for path in ["/login-and-regenerate", "/login-and-rotate"] {
            let w = limited(layer_registry, 1);
            let (mut first, mut second) = (Browser::default(), Browser::default());
            assert_eq!(w.get(&mut first, "/login").await, "Authenticated");

            w.get(&mut second, path).await;

            let case = format!("{path}, layer with a registry: {layer_registry}");
            let own = w.key(&mut second).await;
            assert_eq!(w.held(&alice()).await, [own], "{case}");
            assert_eq!(w.get(&mut second, "/valid").await, "valid", "{case}");
            assert_ne!(w.get(&mut first, "/valid").await, "valid", "{case}");
        }
    }
}

/// While a login is under way the user's sessions are those that stand:
/// another login makes room for itself alone, and ends the oldest session only
/// where the limit is reached without the first. The first counts, as the
/// newest, once its request is done.
#[tokio::test]
async fn a_login_under_way_takes_no_place() {
    for layer_registry in LAYERS {
        let w = Arc::new(limited(layer_registry, 2));
        let (mut oldest, mut quick) = (Browser::default(), Browser::default());
        assert_eq!(w.get(&mut oldest, "/login").await, "Authenticated");
        let under_way = {
            let w = w.clone();
            tokio::spawn(async move {
                let mut slow = Browser::default();
                let answer = w.get(&mut slow, "/login-then-wait").await;
                (answer, slow)
            })
        };
        w.gate.entered.notified().await;

        assert_eq!(w.get(&mut quick, "/login").await, "Authenticated");
        let standing = [w.key(&mut oldest).await, w.key(&mut quick).await];
        assert_eq!(w.held(&alice()).await, standing);
        assert_eq!(w.get(&mut oldest, "/valid").await, "valid");

        w.gate.open.notify_one();
        let (answer, mut slow) = under_way.await.unwrap();
        assert_eq!(answer, "Authenticated");
        let standing = [w.key(&mut quick).await, w.key(&mut slow).await];
        assert_eq!(w.held(&alice()).await, standing);
        assert_ne!(w.get(&mut oldest, "/valid").await, "valid");
    }
}

/// A login that ends in the request that made it, by a logout, never took a
/// place.
#[tokio::test]
async fn a_login_that_comes_to_nothing_ends_nobodys_session() {
    for layer_registry in LAYERS {
        let w = limited(layer_registry, 1);
        let (mut first, mut second) = (Browser::default(), Browser::default());
        assert_eq!(w.get(&mut first, "/login").await, "Authenticated");
        assert_eq!(w.get(&mut second, "/login-then-logout").await, "out");
        assert_eq!(w.held(&alice()).await, [w.key(&mut first).await]);
        assert_eq!(w.get(&mut first, "/valid").await, "valid");
        assert_eq!(w.get(&mut second, "/whoami").await, "guest");
    }
}
