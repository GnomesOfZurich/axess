//! A session that ended leaves the registry: it is no longer listed by
//! `active_sessions` nor valid there, whichever way it ended, so the session
//! limit does not count it and a socket that watches it is told.

use crate::world::{Browser, Options, World, alice, bob};
use axess_core::session::store::SessionRegistry;
use axum::http::StatusCode;
use std::sync::atomic::Ordering;

/// The absolute age cap ends a session at the load: its entry goes with it.
#[tokio::test]
async fn a_session_ended_at_its_age_cap_leaves_the_registry() {
    let w = World::with(Options {
        max_age: Some(std::time::Duration::from_secs(600)),
        ..Options::default()
    });
    let mut b = Browser::default();
    w.get(&mut b, "/login").await;
    let key = w.key(&mut b).await;
    assert_eq!(w.held(&alice()).await, vec![key]);

    w.clock.advance_secs(601);
    assert_eq!(w.get(&mut b, "/whoami").await, "guest");

    assert_eq!(w.ends.reasons(), vec!["session_age_cap"]);
    assert!(w.held(&alice()).await.is_empty(), "not listed");
    assert!(!w.registry.inner().is_valid(&alice(), &key).await.unwrap());
}

/// The client goes away while that ending is recorded: the ending runs on, and
/// the entry goes with it. No later request could find the session, whose row
/// is gone, and remove the entry then.
#[tokio::test]
async fn an_ending_whose_request_was_dropped_still_leaves_the_registry() {
    let w = std::sync::Arc::new(World::with(Options {
        max_age: Some(std::time::Duration::from_secs(600)),
        ..Options::default()
    }));
    let mut b = Browser::default();
    w.get(&mut b, "/login").await;
    let key = w.key(&mut b).await;
    w.clock.advance_secs(601);
    w.ends.waiting.store(true, Ordering::SeqCst);
    let request = {
        let w = w.clone();
        tokio::spawn(async move { w.get(&mut b, "/whoami").await })
    };
    w.ends.gate.entered.notified().await;
    request.abort();
    assert!(request.await.is_err(), "the client is gone");
    w.ends.gate.open.notify_one();
    for _ in 0..1000 {
        tokio::task::yield_now().await;
    }

    assert!(w.row(&key).await.is_none(), "the session has ended");
    assert!(w.held(&alice()).await.is_empty(), "and is not listed");
}

/// A request that leaves the session signed out without asking the registry
/// anything: the layer removes the entry the request knew of.
#[tokio::test]
async fn a_request_that_signs_the_session_out_removes_its_entry() {
    let w = World::new();
    let mut b = Browser::default();
    w.get(&mut b, "/login").await;
    let key = w.key(&mut b).await;

    assert_eq!(w.get(&mut b, "/sign-out-quietly").await, "out");

    assert!(w.held(&alice()).await.is_empty(), "not listed");
    assert!(!w.registry.inner().is_valid(&alice(), &key).await.unwrap());
}

/// Two requests carry one cookie under a layer with a registry. The second
/// rotates the session and its response is written. The first then passes
/// the validator, which finds the key it holds gone from the registry: the
/// answer is 401, this request records nothing and sets no cookie, since
/// the row it would end was moved by the other request. Nobody asked for the
/// end of the session, so it goes on under the second request's cookie.
#[tokio::test]
async fn an_ending_asked_for_a_row_another_request_moved_records_nothing() {
    let w = std::sync::Arc::new(World::new());
    let mut b = Browser::default();
    w.get(&mut b, "/login").await;

    let first = {
        let (w, mut tab) = (w.clone(), b.clone());
        tokio::spawn(async move {
            w.get(&mut tab, "/wait-then-validate").await;
            tab
        })
    };
    w.gate.entered.notified().await;
    let mut second = b.clone();
    assert_eq!(w.get(&mut second, "/regenerate").await, "regenerated");
    assert!(second.cookie_set);
    w.gate.open.notify_one();
    let first_tab = first.await.unwrap();

    assert_eq!(first_tab.status, Some(StatusCode::UNAUTHORIZED));
    assert!(
        !first_tab.cookie_set,
        "no cookie for a row this request did not end"
    );

    assert_eq!(w.get(&mut second, "/whoami").await, "user");
    let key = w.key(&mut second).await;
    assert_eq!(w.held(&alice()).await, vec![key]);
    assert!(w.ends.told().is_empty(), "nothing ended");
}

/// Alice's browser sends `slow`, which waits in its handler, and meanwhile a
/// second request with the same cookie rotates the session. Answers the
/// world, the first request's browser and the second's.
async fn rotated_while(slow: &'static str) -> (std::sync::Arc<World>, Browser, Browser) {
    let w = std::sync::Arc::new(World::new());
    let mut b = Browser::default();
    w.get(&mut b, "/login").await;
    let first = {
        let (w, mut tab) = (w.clone(), b.clone());
        tokio::spawn(async move {
            w.get(&mut tab, slow).await;
            tab
        })
    };
    w.gate.entered.notified().await;
    let mut second = b.clone();
    assert_eq!(w.get(&mut second, "/regenerate").await, "regenerated");
    assert!(second.cookie_set);
    w.gate.open.notify_one();
    let first = first.await.unwrap();
    (w, first, second)
}

/// Two requests carry one cookie, and the second rotates the session while
/// the first runs. The first finds its row gone and writes nothing, whether
/// it had something to store or a rotation of its own to make. The session
/// goes on under the second request's cookie: nobody asked for its end.
#[tokio::test]
async fn a_session_another_request_rotated_outlives_the_request_that_lost() {
    for slow in ["/wait-then-note", "/wait-then-regenerate"] {
        let (w, first, mut second) = rotated_while(slow).await;
        assert!(!first.cookie_set, "{slow}: no cookie for a row that moved");

        assert_eq!(w.get(&mut second, "/whoami").await, "user", "{slow}");
        let key = w.key(&mut second).await;
        assert_eq!(w.held(&alice()).await, vec![key], "{slow}");
        assert!(w.ends.told().is_empty(), "{slow}: nothing ended");
    }
}

/// The same with a request that signs out: that is a wish to end the
/// session, and the session ends under the key it moved to.
#[tokio::test]
async fn a_sign_out_ends_a_session_another_request_rotated_meanwhile() {
    let (w, _, mut second) = rotated_while("/wait-then-sign-out").await;
    assert!(w.held(&alice()).await.is_empty(), "not listed");
    assert_eq!(w.get(&mut second, "/whoami").await, "guest");
}

/// An impersonation begun on a session another request rotated meanwhile is
/// never stored and no cookie names it, so no entry of it stays, the target's
/// or the one under the administrator. The administrator's own session goes on
/// under the second request's cookie, with the one entry it has.
#[tokio::test]
async fn an_impersonation_begun_on_a_session_that_moved_leaves_no_entry() {
    let (w, first, mut second) = rotated_while("/wait-then-impersonate").await;
    assert!(!first.cookie_set, "nobody holds the impersonation");
    assert_eq!(w.held(&bob()).await, vec![], "the target's");
    assert_eq!(w.get(&mut second, "/whoami").await, "user");
    let own = w.key(&mut second).await;
    assert_eq!(w.held(&alice()).await, vec![own], "the administrator's");
}
