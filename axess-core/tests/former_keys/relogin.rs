//! A user who logs in again through the provider in a browser that is signed
//! in already: the session's earlier key keeps its registry entry for as long
//! as its row is stored, and not longer.

use crate::memory::memory;
use crate::scenarios::{self, RELOGINS};
use crate::world::Browser;

/// Another tab asks something between the login and its response: it is
/// served, and the login stands. So it is where the provider names the same
/// session of its own in both logins, and where the browser's session has had
/// another key since the first.
#[tokio::test]
async fn a_request_beside_a_login_again_does_not_end_the_session() {
    for (sid, rotated) in RELOGINS {
        scenarios::a_request_beside_a_login_again(&memory(), sid, rotated).await;
    }
}

/// The provider names the same session of its own for a login in another
/// browser: the first browser's session ends with that login, as before.
#[tokio::test]
async fn a_login_of_the_same_sid_elsewhere_ends_the_first() {
    let w = memory();
    let (mut first, mut second) = (Browser::default(), Browser::default());
    w.oauth_login(&mut first, "idp-session").await;
    w.oauth_login(&mut second, "idp-session").await;
    assert_eq!(w.get(&mut first, "/whoami").await, "guest");
    assert_eq!(w.get(&mut second, "/whoami").await, "user");
}

/// Another tab rotates the session between the login and its response: the
/// login holds the row, so the rotation comes to nothing, and the browser is
/// signed in by the login, under one entry.
#[tokio::test]
async fn a_rotation_beside_a_login_again_leaves_the_login() {
    let w = memory();
    let mut here = Browser::default();
    w.oauth_login(&mut here, "-").await;
    let mut tab = here.clone();
    tokio::join!(w.get(&mut here, "/held-oauth/-"), async {
        w.gate.until_entered().await;
        w.get(&mut tab, "/rotate").await;
        w.gate.open();
    });
    assert_eq!(w.get(&mut here, "/whoami").await, "user");
    assert_eq!(w.held().await, [w.key(&mut here).await]);
}

/// Another tab rotates the session before the login holds its row: the login
/// is refused, and the tab stays signed in.
#[tokio::test]
async fn a_login_again_does_not_end_the_session_another_tab_rotated() {
    let w = memory();
    let mut here = Browser::default();
    w.oauth_login(&mut here, "-").await;
    let mut tab = here.clone();
    let (answer, ()) = tokio::join!(w.get(&mut here, "/late-oauth/-"), async {
        w.gate.until_entered().await;
        assert_eq!(w.get(&mut tab, "/rotate").await, "rotated");
        w.gate.open();
    });
    assert!(answer.starts_with("refused"), "{answer}");
    assert_eq!(w.get(&mut tab, "/whoami").await, "user");
    assert_eq!(w.held().await, [w.key(&mut tab).await]);
}

/// A login again that is refused signs the browser out and leaves no entry
/// of either key.
#[tokio::test]
async fn a_refused_login_again_leaves_no_entry() {
    let w = memory();
    let mut here = Browser::default();
    w.oauth_login(&mut here, "-").await;
    w.identity.arm_record_event_failure();
    let answer = w.get(&mut here, "/oauth/-").await;
    assert!(answer.starts_with("refused"), "{answer}");
    assert_eq!(w.get(&mut here, "/whoami").await, "guest");
    assert!(w.held().await.is_empty());
}
