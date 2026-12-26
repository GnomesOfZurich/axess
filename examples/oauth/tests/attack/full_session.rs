//! Rule: what the application keeps in the session changes nothing about who
//! may sign in, whatever its size.
//!
//! The session's custom data is limited to 64 KiB by default, counted with
//! its keys and with what the login keeps there. An edit that would go past
//! the limit is refused, so a session is only past it when it was stored
//! under a higher one: before a deployment lowered it, or by another part of
//! the application.

use crate::world::{ALICE, ASKED, Browser, GUEST, two_tenants};

const BELOW: [usize; 3] = [0, 60_000, 64_000];
const ABOVE: [usize; 2] = [65_536, 70_000];

/// A browser that began a login for `tenant` and came back from the provider.
async fn asked(tenant: &str) -> Browser {
    let mut browser = two_tenants(|store, registry| (store, registry));
    let state = browser.body(&format!("/login/{tenant}")).await;
    let asked = browser.body(&format!("/callback-then-ask/{state}")).await;
    assert_eq!(asked, ASKED);
    browser
}

/// Who is signed in after a login begun for `tenant` and confirmed with
/// `bytes` of the application's own in the stored session.
async fn sign_in(tenant: &str, bytes: usize) -> String {
    let mut browser = asked(tenant).await;
    browser.keep_under_an_earlier_limit(bytes).await;
    browser.open("/confirm").await;
    browser.body("/whoami").await
}

/// A login begun for `acme` is refused below the limit and above it.
#[tokio::test]
async fn a_full_session_lets_nobody_in() {
    let mut let_in = Vec::new();
    for bytes in BELOW.into_iter().chain(ABOVE) {
        if sign_in("acme", bytes).await != GUEST {
            let_in.push(bytes);
        }
    }
    assert!(
        let_in.is_empty(),
        "let in with {let_in:?} bytes in the session"
    );
}

/// The same, where the confirmation itself tries to fill the session.
#[tokio::test]
async fn a_confirmation_that_fills_the_session_lets_nobody_in() {
    let mut let_in = Vec::new();
    for bytes in BELOW.into_iter().chain(ABOVE) {
        let mut browser = asked("acme").await;
        browser.open(&format!("/confirm-keeping/{bytes}")).await;
        if browser.body("/whoami").await != GUEST {
            let_in.push(bytes);
        }
    }
    assert!(let_in.is_empty(), "let in while keeping {let_in:?} bytes");
}

/// The control: below the limit the user's own tenant signs in.
#[tokio::test]
async fn a_session_below_the_limit_signs_in() {
    for bytes in BELOW {
        assert_eq!(sign_in("globex", bytes).await, ALICE, "{bytes} bytes");
    }
}

/// The control of the confirmation that keeps something itself.
#[tokio::test]
async fn a_confirmation_that_keeps_less_signs_in() {
    for bytes in BELOW {
        let mut browser = asked("globex").await;
        browser.open(&format!("/confirm-keeping/{bytes}")).await;
        assert_eq!(browser.body("/whoami").await, ALICE, "{bytes} bytes");
    }
}

/// The control: the sizes do lie on both sides of the limit. The application
/// keeps what is below it, and refuses the edit that goes past it.
#[tokio::test]
async fn the_sizes_lie_on_both_sides_of_the_limit() {
    for (bytes, answer) in BELOW
        .map(|bytes| (bytes, "kept"))
        .into_iter()
        .chain(ABOVE.map(|bytes| (bytes, "refused")))
    {
        let mut browser = asked("acme").await;
        let kept = browser.body(&format!("/keep/{bytes}")).await;
        assert_eq!(kept, answer, "{bytes} bytes");
        let kept = if answer == "kept" { bytes } else { 0 };
        assert_eq!(browser.body("/kept").await, kept.to_string());
    }
}
