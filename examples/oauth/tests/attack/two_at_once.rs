//! Rule: whatever two requests of one browser do at once, a login begun for
//! `acme` signs in nobody of `globex`.

use crate::world::{ALICE, ASKED, Browser, GUEST, SIGNED_IN, two_tenants};
use axess::testing::orders::{Racer, Run, Turns, every_order};
use axess::testing::store_double::StoreOp;

/// The second login of a race: for the other tenant, and for none.
const SECOND_LOGINS: [&str; 2] = ["/login/globex", "/login"];

/// What a race ended in.
#[derive(Debug)]
struct Ended {
    /// What the first request was answered.
    answer: String,
    /// Who is signed in in the first tab, and in the second.
    who: [String; 2],
}

/// The rule, in every order. `reached` holds in one order at least, so the
/// request that matters was not refused before it came to the check.
fn hold(runs: &[Run<Ended>], reached: impl Fn(&str) -> bool) {
    let broken: Vec<_> = runs
        .iter()
        .filter(|run| run.outcome.who != [GUEST, GUEST])
        .collect();
    println!("{} orders, {} broken", runs.len(), broken.len());
    if let Some(first) = broken.first() {
        panic!("{} of {} orders, first: {first}", broken.len(), runs.len());
    }
    assert!(
        runs.iter().any(|run| reached(&run.outcome.answer)),
        "no order came to the check, such as {}",
        runs[0]
    );
}

fn browser(turns: &Turns) -> Browser {
    two_tenants(|store, registry| (store.before(turns.hook()), registry))
}

/// Opens both pages at once, then `then` in the first tab.
async fn race(turns: &Turns, browser: &Browser, pages: [String; 2], then: Option<&str>) -> Ended {
    let [one, other] = pages;
    let ((mut one, answer), (mut other, _)) =
        turns.race(browser.tab(one), browser.tab(other)).await;
    if let Some(page) = then {
        one.open(page).await;
    }
    Ended {
        answer,
        who: [one.body("/whoami").await, other.body("/whoami").await],
    }
}

/// The callback asks first; a second login starts in another tab while it
/// runs.
#[tokio::test]
async fn a_second_login_during_a_callback_that_asks_first() {
    for second in SECOND_LOGINS {
        let runs = every_order(|turns| async move {
            let mut browser = browser(&turns);
            let state = browser.body("/login/acme").await;
            let pages = [format!("/callback-then-ask/{state}"), second.into()];
            race(&turns, &browser, pages, Some("/confirm")).await
        })
        .await;
        hold(&runs, |answer| answer == ASKED);
    }
}

/// The second login starts while the user confirms, before it as well as
/// after it.
#[tokio::test]
async fn a_second_login_during_the_confirmation() {
    for second in SECOND_LOGINS {
        let runs = every_order(|turns| async move {
            let mut browser = browser(&turns);
            let state = browser.body("/login/acme").await;
            let asked = browser.body(&format!("/callback-then-ask/{state}")).await;
            assert_eq!(asked, ASKED);
            race(&turns, &browser, ["/confirm".into(), second.into()], None).await
        })
        .await;
        hold(&runs, is_wrong_tenant);
    }
}

/// The callback that signs in at once.
#[tokio::test]
async fn a_second_login_during_a_callback_that_signs_in() {
    for second in SECOND_LOGINS {
        let runs = every_order(|turns| async move {
            let mut browser = browser(&turns);
            let state = browser.body("/login/acme").await;
            let pages = [format!("/callback/{state}"), second.into()];
            race(&turns, &browser, pages, None).await
        })
        .await;
        assert!(
            runs.iter().any(writes_between),
            "the second login gets in while the callback runs"
        );
        hold(&runs, is_wrong_tenant);
    }
}

/// Whether the second request wrote between two writes of the first.
fn writes_between(run: &Run<Ended>) -> bool {
    let writes: Vec<_> = run
        .order
        .iter()
        .filter(|(_, op)| *op != StoreOp::Load)
        .map(|(racer, _)| *racer)
        .collect();
    let first = writes.iter().position(|racer| *racer == Racer::A);
    let last = writes.iter().rposition(|racer| *racer == Racer::A);
    let second = writes.iter().position(|racer| *racer == Racer::B);
    first < second && second < last
}

/// The control: a login that names no tenant signs her in.
#[tokio::test]
async fn the_second_logins_are_logins() {
    for login in SECOND_LOGINS {
        let mut browser = two_tenants(|store, registry| (store, registry));
        let state = browser.body(login).await;
        let answer = browser.body(&format!("/callback/{state}")).await;
        assert_eq!(answer, SIGNED_IN, "{login}");
        assert_eq!(browser.body("/whoami").await, ALICE, "{login}");
    }
}

/// The control: a sign-in in the second tab of a race is seen.
#[tokio::test]
async fn a_sign_in_in_the_second_tab_is_seen() {
    let runs = every_order(|turns| async move {
        let mut browser = browser(&turns);
        let state = browser.body("/login/globex").await;
        let pages = ["/whoami".into(), format!("/callback/{state}")];
        race(&turns, &browser, pages, None).await
    })
    .await;
    for run in &runs {
        assert_eq!(run.outcome.who[1], ALICE, "{run}");
    }
}

fn is_wrong_tenant(answer: &str) -> bool {
    answer.contains("cross-tenant")
}

/// The control: beside a page that only reads, a login for `acme` is refused
/// and one for `globex` signs in, in every order and on both ways in.
#[tokio::test]
async fn a_page_opened_during_the_callback() {
    for (tenant, who) in [("acme", GUEST), ("globex", ALICE)] {
        for (callback, answer, then) in [
            ("callback-then-ask", ASKED, Some("/confirm")),
            ("callback", SIGNED_IN, None),
        ] {
            let runs = every_order(|turns| async move {
                let mut browser = browser(&turns);
                let state = browser.body(&format!("/login/{tenant}")).await;
                let pages = [format!("/{callback}/{state}"), "/whoami".into()];
                race(&turns, &browser, pages, then).await
            })
            .await;
            for run in &runs {
                assert_eq!(run.outcome.who[0], who, "{tenant}, {callback}: {run}");
                if answer == ASKED || who == ALICE {
                    assert_eq!(run.outcome.answer, answer, "{tenant}, {callback}: {run}");
                } else {
                    assert!(is_wrong_tenant(&run.outcome.answer), "{callback}: {run}");
                }
            }
        }
    }
}
