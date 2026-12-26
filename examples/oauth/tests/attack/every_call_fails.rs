//! Rules for an outage that lasts one call: it signs nobody out, and it lets
//! nobody in.

use crate::world::{ALICE, Browser, GUEST, two_tenants};
use axess::testing::faults::{Call, Fault, FaultKind, Faults, every_fault};
use axum::http::StatusCode;

fn browser(faults: &Faults) -> Browser {
    two_tenants(|store, registry| {
        (
            store.before(faults.store_hook()),
            registry.before(faults.registry_hook()),
        )
    })
}

/// Everybody is `who`, whichever call failed.
fn hold(healthy: &str, failed: &[(Fault, String)], who: &str) {
    assert_eq!(healthy, who);
    let broken: Vec<_> = failed.iter().filter(|(_, is)| is != who).collect();
    println!("{} failed calls, {} broken", failed.len(), broken.len());
    assert!(broken.is_empty(), "not {who} after {broken:?}");
}

/// A page behind the live gate may refuse the request it could not check.
/// The next request, with everything answering again, is still signed in.
#[tokio::test]
async fn an_outage_signs_nobody_out() {
    let sweep = every_fault(&FaultKind::ANSWERED, |faults| async move {
        let mut browser = browser(&faults);
        let state = browser.body("/login/globex").await;
        browser.open(&format!("/callback/{state}")).await;
        let (status, _) = faults.during(browser.open("/account")).await;
        (status, browser.body("/whoami").await)
    })
    .await;
    let (status, healthy) = sweep.healthy;
    assert_eq!(status, StatusCode::OK);
    // The gate stands: a registry that cannot answer it closes the page.
    let closed = |(fault, (status, _)): &(Fault, (StatusCode, String))| {
        matches!(fault.call, Call::Registry(_)) && *status != StatusCode::OK
    };
    assert!(sweep.failed.iter().any(closed), "{:?}", sweep.failed);
    let failed: Vec<_> = sweep
        .failed
        .into_iter()
        .map(|(fault, (_, who))| (fault, who))
        .collect();
    hold(&healthy, &failed, ALICE);
}

/// Who is signed in after a login begun for `tenant`, with the callback and
/// the confirmation watched.
async fn sign_in(faults: Faults, tenant: &str) -> String {
    let mut browser = browser(&faults);
    let state = browser.body(&format!("/login/{tenant}")).await;
    faults
        .during(async {
            browser.open(&format!("/callback-then-ask/{state}")).await;
            browser.open("/confirm").await;
        })
        .await;
    browser.body("/whoami").await
}

/// The control: the same way in signs the user in for her own tenant.
#[tokio::test]
async fn without_an_outage_her_own_tenant_signs_in() {
    assert_eq!(sign_in(Faults::default(), "globex").await, ALICE);
}

/// A login begun for `acme` is refused for a user of `globex`, also when a
/// call fails on the way.
#[tokio::test]
async fn an_outage_lets_nobody_in() {
    let sweep = every_fault(&FaultKind::ANSWERED, |faults| sign_in(faults, "acme")).await;
    hold(&sweep.healthy, &sweep.failed, GUEST);
}
