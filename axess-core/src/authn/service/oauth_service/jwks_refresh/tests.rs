//! The refresh ticker under a stall: one run after unblocking, not one per
//! missed tick; an interval below the floor, which runs at the floor's rate;
//! a source read anew at every pass; and the loop over the live registry
//! that a built service starts, which follows a reload and a removal.

use super::spawn_refresh_loop;
use axess_factors::oauth::{
    DpopSigner, OAuthClaims, OAuthError, OAuthProvider, RefreshOutcome, UserInfoClaims,
};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::Notify;

/// A provider whose `refresh_jwks` counts its runs and, while `blocked`,
/// waits for `gate`.
struct Counting {
    name: Arc<str>,
    runs: Arc<AtomicUsize>,
    blocked: Arc<AtomicBool>,
    gate: Arc<Notify>,
}

impl OAuthProvider for Counting {
    fn name(&self) -> &Arc<str> {
        &self.name
    }
    fn issuer(&self) -> Option<&str> {
        Some("https://idp.example.com")
    }
    fn scopes(&self) -> &[String] {
        &[]
    }
    fn ceremony_timeout(&self) -> Duration {
        Duration::from_secs(600)
    }
    fn binds_to_dpop(&self) -> bool {
        false
    }
    fn refresh_token_unchecked<'a>(
        &'a self,
        _: &'a str,
        _: Option<&'a str>,
        _: Option<DpopSigner<'a>>,
    ) -> Pin<Box<dyn Future<Output = Result<RefreshOutcome, OAuthError>> + Send + 'a>> {
        Box::pin(async { Err(OAuthError::Config("counting".into())) })
    }
    fn exchange_code<'a>(
        &'a self,
        _: &'a str,
        _: String,
        _: String,
        _: Option<DpopSigner<'a>>,
    ) -> Pin<Box<dyn Future<Output = Result<OAuthClaims, OAuthError>> + Send + 'a>> {
        Box::pin(async { Err(OAuthError::Config("counting".into())) })
    }
    fn fetch_userinfo_unchecked<'a>(
        &'a self,
        _: &'a str,
        _: Option<DpopSigner<'a>>,
    ) -> Pin<Box<dyn Future<Output = Result<UserInfoClaims, OAuthError>> + Send + 'a>> {
        Box::pin(async { Err(OAuthError::Config("counting".into())) })
    }
    fn refresh_jwks<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<(), OAuthError>> + Send + 'a>> {
        Box::pin(async move {
            self.runs.fetch_add(1, Ordering::SeqCst);
            if self.blocked.load(Ordering::SeqCst) {
                self.gate.notified().await;
            }
            Ok(())
        })
    }
}

/// A refresh that stalls across five intervals is followed by exactly one
/// run once it is unblocked (the one tick that was due), then the normal
/// spacing resumes; the five missed ticks do not fire back to back against
/// the IdP.
#[tokio::test(start_paused = true)]
async fn a_stall_across_five_intervals_is_followed_by_one_run_not_five() {
    let runs = Arc::new(AtomicUsize::new(0));
    let blocked = Arc::new(AtomicBool::new(true));
    let gate = Arc::new(Notify::new());
    let provider: Arc<dyn OAuthProvider> = Arc::new(Counting {
        name: Arc::from("counting"),
        runs: runs.clone(),
        blocked: blocked.clone(),
        gate: gate.clone(),
    });
    // The floor: a shorter interval is raised to it.
    let interval = axess_factors::oidc::MIN_JWKS_REFRESH_INTERVAL;
    let refresh_loop = spawn_refresh_loop(move || vec![provider.clone()], interval);

    tokio::time::sleep(interval + Duration::from_millis(1)).await;
    assert_eq!(
        runs.load(Ordering::SeqCst),
        1,
        "the first run started and is blocked"
    );

    tokio::time::sleep(interval * 5).await;
    assert_eq!(
        runs.load(Ordering::SeqCst),
        1,
        "still blocked, nothing else ran"
    );

    blocked.store(false, Ordering::SeqCst);
    gate.notify_one();
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert_eq!(
        runs.load(Ordering::SeqCst),
        2,
        "exactly one run follows the stall, not one per missed tick"
    );
    tokio::time::sleep(interval / 2).await;
    assert_eq!(
        runs.load(Ordering::SeqCst),
        2,
        "and the spacing is the interval again"
    );

    tokio::time::sleep(interval).await;
    assert_eq!(
        runs.load(Ordering::SeqCst),
        3,
        "the next run is one interval later"
    );
    drop(refresh_loop);
}

/// An interval below the providers' refresh debounce runs at the debounce's
/// rate, with a warning: a 1 ms interval refreshes once a minute, not once a
/// millisecond.
#[tokio::test(start_paused = true)]
async fn an_interval_below_the_floor_runs_at_the_floors_rate() {
    let capture = axess_testing::mock_tracing::TracingCapture::install();
    let runs = Arc::new(AtomicUsize::new(0));
    let provider: Arc<dyn OAuthProvider> = Arc::new(Counting {
        name: Arc::from("counting"),
        runs: runs.clone(),
        blocked: Arc::new(AtomicBool::new(false)),
        gate: Arc::new(Notify::new()),
    });
    let floor = axess_factors::oidc::MIN_JWKS_REFRESH_INTERVAL;
    let refresh_loop = spawn_refresh_loop(move || vec![provider.clone()], Duration::from_millis(1));

    tokio::time::sleep(floor - Duration::from_millis(1)).await;
    assert_eq!(
        runs.load(Ordering::SeqCst),
        0,
        "nothing runs before the floor"
    );
    tokio::time::sleep(Duration::from_millis(2)).await;
    assert_eq!(runs.load(Ordering::SeqCst), 1, "one run at the floor");
    tokio::time::sleep(floor).await;
    assert_eq!(runs.load(Ordering::SeqCst), 2, "the next one floor later");
    assert!(
        capture.contains_at_level(tracing::Level::WARN, "below the floor"),
        "{:?}",
        capture.events()
    );
    refresh_loop.abort();
}

/// The floor itself is an interval the caller may ask for, without a warning.
#[tokio::test(start_paused = true)]
async fn an_interval_at_the_floor_is_taken_without_a_warning() {
    let capture = axess_testing::mock_tracing::TracingCapture::install();
    let floor = axess_factors::oidc::MIN_JWKS_REFRESH_INTERVAL;
    spawn_refresh_loop(Vec::new, floor).abort();
    assert!(capture.events().is_empty(), "{:?}", capture.events());
}

/// The task a service owns ends with it: once dropped, no pass follows.
#[tokio::test(start_paused = true)]
async fn a_dropped_task_refreshes_no_more() {
    let runs = Arc::new(AtomicUsize::new(0));
    let provider = counting("sso", &runs);
    let interval = axess_factors::oidc::MIN_JWKS_REFRESH_INTERVAL;
    let task = super::JwksRefreshTask::start(move || vec![provider.clone()], interval)
        .expect("a runtime is running");
    tokio::time::sleep(interval + Duration::from_millis(1)).await;
    assert_eq!(runs.load(Ordering::SeqCst), 1);

    drop(task);

    tokio::time::sleep(interval * 3).await;
    assert_eq!(runs.load(Ordering::SeqCst), 1);
}

/// A provider whose refreshes are counted in `runs` and never block.
fn counting(name: &str, runs: &Arc<AtomicUsize>) -> Arc<dyn OAuthProvider> {
    Arc::new(Counting {
        name: Arc::from(name),
        runs: Arc::clone(runs),
        blocked: Arc::new(AtomicBool::new(false)),
        gate: Arc::new(Notify::new()),
    })
}

/// Every pass asks its source for the providers anew, so a loop over the
/// live registry refreshes the providers the registry holds at that pass: a
/// provider replaced between two passes is not refreshed by the second.
#[tokio::test(start_paused = true)]
async fn every_pass_refreshes_the_providers_its_source_holds_then() {
    let first_runs = Arc::new(AtomicUsize::new(0));
    let second_runs = Arc::new(AtomicUsize::new(0));
    let first = counting("first", &first_runs);
    let second = counting("second", &second_runs);
    let replaced = Arc::new(AtomicBool::new(false));
    let source_replaced = replaced.clone();
    let interval = axess_factors::oidc::MIN_JWKS_REFRESH_INTERVAL;
    let refresh_loop = spawn_refresh_loop(
        move || {
            if source_replaced.load(Ordering::SeqCst) {
                vec![second.clone()]
            } else {
                vec![first.clone()]
            }
        },
        interval,
    );

    tokio::time::sleep(interval + Duration::from_millis(1)).await;
    assert_eq!(first_runs.load(Ordering::SeqCst), 1);
    assert_eq!(second_runs.load(Ordering::SeqCst), 0);

    replaced.store(true, Ordering::SeqCst);
    tokio::time::sleep(interval).await;
    assert_eq!(
        first_runs.load(Ordering::SeqCst),
        1,
        "the replaced provider is not refreshed"
    );
    assert_eq!(
        second_runs.load(Ordering::SeqCst),
        1,
        "the provider the source holds now is"
    );
    refresh_loop.abort();
}

/// The loop a built service starts: its source is the live registry, built
/// once as the builder builds it. A provider reloaded between two passes is
/// refreshed in its new form at the second, and a provider removed between
/// them is not refreshed again.
#[tokio::test(start_paused = true)]
async fn the_loop_over_the_live_registry_follows_a_reload_and_a_removal() {
    let slot = crate::federation::oauth::OAuthRegistrySlot::default();
    let old_runs = Arc::new(AtomicUsize::new(0));
    let new_runs = Arc::new(AtomicUsize::new(0));
    let gone_runs = Arc::new(AtomicUsize::new(0));
    let name: Arc<str> = Arc::from("sso");
    let gone: Arc<str> = Arc::from("gone");
    slot.set(&name, counting("sso", &old_runs), None);
    slot.set(&gone, counting("gone", &gone_runs), None);
    let interval = axess_factors::oidc::MIN_JWKS_REFRESH_INTERVAL;
    let refresh_loop =
        super::JwksRefreshTask::start(super::live_providers(slot.handle(), None), interval)
            .expect("a runtime is running");

    tokio::time::sleep(interval + Duration::from_millis(1)).await;
    assert_eq!(old_runs.load(Ordering::SeqCst), 1);
    assert_eq!(gone_runs.load(Ordering::SeqCst), 1);

    slot.set(&name, counting("sso", &new_runs), None);
    slot.remove(&gone);
    tokio::time::sleep(interval).await;
    assert_eq!(
        new_runs.load(Ordering::SeqCst),
        1,
        "the reloaded provider is refreshed"
    );
    assert_eq!(
        old_runs.load(Ordering::SeqCst),
        1,
        "the provider it replaced is not"
    );
    assert_eq!(
        gone_runs.load(Ordering::SeqCst),
        1,
        "nor is the removed one"
    );
    drop(refresh_loop);
}
