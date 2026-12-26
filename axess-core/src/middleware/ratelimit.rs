//! Sliding-window rate limiting, as gates whose key is their type.
//!
//! A [`RateLimiter`] is built from a [`RateLimitConfig`] by the constructor
//! that names its key. A limiter that cannot read its key at a level does
//! not compile there.
//!
//! # Keys
//!
//! | Constructor | Keys on | Attaches |
//! |-------------|---------|----------|
//! | [`RateLimiter::by_client_address`] | the client address the stack's edge resolved | at any level, under any edge |
//! | [`RateLimiter::by_peer`] | the IP address of the connection's peer | at any level, under an edge whose peer has one |
//! | [`RateLimiter::by_user`], [`RateLimiter::by_tenant`] | the signed-in user, or its tenant | inside an authenticating gate (`AuthGate::then`), or directly at a level inside the session |
//! | [`RateLimiter::by_header`] | the signed-in user and a slot the header selects | as `by_user` |
//! | [`RateLimiter::by_key`] | what the application's function answers | at the level the function names |
//! | [`RateLimiter::by_login_identifier`] | the identifier the login handler's own body value names | a login handler, through [`LoginHandlers::limit_logins`] |
//! | `RateLimiter::by_service_caller` | the name an internal caller's secret was configured under | under `stack.service_secrets(..)` (feature `service-secret`) |
//! | `RateLimiter::by_bearer_workload` | a bearer token's issuer and subject | under `stack.bearer_tokens(..)` (feature `bearer`) |
//! | [`RateLimiter::by_workload`] | the resolved workload's tenant and id | under `stack.workloads(..)` |
//!
//! A key the limiter cannot read from a request (a user-keyed limiter met by
//! a guest, a login value that names no identifier, a bearer request with
//! no token, a workload request that resolves no workload) falls into a
//! per-address bucket, keyed on the client address the edge resolved: never
//! a 500, and never one bucket every such request shares.
//!
//! # Login routes: the per-account limit
//!
//! A per-address limit does not stop an attacker who rotates addresses from
//! locking an account out. Give every login route a per-account limit beside
//! its per-address one.
//!
//! The handler takes its body as [`LimitedLogin<B>`], `B` its own body
//! extractor, whose value names its identifier through [`LoginIdentified`].
//! The body is read once, and the limit counts the name the handler logs in.
//! Route the handler with [`limit_logins`](LoginHandlers::limit_logins):
//!
//! ```rust
//! use axess_core::middleware::ratelimit::{
//!     LimitedLogin, LoginHandlers, LoginIdentified, RateLimitConfig, RateLimiter,
//! };
//! use axess_core::stack::MethodGates;
//! use axum::{Json, http::StatusCode, routing::post};
//! use std::{borrow::Cow, time::Duration};
//!
//! #[derive(serde::Deserialize)]
//! struct LoginForm {
//!     username: String,
//!     password: String,
//! }
//!
//! impl LoginIdentified for LoginForm {
//!     fn login_identifier(&self) -> Option<Cow<'_, str>> {
//!         Some(Cow::Borrowed(&self.username))
//!     }
//!     fn fold(normalised: String) -> String {
//!         normalised
//!     }
//! }
//!
//! async fn login(LimitedLogin(Json(form)): LimitedLogin<Json<LoginForm>>) -> StatusCode {
//!     // ... sign `form.username` in with `form.password`.
//!     StatusCode::UNAUTHORIZED
//! }
//!
//! # #[cfg(not(feature = "testing"))]
//! # fn main() {}
//! # #[cfg(feature = "testing")]
//! # #[tokio::main]
//! # async fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # use axess_core::stack::{AuthStack, Sessionless, Stacked};
//! # use axess_core::testing::{fixtures::TEST_PEER, test_edge};
//! # use axum::{Router, body::Body, http::Request};
//! # use tower::ServiceExt;
//! let limit = |max| {
//!     RateLimitConfig::builder().max_requests(max).window(Duration::from_secs(60)).build()
//! };
//! let per_login = RateLimiter::by_login_identifier(limit(2), 16 * 1024);
//! let route = post(login.limit_logins(per_login))
//!     .gate_routes(RateLimiter::by_client_address(limit(20)));
//! # let routes: Router<Stacked<Sessionless>> = Router::new().route("/login", route);
//! # let app = AuthStack::new((), test_edge()).edge(routes).serve().into_test_router(TEST_PEER);
//! # for (username, status) in [("alice", 401), ("Alice", 401), ("alice", 429), ("bob", 401)] {
//! #     let body = format!(r#"{{ "username": "{username}", "password": "guess" }}"#);
//! #     let request = Request::post("/login")
//! #         .header("Content-Type", "application/json")
//! #         .body(Body::from(body))?;
//! #     assert_eq!(app.clone().oneshot(request).await?.status().as_u16(), status);
//! # }
//! # Ok(())
//! # }
//! ```
//!
//! - The identifier is normalised (Unicode NFKC, lowercase, invisible format
//!   characters removed), so `Alice`, `alice` and a spelling with a
//!   zero-width character share a bucket. A store that folds more (the dots
//!   of an address's local part) does so in [`LoginIdentified::fold`].
//! - A serde map has no impl, as axess cannot know which key is the
//!   identifier: wrap it in a type of your own with `#[serde(transparent)]`.
//! - A body the extractor refuses, and a value that names no identifier, are
//!   limited per client address, with one warning per route for each cause.
//! - The body is held to the constructor's `body_limit`; a body over any
//!   length limit beneath the wrapper is answered 413.
//! - In a multi-tenant application use
//!   [`RateLimiter::by_login_identifier_in_tenant`]. Its function names the
//!   tenant from the request head ([`LoginKeyRequest::host`],
//!   [`LoginKeyRequest::path_param`]), never the body, so one identifier in
//!   two tenants is two buckets. A login whose tenant it cannot name keys on
//!   the identifier alone, across tenants.
//!
//! Every bucket key starts with its kind (`ip:`, `user:`, `login:`), so an
//! identifier that spells another kind's key gets its own bucket.
//!
//! # Memory bound
//!
//! No one identity can create more than a few buckets:
//!
//! - A bucket key has a fixed maximum length; a longer key is cut and ends
//!   in a digest of the whole, so long keys sharing a prefix stay apart.
//! - An IPv6 client is keyed by its prefix under
//!   [`Edge::ipv6_grouping`](crate::stack::Edge::ipv6_grouping) (a /64 by
//!   default), as the login throttle and the device fingerprint are.
//! - A header value selects one of 16 sub-buckets of its user, each with
//!   the whole limit; a request without the header has one more.
//!
//! The table as a whole is bounded:
//!
//! - It holds at most 262,144 buckets. While it is full, a request whose key
//!   has no bucket is answered 429; existing buckets are unaffected and none
//!   is evicted.
//! - A bucket is dropped two windows after its window began. A sweep runs
//!   once per sweep interval (an eighth of the window, at least one second),
//!   on the first request that sees the interval elapsed. A bucket whose
//!   window starts in the future (the clock stepped back) is re-anchored at
//!   the next sweep.
//! - Each IPv4 /24, and each IPv6 prefix 16 bits shorter than the grouping
//!   (a /48 by default), holds at most 1,024 live buckets. New clients past
//!   that share the prefix's overflow bucket.
//! - Once the table is three quarters full, a login identifier with no
//!   bucket goes into one of 1,024 login overflow buckets, chosen by a
//!   SHA-256 digest of the identifier. Callers inventing identifiers cannot
//!   fill the table or choose a bucket, and every origin naming one account
//!   shares its budget.
//!
//! The table has 16 to 64 shards, chosen by a keyed hash of the bucket key,
//! each behind its own lock; a sweep holds one shard at a time. Finding an
//! existing bucket allocates nothing, except that the login-identifier
//! limiter normalises the identifier into a new string first.
//!
//! The remaining-requests header (`x-ratelimit-remaining`) is sent only for
//! buckets one caller owns (address, user, header); a login-identifier,
//! tenant or shared bucket would tell the caller how many attempts others
//! made.
//!
//! # Window
//!
//! Each key keeps a count for the current fixed window and the one before.
//! A request is admitted when the previous count, weighted by how much of it
//! still overlaps the trailing window, plus the current count leaves room, so
//! a burst at a window boundary leaves no second allowance at once. The weight
//! takes the previous requests as spread evenly over their window: where all
//! came at its end, the allowance that comes back during the next one can bring
//! a trailing window to twice the limit, and never past it.
//!
//! # Time
//!
//! Window starts and sweeps read the clock given to
//! [`RateLimitConfigBuilder::clock`], so a test advances a mock clock past
//! the window instead of sleeping.
//!
//! # Layered rate limiting
//!
//! The buckets are per process. Combine per-address, per-account and
//! per-user limits here with a gateway that limits across instances.

use axess_clock::{Clock, SystemClock};
use axess_rng::{SecureRng, SystemRng};
use std::{sync::Arc, time::Duration};

mod bucket_key;
mod key_data;
mod keys;
mod limiter;
pub(crate) mod login;
mod request_address;
mod sealed;
mod store;
mod then;

pub use limiter::{KeyRequest, RateLimited, RateLimiter, limit_key};
pub use login::{
    LimitedLogin, LimitedLoginRejection, LoginHandlers, LoginIdentified, LoginKeyRequest,
};
pub use then::Then;

// ── Configuration ────────────────────────────────────────────────────────────

/// What a limiter counts with, beside its key: the limit, the window,
/// `Retry-After`, the clock, the random source of the log fingerprints and
/// the metric sinks. Built with [`RateLimitConfig::builder`], and handed to
/// the [`RateLimiter`] constructor that names the key.
#[derive(Clone)]
pub struct RateLimitConfig {
    max_requests: u32,
    window: Duration,
    retry_after: bool,
    clock: Arc<dyn Clock>,
    rng: Arc<dyn SecureRng>,
    metrics: Option<Arc<dyn crate::metrics::RequestGuardMetrics>>,
}

impl std::fmt::Debug for RateLimitConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RateLimitConfig")
            .field("max_requests", &self.max_requests)
            .field("window", &self.window)
            .field("retry_after", &self.retry_after)
            .finish_non_exhaustive()
    }
}

/// Builder for [`RateLimitConfig`].
pub struct RateLimitConfigBuilder {
    max_requests: u32,
    window: Duration,
    retry_after: bool,
    clock: Arc<dyn Clock>,
    rng: Arc<dyn SecureRng>,
}

impl std::fmt::Debug for RateLimitConfigBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RateLimitConfigBuilder")
            .field("max_requests", &self.max_requests)
            .field("window", &self.window)
            .finish_non_exhaustive()
    }
}

impl RateLimitConfig {
    /// Start building a new configuration.
    pub fn builder() -> RateLimitConfigBuilder {
        RateLimitConfigBuilder {
            max_requests: 100,
            window: Duration::from_secs(60),
            retry_after: true,
            clock: Arc::new(SystemClock),
            rng: Arc::new(SystemRng),
        }
    }

    /// The configuration with the metric sinks attached; a limiter built from
    /// it reports the request-guard concern (`rate_limit_allowed`,
    /// `rate_limit_rejected`).
    #[must_use]
    pub fn with_metrics(mut self, metrics: crate::metrics::MetricSinks) -> Self {
        self.metrics = Some(metrics.guard);
        self
    }

    /// Requests admitted per window.
    pub fn max_requests(&self) -> u32 {
        self.max_requests
    }

    /// The length of the trailing window the limit applies to.
    pub fn window(&self) -> Duration {
        self.window
    }
}

impl RateLimitConfigBuilder {
    /// Maximum requests per window (default: 100).
    pub fn max_requests(mut self, n: u32) -> Self {
        self.max_requests = n;
        self
    }

    /// Window duration (default: 60 s).
    pub fn window(mut self, d: Duration) -> Self {
        self.window = d;
        self
    }

    /// Include `Retry-After` header in 429 responses (default: `true`).
    pub fn retry_after(mut self, enabled: bool) -> Self {
        self.retry_after = enabled;
        self
    }

    /// Time source (default: [`SystemClock`]).
    pub fn clock(mut self, clock: impl Clock) -> Self {
        self.clock = Arc::new(clock);
        self
    }

    /// Random source for the log-fingerprint key (default: [`SystemRng`]).
    pub fn rng(mut self, rng: impl SecureRng) -> Self {
        self.rng = Arc::new(rng);
        self
    }

    /// Consume the builder and produce a [`RateLimitConfig`].
    ///
    /// # Panics
    ///
    /// Panics if `max_requests` is zero or `window` is zero.
    pub fn build(self) -> RateLimitConfig {
        assert!(
            self.max_requests > 0,
            "RateLimitConfig: max_requests must be > 0"
        );
        assert!(
            !self.window.is_zero(),
            "RateLimitConfig: window must be > 0"
        );
        // Warn on suspicious configurations that are unlikely to be intentional.
        if should_warn_very_low_max_requests(self.max_requests) {
            tracing::warn!(
                max_requests = self.max_requests,
                "RateLimitConfig: very low max_requests; consider at least 5 to avoid blocking legitimate users"
            );
        }
        if should_warn_very_long_window(self.window) {
            tracing::warn!(
                window_secs = self.window.as_secs(),
                "RateLimitConfig: window exceeds 1 hour; long windows increase memory usage per bucket"
            );
        }
        RateLimitConfig {
            max_requests: self.max_requests,
            window: self.window,
            retry_after: self.retry_after,
            clock: self.clock,
            rng: self.rng,
            metrics: None,
        }
    }
}

/// Whether the builder should emit the "very low max_requests" warning.
fn should_warn_very_low_max_requests(max_requests: u32) -> bool {
    max_requests < 5
}

/// Whether the builder should emit the "window exceeds 1 hour" warning.
fn should_warn_very_long_window(window: std::time::Duration) -> bool {
    window > std::time::Duration::from_secs(3600)
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests;
