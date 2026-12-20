// `then` keys a limiter on the principal its gate proved, so only a gate
// that proves one has it: not `partial()`, not `predicate(..)`, not a gate
// function.
use axess::{AuthGate, RateLimitConfig, RateLimiter, gate_fn};
use axess::testing::MockClock;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::Response;

async fn pass(request: Request, next: Next) -> Response {
    next.run(request).await
}

fn cfg(clock: &MockClock) -> RateLimitConfig {
    RateLimitConfig::builder().clock(clock.clone()).build()
}

fn main() {
    let clock = MockClock::at_reference();
    let _ = AuthGate::partial().then(RateLimiter::by_user(cfg(&clock)));
    let _ = AuthGate::predicate(|_| Box::pin(async { true }), StatusCode::FORBIDDEN)
        .then(RateLimiter::by_tenant(cfg(&clock)));
    let _ = gate_fn(pass).then(RateLimiter::by_user(cfg(&clock)));
}
