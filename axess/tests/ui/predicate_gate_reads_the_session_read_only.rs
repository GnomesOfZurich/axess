// A predicate gate hands its test the session read only: the test is a
// function of `&ReadOnlySession`, which has no writes, so a test that takes
// `AuthSession` to write the session builds no gate, on a route or in the
// guarded slot, where it would run before CSRF.
use axess::{AuthGate, AuthSession};
use axum::http::StatusCode;

fn main() {
    let _ = AuthGate::predicate(
        |session: &AuthSession| {
            Box::pin(async move {
                session.clear().await;
                true
            })
        },
        StatusCode::FORBIDDEN,
    );
}
