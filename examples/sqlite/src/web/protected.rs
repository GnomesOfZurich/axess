//! Protected routes; accessible only to fully authenticated users.

use crate::web::app::AppState;
use crate::web::auth;
use crate::web::csrf_hidden_input;
use axess::authn::{AuthnScope, FactorKind, FactorStore};
use axess::csrf::CsrfFormToken;
use axess::prelude::*;
use axess::{App, AuthGate, AuthSession, Guarded, RateLimiter, Stacked, limit_key};
use axum::{
    Router,
    response::{Html, IntoResponse},
    routing::{get, post},
};

/// Build the sub-router for protected routes.
///
/// All routes are gated by `AuthGate::authenticated()`; unauthenticated
/// requests are redirected to `/login`.
///
/// `limit` is the rate limiter for the one route here that checks a password
/// (`POST /setup-totp`), keyed on the client address; it runs inside the
/// guard, so guests are turned away before they use up any of its budget.
pub fn router(limit: RateLimiter<limit_key::ClientAddress>) -> Router<Stacked<Guarded, AppState>> {
    Router::new()
        .route("/dashboard", get(dashboard))
        .route(
            "/setup-totp",
            get(auth::setup_totp_page).merge(post(auth::post_setup_totp.gate(limit))),
        )
        .gate_routes(AuthGate::authenticated().redirect_to("/login", "next"))
}

/// GET /dashboard; requires authentication.
pub async fn dashboard(
    session: AuthSession,
    App(state): App<AppState>,
    csrf: CsrfFormToken,
) -> impl IntoResponse {
    let user_id = session.user_id().await;
    let tenant_id = session.tenant_id().await;
    let user_display = user_id
        .as_ref()
        .map(|id| id.to_string())
        .unwrap_or_else(|| "unknown".to_string());

    // Ask the FactorStore whether a TOTP factor is already enrolled for this
    // user. Demonstrates `load_factor` and keeps the dashboard truthful: an
    // already-enrolled user sees a status note instead of a stale enrollment
    // link.
    let totp_enrolled = match (user_id, tenant_id) {
        (Some(user_id), Some(tenant_id)) => {
            let scope = AuthnScope::User { tenant_id, user_id };
            state
                .backend
                .load_factor(&scope, FactorKind::Totp)
                .await
                .ok()
                .flatten()
                .is_some()
        }
        _ => false,
    };

    let totp_block = if totp_enrolled {
        "<li>TOTP is enrolled. Log out and back in to exercise the second factor.</li>".to_string()
    } else {
        r#"<li><a href="/setup-totp">Enroll TOTP (two-factor authentication)</a></li>"#.to_string()
    };

    let csrf_input = csrf_hidden_input(&csrf);

    Html(format!(
        r#"<!doctype html>
<html><head><title>Dashboard</title></head><body>
<h1>Welcome, {user_display}!</h1>
<p>You are authenticated.</p>
<ul>
  {totp_block}
</ul>
<form method="POST" action="/logout">
  {csrf_input}
  <button type="submit">Logout</button>
</form>
</body></html>"#
    ))
}
