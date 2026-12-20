//! The wiring the *Getting started* chapter walks through.
//!
//! The chapter includes the region between the ANCHOR comments, so the
//! code on that page is this code. Keep them in step by never editing
//! the chapter's block directly.

// ANCHOR: wiring
use axess::authn::{
    AuthnService, FactorCredential, FactorOutcome, LockoutPolicy, LoginOutcome, RequestAudit,
    RequestAuthnService,
};
use axess::client_address::TrustedProxies;
use axess::prelude::*;
use axess::profile::{ProfileValues, SecurityProfile};
use axess::{
    App, AuthSession, AuthStack, Clock, Edge, InMemoryBackend, LimitedLogin, LoginIdentified,
    MemorySessionRegistry, MemorySessionStore, RateLimitConfig, RateLimiter, SecureRng,
    SessionOnly, SigningKey, Stacked, SystemClock, SystemRng,
};
use axess_example_dev_env::{secure_cookies, serve_beside};
use axum::Json;
use axum::routing::{MethodRouter, post};
use axum::{Router, http::StatusCode, response::IntoResponse, routing::get};
use serde::Deserialize;
use std::{borrow::Cow, sync::Arc, time::Duration};

/// The profile the application runs under: the strict one, the values a
/// deployment that holds money or regulated data runs with.
const PROFILE: SecurityProfile = SecurityProfile::Strict;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 0. The profile's values, for the service and the sessions below.
    //    The README says why the strict one;
    //    `docs/production/strict-profile.md` names each value.
    let strict = PROFILE.values();

    // 1. Backend -- one type implements both IdentityStore and FactorStore.
    //    Its lockout policy is the profile's, which the service built under
    //    the profile serves as it stands.
    let backend = InMemoryBackend::new()
        .with_lockout_policy(strict.lockout_policy(LockoutPolicy::default()))
        .with_default_tenant("default", "Default tenant")
        .with_user_password("alice", "default", "Sample2+");

    // 2. Session store + 3. signing key.
    // `MemorySessionStore` is unbounded and per process: it is for demos.
    // Production uses a persistent store (see the sqlite example).
    let session_store = MemorySessionStore::new();
    // A fresh random key per start: fine for a demo, where a restart only
    // signs everyone out. See "Signing keys" below for what production does.
    let mut key = [0u8; 32];
    SystemRng.fill_bytes(&mut key);
    let signing_key = SigningKey::try_from(key)?;

    // 4. AuthnService, under the profile (see `authn_service` below).
    let service = Arc::new(authn_service(&strict, backend, Arc::new(SystemClock)));

    // 5. Sessions thread the session through each request, built from the
    // service so they revoke through its registry and record through its
    // sink an audit row for each session they end by themselves (one past
    // the age cap, one the registry dropped). The profile's idle lifetime
    // and cap on the whole session, so abandoned sessions do not pile up
    // and a stolen cookie does not last.
    let sessions = service
        .sessions(session_store.clone(), signing_key)?
        .with_config(strict.session_config_builder().build())
        .with_secure(secure_cookies()); // see "Cookie security" below.

    // Drop expired sessions every few minutes; nothing else removes them
    // from the in-memory store. The handle is kept: the loop is served
    // beside the server below.
    let purge = tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(300));
        loop {
            tick.tick().await;
            session_store.purge_expired();
        }
    });

    let routes: Router<Stacked<SessionOnly, Service>> = Router::new()
        .route("/", get(public_page))
        .route("/dashboard", get(protected_page))
        .route("/login", login_route());

    // 6. The stack: the application's state, and the edge, which resolves
    //    the client address once, outside everything that reads one: the
    //    audit rows, the rate limiter, a tenant IP policy. `loopback_only`
    //    is the right set for a dev server bound to 127.0.0.1; a deployment
    //    behind a proxy names that proxy's ranges instead.
    let stack = AuthStack::new(service, Edge::new(TrustedProxies::loopback_only()));
    // This example takes its JSON login from `curl` and has no CSRF step,
    // and says so by name: `session_without_csrf`. A browser application
    // serves its routes with `stack.guarded(routes).csrf(..)` instead.
    let app = stack
        .session_without_csrf(routes)
        .sessions(sessions, axess::SessionPrincipals::session())?;
    let served = stack.edge(app).serve();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    // The served stack's make service hands the edge the peer address of
    // every connection, so every request has a client address. Served
    // beside the purge loop: if the loop ends (a panic), the process stops
    // and says why, rather than serve on with sessions nobody purges.
    serve_beside(
        axum::serve(listener, served.into_make_service()),
        "session purge",
        purge,
    )
    .await?;
    Ok(())
}

/// The authentication service, under `profile`: its Argon2id cost, reset
/// lifetimes and recency checks are the profile's, applied first so that
/// a setting made after them stays as written, and the service refuses to
/// build with one looser than the profile's. The service and its registry
/// read `clock`: `main` passes the system clock, a test a mock one. The
/// session registry records every login, so that a password reset or a
/// forced logout ends the session; the sessions are built from the service
/// and read the same one. The in-memory registry is per process: production
/// uses the Valkey registry.
fn authn_service(
    profile: &ProfileValues,
    backend: InMemoryBackend,
    clock: Arc<dyn Clock>,
) -> AuthnService<InMemoryBackend, InMemoryBackend> {
    let builder = AuthnService::builder_from_backend(backend).with_clock(clock.clone());
    profile
        .authn_service_builder(builder)
        .with_registry(MemorySessionRegistry::new().with_clock(clock))
        .build()
}

/// The login route: ten attempts a minute per account, from every address
/// together, so a guesser who rotates addresses still spends one budget.
/// The identifier counted is the one the handler's own `Json` value names,
/// and the body is held to 16 KiB.
fn login_route() -> MethodRouter<Stacked<SessionOnly, Service>> {
    let per_account = RateLimiter::by_login_identifier(
        RateLimitConfig::builder()
            .max_requests(10)
            .window(Duration::from_secs(60))
            .build(),
        16 * 1024,
    );
    post(login.limit_logins(per_account))
}

async fn public_page() -> &'static str {
    "everyone can see this"
}

async fn protected_page(session: AuthSession) -> impl IntoResponse {
    if session.is_authenticated().await {
        (StatusCode::OK, "welcome").into_response()
    } else {
        (StatusCode::UNAUTHORIZED, "log in first").into_response()
    }
}
// ANCHOR_END: wiring

// ANCHOR: login

#[derive(Deserialize)]
struct LoginForm {
    username: String,
    password: String,
}

/// The identifier the login limit counts: the username the handler logs in.
impl LoginIdentified for LoginForm {
    fn login_identifier(&self) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed(&self.username))
    }

    // The store folds nothing beyond axess's own normalisation.
    fn fold(normalised: String) -> String {
        normalised
    }
}

/// The application's state: the authentication service.
type Service = Arc<AuthnService<InMemoryBackend, InMemoryBackend>>;

async fn login(
    session: AuthSession,
    App(service): App<Service>,
    // The request's audit record is an extractor: it reads the address the edge
    // resolved, plus the user agent and request id. Every request the stack
    // serves carries them, so there is no rejection to handle.
    audit: RequestAudit,
    // The body, counted against its username's bucket before this handler
    // runs; past the limit the request is answered 429 and never gets here.
    LimitedLogin(Json(form)): LimitedLogin<Json<LoginForm>>,
) -> impl IntoResponse {
    // 0. Derive the request-scoped handle. Every call below goes through
    //    it, which is not a convention to remember: `begin_login` and
    //    `verify_factor` do not exist on the shared service.
    let service = service.with_audit_context(audit);

    let answer = attempt(&service, &form, &session).await;

    // 3. A refused attempt ends the login it began. A wrong password for a
    //    real account leaves that account's login open in the session,
    //    where an unknown username leaves the session untouched: the
    //    session, and the cookie set for a changed one, would say which
    //    usernames exist. Clearing on every refusal leaves the same fresh
    //    guest session either way. `login_with_password` does this too.
    if answer.status() != StatusCode::OK {
        session.clear().await;
    }
    answer
}

/// Steps 1 and 2 of a login: begin it, then verify the password.
async fn attempt(
    service: &RequestAuthnService<InMemoryBackend, InMemoryBackend>,
    form: &LoginForm,
    session: &AuthSession,
) -> axum::response::Response {
    // 1. Begin the login. Transitions Guest -> Authenticating.
    match service
        .begin_login(&form.username, "default", session)
        .await
    {
        // The identifier resolved and the first factor is known. For a
        // password-only method that is `FactorKind::Password`.
        Ok(LoginOutcome::FactorRequired(_)) => {}
        // Every answer that is not "send the password" still spends one
        // Argon2id check first. Without it an unknown, inactive or locked
        // username is answered in a millisecond and a real one in tens, and
        // the difference tells a guesser which usernames exist.
        // `login_with_password` does the same in one call.
        Ok(LoginOutcome::InvalidCredentials) => {
            service.burn_password_check(&form.password).await.ok();
            return (StatusCode::UNAUTHORIZED, "invalid credentials").into_response();
        }
        // Reached only when the service is built with
        // `with_lockout_revealed_on_begin`; by default a locked account
        // answers `InvalidCredentials` above, as an unknown username does,
        // so the lock is not observable before any proof.
        Ok(LoginOutcome::Locked { until }) => {
            service.burn_password_check(&form.password).await.ok();
            return locked_reply(until);
        }
        Ok(LoginOutcome::StepUpRequired { .. }) => {
            service.burn_password_check(&form.password).await.ok();
            return (StatusCode::UNAUTHORIZED, "step-up required").into_response();
        }
        Err(e) => {
            // The cause belongs in the log, not in the response.
            eprintln!("begin_login failed: {e}");
            service.burn_password_check(&form.password).await.ok();
            return (StatusCode::UNAUTHORIZED, "invalid credentials").into_response();
        }
    }

    // 2. Verify the password factor. Note the argument order:
    //    credential first, session second.
    match service
        .verify_factor(
            // `Password` holds a `ZeroizedString`, which wipes itself on
            // drop. `.into()` from a `String` is the conversion.
            &FactorCredential::Password(form.password.clone().into()),
            session,
        )
        .await
    {
        Ok(FactorOutcome::Authenticated) => (StatusCode::OK, "logged in").into_response(),
        Ok(FactorOutcome::FactorRequired(next)) => {
            // Unreachable for a password-only method, but the branch matters
            // when chaining factors (password + TOTP, etc).
            (StatusCode::OK, format!("next factor: {next:?}")).into_response()
        }
        Ok(FactorOutcome::InvalidCredential) => {
            (StatusCode::UNAUTHORIZED, "invalid credentials").into_response()
        }
        Ok(FactorOutcome::Locked { until }) => locked_reply(until),
        // Guesses from this address are slowed down. Only an account that
        // exists can be throttled, so a `429` with `Retry-After` would say
        // which usernames exist: the answer is the one a wrong password
        // gets, at the cost of the one password check the throttle skipped,
        // and the delay is logged on the server. `login_with_password` does
        // the same in one call.
        Ok(FactorOutcome::Throttled { retry_after }) => {
            eprintln!("login refused, guesses throttled for {retry_after:?}");
            service.burn_password_check(&form.password).await.ok();
            (StatusCode::UNAUTHORIZED, "invalid credentials").into_response()
        }
        Err(e) => {
            eprintln!("verify_factor failed: {e}");
            service.burn_password_check(&form.password).await.ok();
            (StatusCode::UNAUTHORIZED, "invalid credentials").into_response()
        }
    }
}

/// The answer for a locked account: the one a wrong password gets, so the
/// response does not tell a guesser that an account exists and is locked.
/// The lock is logged on the server.
fn locked_reply(until: impl std::fmt::Debug) -> axum::response::Response {
    eprintln!("login refused, account locked until {until:?}");
    (StatusCode::UNAUTHORIZED, "invalid credentials").into_response()
}
// ANCHOR_END: login

#[cfg(test)]
mod tests;
