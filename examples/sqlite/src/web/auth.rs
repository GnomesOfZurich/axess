//! Authentication handlers: login page, login POST, TOTP verify, logout.

use crate::web::app::AppState;
use crate::web::form_token::GuestFormToken;
use crate::web::{csrf_hidden_input, html_escape};
use axess::authn::{
    FactorCredential, FactorKind, FactorOutcome, IdentityLookup, PasswordRules, RequestAudit,
};
use axess::csrf::CsrfFormToken;
use axess::{App, AuthSession};
use axum::{
    Form,
    http::StatusCode,
    response::{Html, IntoResponse, Redirect},
};
use serde::Deserialize;

// ── CSRF rendering helper ────────────────────────────────────────────────────
//
// Templates carry the literal marker `__CSRF_INPUT__` where the hidden
// `_csrf` form field should appear. `render_with_csrf` replaces the
// marker with the actual hidden input carrying the current token
// (HTML-escaped defensively even though the token is a URL-safe base64
// string with no special characters).
//
// The value is the handler's `CsrfFormToken`, which the guarded routes'
// CSRF step issues (`stack.guarded(..).csrf(..)` in
// [`crate::web::app::build_router`]).

fn render_with_csrf(template: &'static str, csrf: &CsrfFormToken) -> Html<String> {
    Html(
        template
            .replace("__RECOVERY_FORM__", RECOVERY_FORM)
            .replace("__TEST_ACCOUNTS__", &test_accounts_html())
            .replace("__CSRF_INPUT__", &csrf_hidden_input(csrf)),
    )
}

/// The login page's list of seeded accounts: shown only while they are
/// seeded, and with the password they were given.
fn test_accounts_html() -> String {
    if !crate::models::backend::seed_enabled() {
        return String::new();
    }
    let password = crate::models::backend::SEED_PASSWORD;
    format!(
        r#"<hr>
<p><strong>Test accounts:</strong></p>
<ul>
  <li><code>alice</code> / <code>{password}</code>; password only</li>
  <li><code>bob</code> / <code>{password}</code>; password + TOTP (secret printed in the server log)</li>
</ul>"#
    )
}

/// Tenant that self-service signup creates accounts in.
const SIGNUP_TENANT: &str = "default";

// ── Form types ────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct LoginForm {
    pub identifier: String,
    pub password: String,
    /// Optional tenant identifier; defaults to `"default"` if blank.
    pub tenant: Option<String>,
}

#[derive(Deserialize)]
pub struct TotpForm {
    pub code: String,
}

// ── GET /login ────────────────────────────────────────────────────────────────

pub async fn login_page(GuestFormToken(csrf): GuestFormToken) -> Html<String> {
    render_with_csrf(LOGIN_HTML, &csrf)
}

// ── POST /login ───────────────────────────────────────────────────────────────

pub async fn post_login(
    App(state): App<AppState>,
    session: AuthSession,
    csrf: CsrfFormToken,
    audit: RequestAudit,
    Form(form): Form<LoginForm>,
) -> impl IntoResponse {
    // Derive the request-scoped handle: `login_with_password` lives on
    // `RequestAuthnService`, not on the shared service, so the failed-password
    // rows, the ones a brute-force query counts, carry the request's address.
    let service = state.service.with_audit_context(audit);

    let tenant = form
        .tenant
        .as_deref()
        .filter(|t| !t.trim().is_empty())
        .unwrap_or("default");

    // The form submits identifier and password together, so the one-call
    // entry point is the right one: it finds the user, checks the account,
    // verifies the password, and spends the same Argon2id work on an unknown
    // identifier, a locked account or a non-password first factor as on a
    // wrong password, so the response time does not say which it was. For
    // the same reason a locked account answers `InvalidCredential` here;
    // `Locked` is only the attempt that locks it.
    //
    // The Guest to Authenticated session-id rotation that closes the
    // login-side session-fixation window happens inside the password check
    // (see `AuthSession::regenerate` docs), so no explicit
    // `session.regenerate()` call is required here. Every application-defined
    // privilege boundary (MFA add, tenant switch, impersonation, etc.) still
    // needs its own `regenerate()`: the library only auto-cycles at
    // login-completion and OAuth-callback finish.
    match service
        .login_with_password(&form.identifier, tenant, &form.password, &session)
        .await
    {
        Ok(FactorOutcome::Authenticated) => Redirect::to("/dashboard").into_response(),
        Ok(FactorOutcome::FactorRequired(next)) => next_factor_response(next),
        Ok(FactorOutcome::InvalidCredential) => {
            Html(login_with_error("Invalid username or password.", &csrf)).into_response()
        }
        // `login_with_password` answers a lock as a wrong password, so the
        // form never says that an account exists and is locked; the arm is
        // here because the outcome is a variant, and says the same thing.
        Ok(FactorOutcome::Locked { .. }) => {
            Html(login_with_error("Invalid username or password.", &csrf)).into_response()
        }
        // Guesses from this address are being slowed down. The form says
        // what a wrong password says, so a guesser learns nothing new.
        Ok(FactorOutcome::Throttled { .. }) => {
            Html(login_with_error("Invalid username or password.", &csrf)).into_response()
        }
        Err(err) => {
            tracing::warn!(error = %err, "login_with_password error");
            error_page("An internal error occurred. Please try again.").into_response()
        }
    }
}

/// The page of the factor the login still needs, for an outcome that is
/// `FactorRequired`. The session is `Authenticating` and stays so; only a
/// factor this example has a page for gets one, any other is an error page
/// that says so. It never goes to `/dashboard`, which would only send a
/// partly authenticated user back to `/login`.
pub fn next_factor_response(next: FactorKind) -> axum::response::Response {
    match next {
        FactorKind::Totp => Redirect::to("/totp").into_response(),
        other => {
            tracing::warn!(kind = ?other, "the next factor has no page in this example");
            error_page("Unsupported factor type.").into_response()
        }
    }
}

// ── GET /totp ─────────────────────────────────────────────────────────────────

pub async fn totp_page(GuestFormToken(csrf): GuestFormToken) -> Html<String> {
    render_with_csrf(TOTP_HTML, &csrf)
}

// ── POST /totp ────────────────────────────────────────────────────────────────

pub async fn post_totp(
    App(state): App<AppState>,
    session: AuthSession,
    csrf: CsrfFormToken,
    audit: RequestAudit,
    Form(form): Form<TotpForm>,
) -> impl IntoResponse {
    let cred = FactorCredential::OtpCode(form.code.into());
    second_factor(state, session, csrf, audit, cred).await
}

// ── POST /recovery-code ───────────────────────────────────────────────────────

/// A recovery code in place of the TOTP code. The method's second step is
/// `AnyOf([Totp, RecoveryCode])`, so `verify_factor` takes either: it
/// picks the choice the credential's shape fits, and spends the code it
/// matched so it cannot be used again.
pub async fn post_recovery_code(
    App(state): App<AppState>,
    session: AuthSession,
    csrf: CsrfFormToken,
    audit: RequestAudit,
    Form(form): Form<TotpForm>,
) -> impl IntoResponse {
    let cred = FactorCredential::RecoveryCode(form.code.into());
    second_factor(state, session, csrf, audit, cred).await
}

async fn second_factor(
    state: AppState,
    session: AuthSession,
    csrf: CsrfFormToken,
    audit: RequestAudit,
    cred: FactorCredential,
) -> axum::response::Response {
    // Second-factor failures are the half of a credential-stuffing run that
    // survives a leaked password, so these rows need an address as much as
    // the first-factor ones do.
    let service = state.service.with_audit_context(audit);

    match service.verify_factor(&cred, &session).await {
        Ok(FactorOutcome::Authenticated) => Redirect::to("/dashboard").into_response(),
        Ok(FactorOutcome::InvalidCredential) => {
            Html(totp_with_error("Wrong code; please try again.", &csrf)).into_response()
        }
        Ok(FactorOutcome::Throttled { retry_after }) => Html(totp_with_error(
            &{
                let secs = retry_after.as_secs().max(1);
                let unit = if secs == 1 { "second" } else { "seconds" };
                format!("Too many wrong codes; try again in {secs} {unit}.")
            },
            &csrf,
        ))
        .into_response(),
        Ok(FactorOutcome::Locked { .. }) => {
            // Session is locked; send back to login to start fresh.
            Redirect::to("/login").into_response()
        }
        // The method asks for a further factor: send the user to its page.
        Ok(FactorOutcome::FactorRequired(next)) => next_factor_response(next),
        Err(err) => {
            tracing::warn!(error = %err, "totp verify_factor error");
            error_page("An internal error occurred.").into_response()
        }
    }
}

// ── POST /logout ──────────────────────────────────────────────────────────────

pub async fn logout(
    App(state): App<AppState>,
    session: AuthSession,
    audit: RequestAudit,
) -> axum::response::Response {
    let service = state.service.with_audit_context(audit);
    match service.logout(&session).await {
        Ok(()) => {}
        // The session is still in the store: the person is not told that they
        // are signed out.
        Err(
            unended @ (axess::authn::AuthnError::SessionNotEnded(_)
            | axess::authn::AuthnError::BoundSessionNotEnded),
        ) => {
            return unended.into_response();
        }
        // The session is ended whatever the audit store did.
        Err(err) => tracing::warn!(error = %err, "logout error"),
    }
    Redirect::to("/login").into_response()
}

// ── GET /signup ──────────────────────────────────────────────────────────────

pub async fn signup_page(GuestFormToken(csrf): GuestFormToken) -> Html<String> {
    render_with_csrf(SIGNUP_HTML, &csrf)
}

// ── POST /signup ─────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct SignupForm {
    pub username: String,
    pub fullname: String,
    pub email: String,
    pub password: String,
}

pub async fn post_signup(
    App(state): App<AppState>,
    session: AuthSession,
    csrf: CsrfFormToken,
    audit: RequestAudit,
    Form(form): Form<SignupForm>,
) -> impl IntoResponse {
    use axess::authn::{EntityState, SignupOutcome, User};

    // The tenant a new account joins is the application's decision (here
    // the single seeded tenant; a multi-tenant app derives it from the
    // host name or an invitation), never a field the visitor fills in:
    // otherwise anyone could create an account inside any tenant by naming it.
    let tenant = SIGNUP_TENANT;

    // Build the account the signup creates once the address is verified.
    // Self-service signup: the signup flow itself is the creator, but at
    // this moment there is no authenticated session yet. Attribute the
    // `created_by` to the system actor; once the user completes activation
    // their own actions carry their own `updated_by`. The id is a fresh UUID.
    // The tenant id and the status here are placeholders: `begin_signup`
    // resolves `tenant` by name, and `complete_signup` creates the account
    // there, already active.
    let user = match User::new(
        uuid::Uuid::new_v4().to_string(),
        axess::authn::TenantId::system().to_string(),
        form.username.as_str(),
        form.fullname.as_str(),
        EntityState::Candidate,
        axess::authn::UserId::system(),
        state.backend.clock().now(),
    ) {
        Ok(u) => u,
        Err(e) => {
            return Html(signup_with_error(&format!("Invalid input: {e}"), &csrf)).into_response();
        }
    };

    // Account creation is an audited event in its own right; registration
    // abuse is spotted by grouping those rows by address.
    let service = state.service.with_audit_context(audit);

    // The service admits the password on the server (the form's `minlength`
    // is a hint to the browser), under the tenant's rules and the
    // breached-password check it was built with, and hashes it once. It
    // writes nothing: the account and its password are stored by
    // `complete_signup`, once the address is verified. A taken username
    // costs the same store calls and the same hash as a free one, so neither
    // the page nor the time taken says who has an account.
    match service
        .begin_signup(user, Some(form.password.as_str()), tenant, &session)
        .await
    {
        Ok(SignupOutcome::Started(verification)) => {
            // `Started` without a verification secret means the username is
            // taken: there is no secret to mail, and the visitor gets the
            // same page a signup awaiting its mail would.
            if let Some(verification) = verification {
                // The account is created when the person proves they can
                // read the address: `complete_signup` takes the secret the
                // link carries, and the session keeps only its digest. The
                // link is opened in the same browser. In production, hand the
                // mail to a queue or a spawned task, off the request path, so
                // the time a mail server takes does not tell a free username
                // from a taken one; this example has no mailer, so a DEBUG
                // BUILD writes the link to the `dev_mail` log target (the
                // secret is a bearer credential and never reaches an
                // info-level log).
                if cfg!(debug_assertions) {
                    tracing::debug!(
                        target: "dev_mail",
                        "email verification link for {}: /verify-email?token={}",
                        form.email,
                        verification.secret()
                    );
                }
            }
            Html(SIGNUP_CHECK_EMAIL).into_response()
        }
        Ok(SignupOutcome::PasswordRefused(refusal)) => {
            use axess::NewPasswordError;
            let sentence = match refusal {
                // The rules say themselves what they ask for, so the page
                // follows a change of them. The store answers these for
                // every tenant.
                NewPasswordError::RulesNotMet => {
                    format!("The password needs {}.", PasswordRules::default())
                }
                // The library's own sentence: the password is too long or
                // known from a breach, or the check could not answer and the
                // service refuses an unscreened password.
                NewPasswordError::TooLong
                | NewPasswordError::Breached
                | NewPasswordError::BreachCheckUnavailable => {
                    format!("Not accepted: {refusal}.")
                }
            };
            Html(signup_with_error(&sentence, &csrf)).into_response()
        }
        // Only a service built with `with_signup_conflicts_revealed` answers
        // this; the example's service does not, and shows the same page as
        // above should it ever change.
        Ok(SignupOutcome::AlreadyExists) => Html(SIGNUP_CHECK_EMAIL).into_response(),
        Ok(SignupOutcome::TenantNotActive) => Html(signup_with_error(
            "That tenant does not exist or is not active.",
            &csrf,
        ))
        .into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "begin_signup error");
            error_page("Signup failed.").into_response()
        }
    }
}

// ── GET /verify-email ────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct VerifyEmailQuery {
    pub token: String,
}

/// The link mailed after signup. It completes the signup of the session that
/// began it, which is the only session that is pending one: opened elsewhere,
/// or with any other secret, or after the secret expired, it completes
/// nothing.
pub async fn verify_email(
    App(state): App<AppState>,
    session: AuthSession,
    audit: RequestAudit,
    axum::extract::Query(query): axum::extract::Query<VerifyEmailQuery>,
) -> axum::response::Response {
    // Completing the signup checks the secret against the digest the session
    // holds (in constant time), creates the user, already active, stores the
    // password the signup chose and signs the session in.
    match state
        .service
        .with_audit_context(audit)
        .complete_signup(&session, &query.token)
        .await
    {
        Ok(()) => {
            // The rows of this example's own that refer to the user go in
            // once the user exists: its auth method. An account without one
            // could not sign in again, so a failure removes the account and
            // signs the session out, and the person signs up again.
            let (Some(user_id), Some(tenant_id)) =
                (session.user_id().await, session.tenant_id().await)
            else {
                return error_page("Signup completion failed.").into_response();
            };
            if store_password_method(&state, &user_id, &tenant_id)
                .await
                .is_err()
            {
                remove_new_account(&state, &session, &user_id).await;
                return error_page("Signup failed; please sign up again.").into_response();
            }
            Redirect::to("/dashboard").into_response()
        }
        Err(axess::authn::AuthnError::NoFlow | axess::authn::AuthnError::InvalidAssertion) => (
            StatusCode::BAD_REQUEST,
            error_page(
                "This verification link is not valid here. Open it in the browser you signed up in, before it expires.",
            ),
        )
            .into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "complete_signup error");
            error_page("Signup completion failed.").into_response()
        }
    }
}

/// Removes an account whose signup could not store its auth method, with
/// the password `complete_signup` stored for it, and signs the session out.
/// Best effort: a failure here is logged, and the row is the application's to
/// purge.
async fn remove_new_account(
    state: &AppState,
    session: &AuthSession,
    user_id: &axess::authn::UserId,
) {
    use axess::authn::IdentityAdmin;
    if let Err(e) = state.backend.delete_user(user_id).await {
        tracing::warn!(error = %e, "could not remove the account of a failed signup");
    }
    session.clear().await;
}

/// Stores the new user's auth method: the password alone. Enrolling TOTP
/// (`/setup-totp`) replaces it with the password followed by a TOTP or
/// recovery code. A signup an earlier release of this example began stored
/// that method when it began, so a user that holds one already keeps it.
/// The error is a short reason; the cause is logged.
async fn store_password_method(
    state: &AppState,
    user_id: &axess::authn::UserId,
    tenant_id: &axess::authn::TenantId,
) -> Result<(), &'static str> {
    let method_json = serde_json::json!([{"Required": "Password"}]).to_string();
    if let Err(e) = sqlx::query(
        "INSERT INTO auth_methods (id, name, steps_json, user_id, tenant_id, enabled)
         VALUES (?1, 'password', ?2, ?3, ?4, 1)
         ON CONFLICT(user_id, tenant_id, name) DO NOTHING",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(&method_json)
    .bind(user_id.to_string())
    .bind(tenant_id.to_string())
    .execute(state.backend.pool())
    .await
    {
        tracing::warn!(error = %e, "failed to store auth method");
        return Err("auth method not stored");
    }
    Ok(())
}

// ── GET /setup-totp ──────────────────────────────────────────────────────────

pub async fn setup_totp_page(
    App(state): App<AppState>,
    session: AuthSession,
    csrf: CsrfFormToken,
) -> impl IntoResponse {
    use axess::authn::{AuthnScope, FactorKind, FactorStore};

    if !session.is_authenticated().await {
        return Redirect::to("/login").into_response();
    }

    if session.impersonator().await.is_some() {
        return impersonated_enrolment().into_response();
    }

    // Refuse to issue a fresh QR if the user already has TOTP enrolled;
    // the example does not implement a replace/revoke flow, so the only
    // honest answer is to bounce back to the dashboard.
    if let (Some(user_id), Some(tenant_id)) = (session.user_id().await, session.tenant_id().await) {
        let scope = AuthnScope::User { tenant_id, user_id };
        if matches!(
            state.backend.load_factor(&scope, FactorKind::Totp).await,
            Ok(Some(_))
        ) {
            return Redirect::to("/dashboard").into_response();
        }
    }

    // The secret is made here and kept in the server-side session, never in
    // the page: the form posts only a code, and the handler reads the secret
    // back from the session, so the client cannot choose what is enrolled.
    let secret = axess::generate_totp_secret(&axess::SystemRng);
    if !session
        .set_custom(
            PENDING_TOTP_SECRET,
            serde_json::Value::String(secret.clone()),
        )
        .await
    {
        return error_page("Could not start the enrolment.").into_response();
    }
    totp_setup_page(&session, csrf_hidden_input(&csrf), &secret, None)
        .await
        .into_response()
}

/// Whether `candidate` is the user's current password.
async fn current_password_matches(
    state: &AppState,
    scope: &axess::authn::AuthnScope,
    candidate: String,
) -> bool {
    use axess::authn::{FactorConfig, FactorKind, FactorStore};
    let Ok(Some(FactorConfig::Password(config))) =
        state.backend.load_factor(scope, FactorKind::Password).await
    else {
        return false;
    };
    let hash = String::from(&*config.hash);
    // Argon2 is slow on purpose: keep it off the async threads.
    tokio::task::spawn_blocking(move || axess::verify_password(candidate, &hash).is_ok())
        .await
        .unwrap_or(false)
}

/// The session key holding the TOTP secret an enrolment in progress will
/// store once the user proves they hold it.
const PENDING_TOTP_SECRET: &str = "pending_totp_secret";

/// The enrolment page for `secret`: QR code, manual secret and the code form,
/// which carries `csrf_input`, the hidden field of the request's token.
async fn totp_setup_page(
    session: &AuthSession,
    csrf_input: String,
    secret: &str,
    error: Option<&str>,
) -> Html<String> {
    let username = session
        .user_id()
        .await
        .map(|id| id.to_string())
        .unwrap_or_else(|| "user".to_string());
    let uri = axess::build_totp_uri(
        &username,
        "axess-example",
        secret,
        6,
        std::time::Duration::from_secs(30),
    )
    .expect("6 digits and a 30 second period are a valid configuration");
    let qr_svg = totp_qr_svg(&uri);
    let error = error
        .map(|msg| format!(r#"<p style="color:red">{}</p>"#, html_escape(msg)))
        .unwrap_or_default();

    Html(format!(
        r#"<!doctype html>
<html><head><title>Setup TOTP</title></head><body>
<h1>Enroll TOTP</h1>
{error}
<p>Scan this QR code with your authenticator app (Aegis, Authy, Google Authenticator):</p>
<div style="display:inline-block; padding:8px; background:#fff; border:1px solid #ddd">{qr_svg}</div>
<p>Or enter the secret manually: <pre id="totp-secret" style="background:#f0f0f0; padding:10px; font-size:1.2em">{secret}</pre></p>
<details><summary>Show otpauth:// URI</summary><p><code>{uri}</code></p></details>
<form method="POST" action="/setup-totp">
  {csrf_input}
  <label>Your current password:<br>
    <input type="password" name="current_password" autocomplete="current-password" required>
  </label><br><br>
  <label>Enter the 6-digit code to verify enrollment:<br>
    <input type="text" name="code" inputmode="numeric" pattern="[0-9]*"
           autocomplete="one-time-code" required autofocus maxlength="6">
  </label><br><br>
  <button type="submit">Verify & Enable TOTP</button>
</form>
<hr>
<p><a href="/dashboard">Cancel</a></p>
</body></html>"#
    ))
}

/// Render the `otpauth://` URI as an inline SVG QR code.
///
/// Secret never leaves the server (no external QR API). Returns an
/// empty string on encode failure so the page still works with the
/// secret + URI fallbacks instead of 500-ing.
fn totp_qr_svg(uri: &str) -> String {
    use qrcode::render::svg;
    qrcode::QrCode::new(uri.as_bytes())
        .map(|code| {
            code.render::<svg::Color<'_>>()
                .min_dimensions(220, 220)
                .quiet_zone(true)
                .build()
        })
        .unwrap_or_default()
}

// ── POST /setup-totp ─────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct SetupTotpForm {
    pub code: String,
    /// The account's current password: adding a second factor is a
    /// privilege change, so a session alone does not authorise it.
    pub current_password: String,
}

pub async fn post_setup_totp(
    App(state): App<AppState>,
    session: AuthSession,
    csrf: CsrfFormToken,
    Form(form): Form<SetupTotpForm>,
) -> impl IntoResponse {
    use axess::authn::{
        AuthnScope, FactorConfig, FactorKind, FactorStep, FactorStore, TotpConfig, ZeroizedString,
    };

    if !session.is_authenticated().await {
        return Redirect::to("/login").into_response();
    }

    if session.impersonator().await.is_some() {
        return impersonated_enrolment().into_response();
    }

    let user_id = match session.user_id().await {
        Some(id) => id,
        None => return Redirect::to("/login").into_response(),
    };
    let tenant_id = match session.tenant_id().await {
        Some(t) => t,
        None => return Redirect::to("/login").into_response(),
    };

    let scope = AuthnScope::User { tenant_id, user_id };

    // Fail closed: an enrolled factor is never replaced from here (that
    // would need step-up first), and a store error is not "not enrolled".
    match state.backend.load_factor(&scope, FactorKind::Totp).await {
        Ok(None) => {}
        Ok(Some(_)) => return totp_already_enrolled().into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "failed to check existing TOTP enrolment");
            return error_page("Failed to check TOTP configuration.").into_response();
        }
    }

    // The secret is the one the enrolment page put in this session; nothing
    // the form carries can replace it. No pending secret means the page was
    // never opened (or the enrolment already finished): start over.
    let Some(secret) = session
        .get_custom(PENDING_TOTP_SECRET)
        .await
        .and_then(|v| v.as_str().map(str::to_owned))
    else {
        return Redirect::to("/setup-totp").into_response();
    };

    // A session that was hijacked or left open does not know the password.
    // The route sits behind the rate limiter, which bounds guessing here.
    if !current_password_matches(&state, &scope, form.current_password).await {
        return totp_setup_page(
            &session,
            csrf_hidden_input(&csrf),
            &secret,
            Some("The current password is wrong."),
        )
        .await
        .into_response();
    }

    // Verify the code against the secret before storing.
    // Use defaults: 6 digits, 30s period, ±1 window.
    let verified_step = match axess::verify_totp(
        &secret,
        &form.code,
        state.backend.clock().now(),
        axess::TotpVerifyParams::default(),
    ) {
        Some(step) => step, // Valid code; proceed.
        None => {
            return totp_setup_page(
                &session,
                csrf_hidden_input(&csrf),
                &secret,
                Some("Invalid code; please try again."),
            )
            .await
            .into_response();
        }
    };

    // Store the TOTP factor config.
    let totp_config = FactorConfig::Totp(TotpConfig {
        secret: ZeroizedString::new(secret).into(),
        // The enrolment code is spent: the same code cannot then log in.
        last_step: Some(verified_step),
        ..TotpConfig::default()
    });
    // Seal the secret for this user's row before the store sees it.
    let totp_config = match state.factor_cipher.seal_config(totp_config, &scope) {
        Ok(config) => config,
        Err(e) => {
            tracing::warn!(error = %e, "failed to seal TOTP secret");
            return error_page("Failed to save TOTP configuration.").into_response();
        }
    };
    // Recovery codes for when the authenticator is lost. Only the hashes
    // are stored; the plaintext is shown once, below, and never again.
    let codes = axess::generate_recovery_codes(&axess::SystemRng, axess::RECOVERY_CODE_COUNT);

    // The factor, the recovery codes and the method upgrade are one
    // transaction: either the account asks for the second factor and has it,
    // or nothing was written. The insert also decides between two
    // enrolments that passed the check above together: the loser is turned
    // away and writes nothing.
    let steps = vec![
        FactorStep::Required(FactorKind::Password),
        FactorStep::AnyOf(vec![FactorKind::Totp, FactorKind::RecoveryCode]),
    ];
    match state
        .backend
        .enrol_totp(
            &scope,
            totp_config,
            FactorConfig::RecoveryCodes(codes.config),
            &steps,
        )
        .await
    {
        Ok(true) => {}
        Ok(false) => return totp_already_enrolled().into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "failed to enrol TOTP");
            return error_page("Failed to save TOTP configuration.").into_response();
        }
    }

    // Enabling MFA is a privilege boundary: it raises Alice's AAL and
    // changes what `auth_methods` will demand from her next login. Rotate
    // the session id so any pre-existing cookie (including an
    // attacker-fixated one) cannot ride the new binding. The library does
    // not auto-cycle here because the boundary is app-defined; see
    // `AuthSession::regenerate` docs for the full list of moments where
    // this call belongs.
    session.remove_custom(PENDING_TOTP_SECRET).await;
    session.regenerate().await;

    tracing::info!(user = %user_id, "TOTP enrolled successfully");

    let code_list: String = codes
        .display
        .iter()
        .map(|code| format!("  <li><code>{}</code></li>\n", &**code))
        .collect();
    Html(format!(
        r#"<!doctype html><html><head><title>TOTP Enrolled</title></head><body>
<h1>TOTP Enrolled Successfully!</h1>
<p>Your next login will require both your password and a TOTP code.</p>
<h2>Your recovery codes</h2>
<p>If you lose your authenticator, sign in with one of these instead of a
TOTP code. Each works once. Store them somewhere safe now: this is the
only time they are shown.</p>
<ul>
{code_list}</ul>
<p><a href="/dashboard">Back to dashboard</a></p>
</body></html>"#
    ))
    .into_response()
}

// ── GET /forgot-password ─────────────────────────────────────────────────────

pub async fn forgot_password_page(GuestFormToken(csrf): GuestFormToken) -> Html<String> {
    render_with_csrf(FORGOT_PASSWORD_HTML, &csrf)
}

// ── POST /forgot-password ───────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct ForgotPasswordForm {
    pub identifier: String,
    pub tenant: Option<String>,
}

pub async fn post_forgot_password(
    App(state): App<AppState>,
    audit: RequestAudit,
    Form(form): Form<ForgotPasswordForm>,
) -> impl IntoResponse {
    let tenant = form
        .tenant
        .as_deref()
        .filter(|t| !t.trim().is_empty())
        .unwrap_or("default");

    // Always show the same response regardless of whether the user exists
    // (prevents user enumeration).
    let ttl = std::time::Duration::from_secs(15 * 60); // 15 minutes
    match state
        .service
        .with_audit_context(audit)
        .begin_password_reset(&form.identifier, tenant, ttl)
        .await
    {
        Ok(Some(token)) => {
            // In production: email the link. This example has no mailer, so a
            // DEBUG BUILD writes it to the `dev_mail` log target. A release
            // build writes nothing: the token is a bearer credential and
            // must not reach an info-level log.
            if cfg!(debug_assertions)
                && let Ok(Some(tenant_row)) = state.backend.find_tenant(tenant).await
                && let Ok(Some(user)) = state
                    .backend
                    .find_user(&form.identifier, &tenant_row.id)
                    .await
            {
                tracing::debug!(
                    target: "dev_mail",
                    "password reset link: /reset-password?user_id={}&tenant_id={}&token={}",
                    user.id,
                    tenant_row.id,
                    token
                );
            }
        }
        Ok(None) => {
            // User not found; show the same response.
            tracing::debug!("password reset requested for an unknown user");
        }
        Err(e) => {
            tracing::warn!(error = %e, "begin_password_reset error");
        }
    }

    Html(
        r#"<!doctype html><html><head><title>Password Reset</title></head><body>
<h1>Check Your Email</h1>
<p>If an account with that identifier exists, a password reset link has been sent.</p>
<p>For this example, a debug build prints the reset link to the <strong>server log</strong> (target <code>dev_mail</code>).</p>
<p><a href="/login">Back to login</a></p>
</body></html>"#,
    )
}

// ── GET /reset-password ─────────────────────────────────────────────────────

#[derive(Deserialize, Default)]
pub struct ResetLinkQuery {
    pub user_id: Option<String>,
    pub tenant_id: Option<String>,
    pub token: Option<String>,
}

pub async fn reset_password_page(
    GuestFormToken(csrf): GuestFormToken,
    axum::extract::Query(link): axum::extract::Query<ResetLinkQuery>,
) -> Html<String> {
    // The emailed link carries the user, tenant and token; the person only
    // chooses the new password. The values are echoed into hidden inputs.
    let field = |v: &Option<String>| html_escape(v.as_deref().unwrap_or(""));
    Html(
        RESET_PASSWORD_HTML
            .replace("__USER_ID__", &field(&link.user_id))
            .replace("__TENANT_ID__", &field(&link.tenant_id))
            .replace("__TOKEN__", &field(&link.token))
            .replace("__CSRF_INPUT__", &csrf_hidden_input(&csrf)),
    )
}

// ── POST /reset-password ────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct ResetPasswordForm {
    pub user_id: String,
    pub tenant_id: String,
    pub token: String,
    pub new_password: String,
}

pub async fn post_reset_password(
    App(state): App<AppState>,
    audit: RequestAudit,
    Form(form): Form<ResetPasswordForm>,
) -> impl IntoResponse {
    let ids = (
        axess::authn::UserId::try_new(form.user_id.as_str()),
        axess::authn::TenantId::try_new(form.tenant_id.as_str()),
    );
    let (user_id, tenant_id) = match ids {
        (Ok(user_id), Ok(tenant_id)) => (user_id, tenant_id),
        _ => {
            return Html(
                r#"<!doctype html><html><head><title>Password Reset</title></head><body>
<h1>Invalid Request</h1>
<p>Malformed reset link.</p>
</body></html>"#,
            )
            .into_response();
        }
    };

    // Check the tenant's password rules first so a weak password is reported
    // as that, not as an invalid token. The library checks them again, before
    // it spends the token, so the link still works for a second attempt.
    match state.backend.password_rules_for_tenant(&tenant_id).await {
        Ok(rules) if !rules.accepts(&form.new_password) => {
            return Html(format!(
                r#"<!doctype html><html><head><title>Password Reset</title></head><body>
<h1>Password Too Weak</h1>
<p>The password needs {rules}. Your link is still valid: go back and choose another.</p>
</body></html>"#
            ))
            .into_response();
        }
        Ok(_) => {}
        Err(e) => {
            tracing::warn!(error = %e, "password_rules_for_tenant error");
            return error_page("Password reset failed.").into_response();
        }
    }

    match state
        .service
        .with_audit_context(audit)
        .complete_password_reset_in_tenant(&user_id, &tenant_id, &form.token, &form.new_password)
        .await
    {
        Ok(true) => Html(
            r#"<!doctype html><html><head><title>Password Reset</title></head><body>
<h1>Password Changed</h1>
<p>Your password has been updated. <a href="/login">Log in</a> with your new password.</p>
</body></html>"#,
        )
        .into_response(),
        Ok(false) => Html(
            r#"<!doctype html><html><head><title>Password Reset</title></head><body>
<h1>Invalid or Expired Token</h1>
<p>The reset token is invalid, expired, or has already been used.</p>
<p><a href="/forgot-password">Request a new token</a></p>
</body></html>"#,
        )
        .into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "complete_password_reset error");
            error_page("Password reset failed.").into_response()
        }
    }
}

// ── HTML helpers ──────────────────────────────────────────────────────────────

fn login_with_error(msg: &str, csrf: &CsrfFormToken) -> String {
    let msg = html_escape(msg);
    let form = LOGIN_FORM.replace("__CSRF_INPUT__", &csrf_hidden_input(csrf));
    format!(
        r#"<!doctype html><html><head><title>Login</title></head><body>
<h1>Login</h1>
<p style="color:red">{msg}</p>
{form}
</body></html>"#
    )
}

fn totp_with_error(msg: &str, csrf: &CsrfFormToken) -> String {
    let msg = html_escape(msg);
    let form =
        format!("{TOTP_FORM}\n{RECOVERY_FORM}").replace("__CSRF_INPUT__", &csrf_hidden_input(csrf));
    format!(
        r#"<!doctype html><html><head><title>TOTP Verification</title></head><body>
<h1>Enter TOTP Code</h1>
<p style="color:red">{msg}</p>
{form}
</body></html>"#
    )
}

/// The answer to an administrator who acts as the user: an authenticator they
/// enrol is one the user never saw, and it would outlive the impersonation.
/// The library refuses a passkey and a refresh token to such a session. It has
/// no call for a TOTP enrolment, so the two handlers ask themselves.
fn impersonated_enrolment() -> (StatusCode, Html<String>) {
    (
        StatusCode::FORBIDDEN,
        error_page("An administrator acting for a user cannot enrol an authenticator."),
    )
}

/// The answer to an enrolment that found a TOTP factor already stored: it
/// lost, wrote nothing and shows no recovery codes, and says so rather than
/// sending the user on as if it had worked.
fn totp_already_enrolled() -> (StatusCode, Html<String>) {
    (
        StatusCode::CONFLICT,
        error_page(
            "An authenticator is already enrolled for this account, so this enrolment was not saved.",
        ),
    )
}

fn error_page(msg: &str) -> Html<String> {
    let msg = html_escape(msg);
    Html(format!(
        r#"<!doctype html><html><head><title>Error</title></head><body>
<h1>Error</h1><p>{msg}</p>
<a href="/login">Back to login</a>
</body></html>"#
    ))
}

const LOGIN_FORM: &str = r#"
<form method="POST" action="/login">
  __CSRF_INPUT__
  <label>Identifier (username):<br>
    <input type="text" name="identifier" required autofocus>
  </label><br><br>
  <label>Password:<br>
    <input type="password" name="password" required>
  </label><br><br>
  <label>Tenant (leave blank for "default"):<br>
    <input type="text" name="tenant" placeholder="default">
  </label><br><br>
  <button type="submit">Login</button>
</form>"#;

const TOTP_FORM: &str = r#"
<form method="POST" action="/totp">
  __CSRF_INPUT__
  <label>6-digit code:<br>
    <input type="text" name="code" inputmode="numeric" pattern="[0-9]*"
           autocomplete="one-time-code" required autofocus maxlength="6">
  </label><br><br>
  <button type="submit">Verify</button>
</form>"#;

const RECOVERY_FORM: &str = r#"
<details>
  <summary>Lost your authenticator? Use a recovery code</summary>
  <form method="POST" action="/recovery-code">
    __CSRF_INPUT__
    <label>Recovery code:<br>
      <input type="text" name="code" autocomplete="off" required
             placeholder="ABCDE-FGHJK" maxlength="16">
    </label><br><br>
    <button type="submit">Use recovery code</button>
  </form>
  <p>Each code works once.</p>
</details>"#;

const LOGIN_HTML: &str = r#"<!doctype html>
<html><head><title>Login</title></head><body>
<h1>Login</h1>
<form method="POST" action="/login">
  __CSRF_INPUT__
  <label>Identifier (username):<br>
    <input type="text" name="identifier" required autofocus>
  </label><br><br>
  <label>Password:<br>
    <input type="password" name="password" required>
  </label><br><br>
  <label>Tenant (leave blank for "default"):<br>
    <input type="text" name="tenant" placeholder="default">
  </label><br><br>
  <button type="submit">Login</button>
</form>
__TEST_ACCOUNTS__
<p><em>Or <a href="/signup">sign up</a> to create your own account, then enroll TOTP from the dashboard.</em></p>
<p><a href="/forgot-password">Forgot your password?</a></p>
</body></html>"#;

/// The answer to a signup whose outcome must not be read from the response:
/// a taken username gets this page, and so would a fresh signup that waits
/// for its verification mail in a deployment with a mailer.
const SIGNUP_CHECK_EMAIL: &str = r#"<!doctype html><html><head><title>Sign Up</title></head><body>
<h1>Check your email</h1>
<p>If that username was free, your account has been created and a verification link is on its way; open it in this browser to finish. If it was not, the account holder has been told.</p>
<p>For this example, a debug build prints the link to the <strong>server log</strong> (target <code>dev_mail</code>).</p>
<p><a href="/login">Back to login</a></p>
</body></html>"#;

fn signup_with_error(msg: &str, csrf: &CsrfFormToken) -> String {
    let msg = html_escape(msg);
    let form = SIGNUP_FORM.replace("__CSRF_INPUT__", &csrf_hidden_input(csrf));
    format!(
        r#"<!doctype html><html><head><title>Sign Up</title></head><body>
<h1>Create Account</h1>
<p style="color:red">{msg}</p>
{form}
</body></html>"#
    )
}

const SIGNUP_FORM: &str = r#"
<form method="POST" action="/signup">
  __CSRF_INPUT__
  <label>Username:<br>
    <input type="text" name="username" required>
  </label><br><br>
  <label>Full name:<br>
    <input type="text" name="fullname" required>
  </label><br><br>
  <label>Email:<br>
    <input type="email" name="email" required>
  </label><br><br>
  <label>Password:<br>
    <input type="password" name="password" required minlength="12">
  </label><br><br>
  <button type="submit">Create Account</button>
</form>"#;

const SIGNUP_HTML: &str = r#"<!doctype html>
<html><head><title>Sign Up</title></head><body>
<h1>Create Account</h1>
<form method="POST" action="/signup">
  __CSRF_INPUT__
  <label>Username:<br>
    <input type="text" name="username" required autofocus>
  </label><br><br>
  <label>Full name:<br>
    <input type="text" name="fullname" required>
  </label><br><br>
  <label>Email:<br>
    <input type="email" name="email" required>
  </label><br><br>
  <label>Password:<br>
    <input type="password" name="password" required minlength="12">
  </label><br><br>
  <button type="submit">Create Account</button>
</form>
<hr>
<p>Already have an account? <a href="/login">Log in</a></p>
</body></html>"#;

const FORGOT_PASSWORD_HTML: &str = r#"<!doctype html>
<html><head><title>Forgot Password</title></head><body>
<h1>Reset Your Password</h1>
<form method="POST" action="/forgot-password">
  __CSRF_INPUT__
  <label>Username:<br>
    <input type="text" name="identifier" required autofocus>
  </label><br><br>
  <label>Tenant (leave blank for "default"):<br>
    <input type="text" name="tenant" placeholder="default">
  </label><br><br>
  <button type="submit">Send Reset Token</button>
</form>
<hr>
<p><a href="/login">Back to login</a></p>
</body></html>"#;

const RESET_PASSWORD_HTML: &str = r#"<!doctype html>
<html><head><title>Reset Password</title></head><body>
<h1>Set New Password</h1>
<p>Open the reset link from your email (in this example, from the server log) and choose a new password.</p>
<form method="POST" action="/reset-password">
  __CSRF_INPUT__
  <input type="hidden" name="user_id" value="__USER_ID__">
  <input type="hidden" name="tenant_id" value="__TENANT_ID__">
  <input type="hidden" name="token" value="__TOKEN__">
  <label>New Password:<br>
    <input type="password" name="new_password" required minlength="12" autofocus>
  </label><br><br>
  <button type="submit">Reset Password</button>
</form>
</body></html>"#;

const TOTP_HTML: &str = r#"<!doctype html>
<html><head><title>TOTP Verification</title></head><body>
<h1>Enter TOTP Code</h1>
<form method="POST" action="/totp">
  __CSRF_INPUT__
  <label>6-digit code:<br>
    <input type="text" name="code" inputmode="numeric" pattern="[0-9]*"
           autocomplete="one-time-code" required autofocus maxlength="6">
  </label><br><br>
  <button type="submit">Verify</button>
</form>
__RECOVERY_FORM__
</body></html>"#;
