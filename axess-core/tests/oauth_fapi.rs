//! FAPI and `PAR_INFLIGHT`: the single-use marker, the begin's write of its ceremony and the
//! redirect that waits on it, audit-event emission, logout delegation.

#![cfg(all(feature = "testing", feature = "oauth"))]

use axess_clock::testing::Shift;
use axess_core::testing::fixtures as common;

use axess_clock::Clock;
use axess_core::authn::AuditContext;
use axess_core::authn::RequestAudit;
use axess_core::authn::event::AuthFailureReason;
use axess_core::authn::service::OAuthCallbackRoute;
use axess_core::testing::oauth_provider::oauth_setup_provider_on;
use axess_core::{
    authn::service::AuthnService,
    testing::{
        mock_authn::{MockFactorStore, MockIdentityStore},
        test_session,
    },
};
use axess_factors::oauth::OAuthLoginOptions;
use axess_testing::oauth_wiremock::{oauth_generate_rsa_keypair, oauth_mount_oidc_endpoints};
use common::test_tenant;
use wiremock::MockServer;

/// Test-only FAPI provider stub. Returns `Some(FapiConfig)` from
/// `fapi_config()` so the PAR_INFLIGHT guard activates, and
/// supplies a working `build_auth_url_par` so the begin path can
/// complete (which is what stamps the `expires_at` we want to inspect).
struct FapiStubProvider {
    name: std::sync::Arc<str>,
    fapi: axess_factors::oauth::FapiConfig,
    scopes: Vec<String>,
    ceremony_timeout: std::time::Duration,
    push: Push,
}

/// What the stub's pushed authorization request meets at the IdP.
#[derive(Clone)]
enum Push {
    /// An answer at once.
    Answered,
    /// A refusal.
    Refused,
    /// An answer once the semaphore hands the push a permit.
    AnsweredAfter(std::sync::Arc<tokio::sync::Semaphore>),
}

impl FapiStubProvider {
    fn new(name: &str) -> Self {
        Self {
            name: std::sync::Arc::from(name),
            fapi: axess_factors::oauth::FapiConfig::default(),
            scopes: vec!["openid".into()],
            ceremony_timeout: std::time::Duration::from_secs(300),
            push: Push::Answered,
        }
    }

    fn with_push(mut self, push: Push) -> Self {
        self.push = push;
        self
    }
}

impl axess_factors::oauth::OAuthProvider for FapiStubProvider {
    fn name(&self) -> &std::sync::Arc<str> {
        &self.name
    }
    fn issuer(&self) -> Option<&str> {
        Some("https://idp.example.com")
    }
    fn scopes(&self) -> &[String] {
        &self.scopes
    }
    fn ceremony_timeout(&self) -> std::time::Duration {
        self.ceremony_timeout
    }
    fn fapi_config(&self) -> Option<&axess_factors::oauth::FapiConfig> {
        Some(&self.fapi)
    }
    /// The stub signs no proofs, so it does not bind, whatever its profile
    /// describes.
    fn binds_to_dpop(&self) -> bool {
        false
    }
    fn refresh_token_unchecked<'a>(
        &'a self,
        refresh_token: &'a str,
        _: Option<&'a str>,
        _: Option<axess_factors::oauth::DpopSigner<'a>>,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<
                        axess_factors::oauth::RefreshOutcome,
                        axess_factors::oauth::OAuthError,
                    >,
                > + Send
                + 'a,
        >,
    > {
        let len = refresh_token.len();
        Box::pin(async move {
            Err(axess_factors::oauth::OAuthError::Config(format!(
                "stub (refresh_token {len} bytes)"
            )))
        })
    }
    fn exchange_code<'a>(
        &'a self,
        code: &'a str,
        pkce_verifier: String,
        nonce: String,
        _: Option<axess_factors::oauth::DpopSigner<'a>>,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<
                        axess_factors::oauth::OAuthClaims,
                        axess_factors::oauth::OAuthError,
                    >,
                > + Send
                + 'a,
        >,
    > {
        let code_len = code.len();
        let pkce_len = pkce_verifier.len();
        let nonce_len = nonce.len();
        Box::pin(async move {
            Err(axess_factors::oauth::OAuthError::Config(format!(
                "stub (code {code_len}, pkce {pkce_len}, nonce {nonce_len})"
            )))
        })
    }
    fn fetch_userinfo_unchecked<'a>(
        &'a self,
        access_token: &'a str,
        _: Option<axess_factors::oauth::DpopSigner<'a>>,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<
                        axess_factors::oauth::UserInfoClaims,
                        axess_factors::oauth::OAuthError,
                    >,
                > + Send
                + 'a,
        >,
    > {
        let len = access_token.len();
        Box::pin(async move {
            Err(axess_factors::oauth::OAuthError::Config(format!(
                "stub (access_token {len} bytes)"
            )))
        })
    }
    /// Stub `build_end_session_url` so the mutation
    /// `build_end_session_url -> None` flips an observable result.
    fn build_end_session_url(
        &self,
        id_token_hint: Option<&str>,
        post_logout_redirect_uri: Option<&str>,
        state: Option<&str>,
    ) -> Option<url::Url> {
        tracing::trace!(
            ?id_token_hint,
            ?state,
            "OAuth provider stub: build_end_session_url",
        );
        let mut u = url::Url::parse("https://idp.example.com/logout").ok()?;
        if let Some(redir) = post_logout_redirect_uri {
            u.query_pairs_mut()
                .append_pair("post_logout_redirect_uri", redir);
        }
        Some(u)
    }

    /// Mint a deterministic auth URL + csrf/nonce/verifier triple so
    /// `begin_oauth_login` can reach the PAR-inflight stash step.
    fn build_auth_url_par<'a>(
        &'a self,
        options: &'a axess_factors::oauth::OAuthLoginOptions,
        _: &'a dyn axess_rng::SecureRng,
        _: Option<axess_factors::oauth::DpopSigner<'a>>,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<
                        axess_factors::oauth::AuthUrlResult,
                        axess_factors::oauth::OAuthError,
                    >,
                > + Send
                + 'a,
        >,
    > {
        tracing::trace!(?options, "OAuth provider stub: build_auth_url_par");
        let push = self.push.clone();
        Box::pin(async move {
            match push {
                Push::Answered => {}
                Push::Refused => {
                    return Err(axess_factors::oauth::OAuthError::Config(
                        "stub: the pushed request is refused".to_string(),
                    ));
                }
                Push::AnsweredAfter(gate) => gate.acquire().await.unwrap().forget(),
            }
            let url = url::Url::parse("https://idp.example.com/authorize?request_uri=urn:ietf:params:oauth:request_uri:stub").unwrap();
            Ok(axess_factors::oauth::AuthUrlResult {
                url,
                csrf_state: "stub-csrf-state".to_string(),
                nonce: "stub-nonce".to_string(),
                pkce_verifier: "a".repeat(43),
            })
        })
    }
}

/// when an active PAR_INFLIGHT has an `expires_at` in the
/// **future**, `begin_oauth_login` MUST refuse with `ParInFlight`.
/// Pins the `<` operator: mutating to `==` or `>` would
/// flip the verdict for "now < future" inputs.
#[tokio::test]
async fn begin_oauth_login_refuses_with_par_inflight_in_future() {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    let authn = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .with_oauth_provider(FapiStubProvider::new("fapi-stub"))
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();

    // Stash a PAR marker that expires 60 s from MockClock's "now".
    let future = clock.now().plus(axess_clock::SignedDuration::seconds(60));
    let mut entry = serde_json::Map::new();
    entry.insert(
        "expires_at".to_string(),
        serde_json::Value::String(future.to_rfc3339_numeric_offset()),
    );
    assert!(
        session
            .set_custom("axess.oauth.par_inflight", serde_json::Value::Object(entry))
            .await
    );

    let result = authn
        .begin_oauth_login("fapi-stub", &OAuthLoginOptions::default(), &session)
        .await;
    assert!(matches!(
        result.unwrap_err(),
        axess_factors::oauth::OAuthError::ParInFlight
    ));
}

/// when PAR_INFLIGHT `expires_at` is **exactly equal** to
/// the current clock, the ceremony is no longer single-use-blocked:
/// `begin_oauth_login` must SUCCEED. Pins the `<` operator
/// against `<=`: at equality, original false (no refusal), `<=`
/// would flip to true (refusal).
#[tokio::test]
async fn begin_oauth_login_succeeds_with_par_inflight_at_exact_now() {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    let authn = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .with_oauth_provider(FapiStubProvider::new("fapi-stub-eq"))
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();

    let exactly_now = clock.now();
    let mut entry = serde_json::Map::new();
    entry.insert(
        "expires_at".to_string(),
        serde_json::Value::String(exactly_now.to_rfc3339_numeric_offset()),
    );
    assert!(
        session
            .set_custom("axess.oauth.par_inflight", serde_json::Value::Object(entry))
            .await
    );

    let result = authn
        .begin_oauth_login("fapi-stub-eq", &OAuthLoginOptions::default(), &session)
        .await;
    assert!(
        result.is_ok(),
        "at exact equality of now and PAR expires_at, begin must succeed (got {result:?})"
    );
}

/// pins the `+` axess_clock::SignedDuration arithmetic in the
/// PAR_INFLIGHT stash. After a successful FAPI begin, the
/// stored `expires_at` must lie **strictly after** the clock; a
/// `+ -> -` mutation would leave the marker in the past, defeating
/// the entire PAR-inflight single-use guard.
#[tokio::test]
async fn par_inflight_expires_at_is_in_the_future() {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    let authn = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .with_oauth_provider(FapiStubProvider::new("fapi-stub-fut"))
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();

    let now = clock.now();
    authn
        .begin_oauth_login("fapi-stub-fut", &OAuthLoginOptions::default(), &session)
        .await
        .expect("FAPI begin should stash a PAR marker");

    let stored = session.get_custom("axess.oauth.par_inflight").await;
    let map = match stored {
        Some(serde_json::Value::Object(m)) => m,
        other => panic!("PAR_INFLIGHT not stored as object, got {other:?}"),
    };
    let expires_at_str = map
        .get("expires_at")
        .and_then(|v| v.as_str())
        .expect("expires_at field");
    let expires_at =
        axess_clock::Timestamp::parse_rfc3339(expires_at_str).expect("RFC3339 expires_at");
    assert!(
        expires_at > now,
        "PAR_INFLIGHT expires_at ({expires_at}) must lie after clock now ({now})"
    );
}

/// `record_oauth_failure` must actually emit a `Failure`
/// audit event. The mutation `record_oauth_failure -> ()` would
/// silently turn the failure-recording calls into no-ops; every
/// CSRF-mismatch / expired-ceremony / PKCE-invalid would still
/// surface as an `OAuthError` to the caller, but the SOC trail
/// would go dark. This test drives a CSRF mismatch and asserts the
/// audit log carries a Failure event tagged `csrf_mismatch`.
#[tokio::test]
async fn csrf_mismatch_records_failure_audit_event() {
    axess_core::tls::install_default_provider().expect("the default provider is in force");
    use axess_core::authn::event::AuthEventStatus;
    let clock = common::test_clock();

    let server = MockServer::start().await;
    let (_, jwk, _) = oauth_generate_rsa_keypair();
    oauth_mount_oidc_endpoints(&server, &jwk).await;
    let provider = oauth_setup_provider_on(&server.uri(), std::sync::Arc::new(clock.clone())).await;

    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    let authn = AuthnService::builder(identity.clone(), MockFactorStore::new())
        .with_clock(clock.clone())
        .with_oauth_provider(provider)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();
    authn
        .begin_oauth_login("test", &OAuthLoginOptions::default(), &session)
        .await
        .unwrap();

    let _ = authn
        .finish_oauth_login(
            OAuthCallbackRoute::global("test"),
            "any-code",
            "wrong-state",
            None,
            &session,
        )
        .await;

    let events = identity.events();
    assert!(
        events
            .iter()
            .any(|e| matches!(e.event_status, AuthEventStatus::Failure)
                && e.error == Some(AuthFailureReason::CsrfMismatch)),
        "expected a Failure audit event tagged csrf_mismatch, got {events:?}"
    );
}

/// `build_end_session_url` must delegate to the provider:
/// not return `None` unconditionally. With the FAPI stub providing a
/// `Some(...)` return, calling through `AuthnService` MUST surface
/// the same `Some`. The mutation `build_end_session_url -> None`
/// silently disables RP-Initiated Logout for every caller.
#[tokio::test]
async fn build_end_session_url_delegates_to_provider() {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    let authn = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .with_oauth_provider(FapiStubProvider::new("logout-stub"))
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    let url = authn
        .oauth_global()
        .build_end_session_url(
            "logout-stub",
            Some("eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.fake.jwt"),
            Some("https://app.example.com/post-logout"),
            None,
        )
        .await
        .expect("the global registration resolves");

    let url = url.expect("stub returns Some; facade must propagate");
    let pairs: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(
        pairs.get("post_logout_redirect_uri").map(String::as_str),
        Some("https://app.example.com/post-logout"),
        "facade must pass through the post_logout_redirect_uri arg"
    );
}

/// A begin replaces the whole ceremony, the tenant it was for included: one
/// for no tenant says so, whatever an earlier ceremony left.
#[tokio::test]
async fn begin_oauth_login_states_that_it_is_for_no_tenant() {
    axess_core::tls::install_default_provider().expect("the default provider is in force");
    let clock = common::test_clock();
    let server = MockServer::start().await;
    let (_, jwk, _) = oauth_generate_rsa_keypair();
    oauth_mount_oidc_endpoints(&server, &jwk).await;
    let provider = oauth_setup_provider_on(&server.uri(), std::sync::Arc::new(clock.clone())).await;

    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    let authn = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .with_oauth_provider(provider)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();

    let options = OAuthLoginOptions::default();
    let tenant = test_tenant().id;
    authn
        .begin_oauth_login_in_tenant("test", &options, &tenant, &session)
        .await
        .expect("begin should succeed");

    authn
        .begin_oauth_login("test", &options, &session)
        .await
        .expect("begin should succeed");

    assert_eq!(
        session.get_custom("axess.oauth.expected_tenant").await,
        Some(serde_json::json!({
            "tenant": null,
            "provider_from_tenant": false,
            "state": session.get_custom("axess.oauth.csrf_state").await,
        })),
    );
}

// ── the PAR marker, the ceremony's write and the begin's redirect ──────────

type Svc = axess_core::authn::service::RequestAuthnService<MockIdentityStore, MockFactorStore>;

/// A service over the FAPI provider `fapi` and the plain provider `plain`,
/// which pushes no request.
fn begin_service(clock: &axess_clock::testing::MockClock, fapi: FapiStubProvider) -> Svc {
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .with_oauth_provider(fapi)
        .with_oauth_provider(
            axess_factors::oauth::MockOAuthProvider::new("plain")
                .with_clock(std::sync::Arc::new(clock.clone())),
        )
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()))
}

const PAR_INFLIGHT: &str = axess_factors::oauth::keys::PAR_INFLIGHT;

/// The session's custom data filled so that `free` bytes are left under its
/// 64 KiB limit.
async fn fill_custom_data_leaving(
    session: &axess_core::session::extractor::AuthSession,
    free: usize,
) {
    const LIMIT: usize = 64 * 1024;
    let pad = LIMIT - free - r#"{"pad":""}"#.len();
    assert!(
        session
            .set_custom("pad", serde_json::json!("x".repeat(pad)))
            .await
    );
}

/// The serialised size of the session's custom data.
async fn custom_size(session: &axess_core::session::extractor::AuthSession) -> usize {
    serde_json::to_string(&session.data().await.custom)
        .unwrap()
        .len()
}

/// A begin of a provider without the FAPI profile pushes no request, and an
/// earlier FAPI begin's marker stays while it is live: the next FAPI begin
/// still meets it.
#[tokio::test]
async fn a_non_fapi_begin_keeps_a_live_par_marker() {
    let clock = common::test_clock();
    let authn = begin_service(&clock, FapiStubProvider::new("fapi-stub"));
    let session = test_session();
    let options = OAuthLoginOptions::default();
    authn
        .begin_oauth_login("fapi-stub", &options, &session)
        .await
        .expect("the FAPI begin pushes its request");
    let marker = session.get_custom(PAR_INFLIGHT).await;
    assert!(marker.is_some(), "the FAPI begin sets the marker");

    authn
        .begin_oauth_login("plain", &options, &session)
        .await
        .expect("the plain begin starts its ceremony");

    assert_eq!(
        session.get_custom(PAR_INFLIGHT).await,
        marker,
        "the live marker survives the plain begin"
    );
    let again = authn
        .begin_oauth_login("fapi-stub", &options, &session)
        .await;
    assert!(
        matches!(again, Err(axess_factors::oauth::OAuthError::ParInFlight)),
        "the next FAPI begin meets the marker: {again:?}"
    );
}

/// The ceremony a plain begin started ends at its callback, a finished login
/// or a refused one, and the live marker an earlier FAPI begin wrote outlives
/// it: the next FAPI begin still meets it.
#[tokio::test]
async fn a_plain_ceremonys_callback_keeps_a_fapi_begins_live_marker() {
    for refused in [false, true] {
        let clock = common::test_clock();
        let identity = MockIdentityStore::new()
            .with_clock(clock.clone())
            .with_tenant(test_tenant());
        let authn = AuthnService::builder(identity, MockFactorStore::new())
            .with_clock(clock.clone())
            .with_oauth_provider(FapiStubProvider::new("fapi-stub"))
            .with_oauth_provider(
                axess_factors::oauth::MockOAuthProvider::new("plain")
                    .with_clock(std::sync::Arc::new(clock.clone()))
                    .with_user("alice", "a@example.com", vec![], vec![]),
            )
            .build()
            .with_audit_context(RequestAudit::for_test(AuditContext::default()));
        let session = test_session();
        let options = OAuthLoginOptions::default();
        authn
            .begin_oauth_login("fapi-stub", &options, &session)
            .await
            .expect("the FAPI begin pushes its request");
        let marker = session.get_custom(PAR_INFLIGHT).await;
        assert!(marker.is_some(), "the FAPI begin sets the marker");
        let (_, state) = authn
            .begin_oauth_login("plain", &options, &session)
            .await
            .expect("the plain begin starts its ceremony");

        // On the FAPI provider's route the plain ceremony's own state is a
        // mix-up: refused, and the plain ceremony ends all the same.
        let route = if refused { "fapi-stub" } else { "plain" };
        let finished = authn
            .finish_oauth_login(
                OAuthCallbackRoute::global(route),
                "code",
                &state,
                None,
                &session,
            )
            .await;
        assert_eq!(finished.is_err(), refused, "{finished:?}");
        assert_eq!(
            session
                .get_custom(axess_factors::oauth::keys::CSRF_STATE)
                .await,
            None,
            "the plain ceremony has ended"
        );

        assert_eq!(
            session.get_custom(PAR_INFLIGHT).await,
            marker,
            "the live marker outlives the plain ceremony's callback (refused: {refused})"
        );
        let again = authn
            .begin_oauth_login("fapi-stub", &options, &session)
            .await;
        assert!(
            matches!(again, Err(axess_factors::oauth::OAuthError::ParInFlight)),
            "the next FAPI begin meets the marker (refused: {refused}): {again:?}"
        );
    }
}

/// The callback of the ceremony that pushed the request ends it, here
/// refused, and removes its marker: the next FAPI begin is admitted.
#[tokio::test]
async fn the_callback_of_the_fapi_ceremony_removes_its_marker() {
    let clock = common::test_clock();
    let authn = begin_service(&clock, FapiStubProvider::new("fapi-stub"));
    let session = test_session();
    let options = OAuthLoginOptions::default();
    let (_, state) = authn
        .begin_oauth_login("fapi-stub", &options, &session)
        .await
        .expect("the FAPI begin pushes its request");
    assert!(session.get_custom(PAR_INFLIGHT).await.is_some());

    let finished = authn
        .finish_oauth_login(
            OAuthCallbackRoute::global("fapi-stub"),
            "code",
            &state,
            None,
            &session,
        )
        .await;
    assert!(
        finished.is_err(),
        "the stub finishes no login: {finished:?}"
    );

    assert_eq!(session.get_custom(PAR_INFLIGHT).await, None);
    authn
        .begin_oauth_login("fapi-stub", &options, &session)
        .await
        .expect("no marker is left to refuse the next begin");
}

/// Two begins on one session at once push one request: the first reserves
/// the marker before its push, and the second meets the reservation.
#[tokio::test]
async fn two_concurrent_fapi_begins_reserve_the_marker_once() {
    let clock = common::test_clock();
    let gate = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    let authn = begin_service(
        &clock,
        FapiStubProvider::new("fapi-gated").with_push(Push::AnsweredAfter(gate.clone())),
    );
    let session = test_session();
    let options = OAuthLoginOptions::default();
    let release = async {
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        gate.add_permits(2);
    };

    let (first, second, ()) = tokio::join!(
        authn.begin_oauth_login("fapi-gated", &options, &session),
        authn.begin_oauth_login("fapi-gated", &options, &session),
        release,
    );

    let begun = [&first, &second]
        .into_iter()
        .filter(|begin| begin.is_ok())
        .count();
    assert_eq!(
        begun, 1,
        "one begin pushes and the other is refused: {first:?}, {second:?}"
    );
    let refused = [first, second].into_iter().find_map(Result::err);
    assert!(
        matches!(refused, Some(axess_factors::oauth::OAuthError::ParInFlight)),
        "the second begin meets the reservation: {refused:?}"
    );
}

/// A push the IdP refuses leaves no reservation behind: the next begin is
/// not refused for it.
#[tokio::test]
async fn a_refused_push_releases_the_par_reservation() {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    let authn = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .with_oauth_provider(FapiStubProvider::new("fapi-refused").with_push(Push::Refused))
        .with_oauth_provider(FapiStubProvider::new("fapi-stub"))
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();
    let options = OAuthLoginOptions::default();

    let refused = authn
        .begin_oauth_login("fapi-refused", &options, &session)
        .await;
    assert!(refused.is_err(), "the push is refused: {refused:?}");
    assert_eq!(session.get_custom(PAR_INFLIGHT).await, None);

    authn
        .begin_oauth_login("fapi-stub", &options, &session)
        .await
        .expect("no reservation is left to refuse the next begin");
}

/// A FAPI begin whose push the IdP refuses leaves the session as it was:
/// the ceremony an earlier begin started, a plain one or a FAPI one whose
/// marker's window has ended, is still there for its callback.
#[tokio::test]
async fn a_refused_push_leaves_an_earlier_ceremony_in_place() {
    for earlier in ["plain", "fapi-stub"] {
        let clock = common::test_clock();
        let identity = MockIdentityStore::new()
            .with_clock(clock.clone())
            .with_tenant(test_tenant());
        let authn = AuthnService::builder(identity, MockFactorStore::new())
            .with_clock(clock.clone())
            .with_oauth_provider(FapiStubProvider::new("fapi-refused").with_push(Push::Refused))
            .with_oauth_provider(FapiStubProvider::new("fapi-stub"))
            .with_oauth_provider(
                axess_factors::oauth::MockOAuthProvider::new("plain")
                    .with_clock(std::sync::Arc::new(clock.clone())),
            )
            .build()
            .with_audit_context(RequestAudit::for_test(AuditContext::default()));
        let session = test_session();
        let options = OAuthLoginOptions::default();
        authn
            .begin_oauth_login(earlier, &options, &session)
            .await
            .expect("the earlier begin starts its ceremony");
        clock.advance_secs(301);
        let before = session.data().await.custom;

        let refused = authn
            .begin_oauth_login("fapi-refused", &options, &session)
            .await;

        assert!(refused.is_err(), "the push is refused: {refused:?}");
        assert_eq!(
            session.data().await.custom,
            before,
            "the {earlier} ceremony is left as it was"
        );
    }
}

/// A begin whose ceremony does not fit the session's custom data is refused
/// and leaves the data as it was: the user is not sent to the IdP with a
/// ceremony the write-back would clear.
#[tokio::test]
async fn a_begin_whose_ceremony_does_not_fit_is_refused() {
    let clock = common::test_clock();
    let authn = begin_service(&clock, FapiStubProvider::new("fapi-stub"));
    let session = test_session();
    fill_custom_data_leaving(&session, 10).await;
    let before = session.data().await.custom;

    let result = authn
        .begin_oauth_login("plain", &OAuthLoginOptions::default(), &session)
        .await;

    assert!(
        matches!(
            result,
            Err(axess_factors::oauth::OAuthError::CeremonyTooLarge)
        ),
        "got {result:?}"
    );
    assert_eq!(session.data().await.custom, before);
}

/// Data stored under a higher cap than the present one is cleared at the
/// begin, as every write clears it, and refuses no login.
#[tokio::test]
async fn a_begin_in_a_session_past_a_lowered_cap_is_not_refused() {
    use axess_core::session::AuthSession;
    use axum::body::Body;
    use axum::http::{Request, header};
    use tower::ServiceExt as _;
    for provider in ["plain", "fapi-stub"] {
        let clock = common::test_clock();
        let store = axess_core::session::store::MemorySessionStore::new()
            .with_clock(std::sync::Arc::new(clock.clone()));
        let authn = begin_service(&clock, FapiStubProvider::new("fapi-stub"));
        let app = |cap: usize| {
            let authn = authn.clone();
            let routes = axum::Router::new()
                .route(
                    "/fill",
                    axum::routing::get(|s: AuthSession| async move {
                        let cart = serde_json::json!("c".repeat(9_000));
                        s.set_custom("cart", cart).await.to_string()
                    }),
                )
                .route(
                    "/begin",
                    axum::routing::get(move |s: AuthSession| async move {
                        let options = OAuthLoginOptions::default();
                        authn
                            .begin_oauth_login(provider, &options, &s)
                            .await
                            .is_ok()
                            .to_string()
                    }),
                );
            common::serve_session_only(
                routes,
                axess_core::session::Sessions::without_registry_insecure(
                    store.clone(),
                    axess_core::testing::test_signing_key(9),
                    axess_core::session::UnrecordedSessionEnds::insecure(),
                )
                .with_clock(clock.clone())
                .with_max_custom_bytes(cap),
            )
        };
        let filled = app(10_000)
            .oneshot(Request::get("/fill").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let cookie = filled.headers()[header::SET_COOKIE].to_str().unwrap();
        let cookie = cookie.split(';').next().unwrap();
        let begin = Request::get("/begin").header(header::COOKIE, cookie);
        let begun = app(4_000)
            .oneshot(begin.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let said = axum::body::to_bytes(begun.into_body(), 99).await.unwrap();
        assert_eq!(&said[..], b"true", "{provider}");
    }
}

/// Under the FAPI profile a ceremony that does not fit is refused after the
/// push, and its reservation is released with the data left as it was.
#[tokio::test]
async fn a_fapi_begin_whose_ceremony_does_not_fit_releases_its_reservation() {
    let clock = common::test_clock();
    let authn = begin_service(&clock, FapiStubProvider::new("fapi-stub"));
    let session = test_session();
    fill_custom_data_leaving(&session, 150).await;
    let before = session.data().await.custom;

    let result = authn
        .begin_oauth_login("fapi-stub", &OAuthLoginOptions::default(), &session)
        .await;

    assert!(
        matches!(
            result,
            Err(axess_factors::oauth::OAuthError::CeremonyTooLarge)
        ),
        "got {result:?}"
    );
    assert_eq!(session.get_custom(PAR_INFLIGHT).await, None);
    assert_eq!(session.data().await.custom, before);
    assert!(custom_size(&session).await <= 64 * 1024);
}

/// A store whose writes fail: a fresh session cannot be saved.
#[derive(Clone)]
struct RefusingStore;

impl axess_core::session::store::SessionStore for RefusingStore {
    type Error = std::io::Error;

    fn is_unreadable_row(_: &Self::Error) -> bool {
        false
    }
    async fn find_sessions_for_user(
        &self,
        _: &axess_core::authn::ids::UserId,
        _: usize,
    ) -> Result<
        Vec<(
            axess_core::session::id::SessionKey,
            axess_core::session::data::SessionData,
        )>,
        Self::Error,
    > {
        Ok(Vec::new())
    }
    async fn load(
        &self,
        _: &axess_core::session::id::SessionKey,
    ) -> Result<Option<axess_core::session::data::SessionData>, Self::Error> {
        Ok(None)
    }
    async fn save(
        &self,
        _: &axess_core::session::id::SessionKey,
        _: &axess_core::session::data::SessionData,
        _: std::time::Duration,
    ) -> Result<(), Self::Error> {
        Err(std::io::Error::other("store unavailable"))
    }
    async fn delete(&self, _: &axess_core::session::id::SessionKey) -> Result<(), Self::Error> {
        Ok(())
    }
    async fn update(
        &self,
        _: &axess_core::session::id::SessionKey,
        _: &axess_core::session::data::SessionData,
        _: std::time::Duration,
    ) -> Result<bool, Self::Error> {
        Err(std::io::Error::other("store unavailable"))
    }
    async fn update_if_revision(
        &self,
        _: &axess_core::session::id::SessionKey,
        _: u64,
        _: &axess_core::session::data::SessionData,
        _: std::time::Duration,
    ) -> Result<axess_core::session::store::ConditionalUpdate, Self::Error> {
        Err(std::io::Error::other("store unavailable"))
    }
    async fn cycle(
        &self,
        _: &axess_core::session::id::SessionKey,
        _: &axess_core::session::id::SessionKey,
        _: &axess_core::session::data::SessionData,
        _: std::time::Duration,
        _: bool,
    ) -> Result<axess_core::session::store::CycleOutcome, Self::Error> {
        Err(std::io::Error::other("store unavailable"))
    }
    async fn prune_expired(&self) -> Result<u64, Self::Error> {
        Ok(0)
    }
}

/// The begin route of a session assembly over `store`, in the world of
/// `clock`: a redirect to the plain provider's IdP, or 400 with the refusal.
fn begin_router<St>(store: St, clock: &axess_clock::testing::MockClock) -> axum::Router
where
    St: axess_core::session::store::SessionStore + Clone + Send + Sync + 'static,
    St::Error: Send + Sync + 'static,
{
    use axum::response::IntoResponse as _;
    let authn = std::sync::Arc::new(begin_service(clock, FapiStubProvider::new("fapi-stub")));
    let routes: axum::Router<axess_core::stack::Stacked<axess_core::stack::Guarded>> =
        axum::Router::new().route(
            "/login",
            axum::routing::get(
                move |session: axess_core::session::extractor::AuthSession| async move {
                    match authn
                        .begin_oauth_login("plain", &OAuthLoginOptions::default(), &session)
                        .await
                    {
                        Ok((url, _)) => axum::response::Redirect::to(url.as_str()).into_response(),
                        Err(e) => {
                            (axum::http::StatusCode::BAD_REQUEST, e.to_string()).into_response()
                        }
                    }
                },
            ),
        );
    common::serve_guarded(
        routes,
        axess_core::testing::test_csrf(),
        axess_core::testing::test_sessions(store).with_clock(clock.clone()),
    )
}

/// The status and the session cookie of a request to the begin route.
async fn begin_through(app: axum::Router) -> (axum::http::StatusCode, bool) {
    use tower::ServiceExt as _;
    let response = app
        .oneshot(
            axum::http::Request::get("/login")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let cookie = response
        .headers()
        .get_all(axum::http::header::SET_COOKIE)
        .iter()
        .any(|v| v.to_str().unwrap().contains("axess.sid="));
    (response.status(), cookie)
}

/// A begin whose session the layer cannot store answers 500 in place of the
/// redirect: the IdP would send the user back to a session with no ceremony.
#[tokio::test]
async fn a_begin_whose_session_cannot_be_stored_answers_500() {
    let clock = common::test_clock();
    let (status, cookie) = begin_through(begin_router(RefusingStore, &clock)).await;

    assert_eq!(status, axum::http::StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!cookie, "no cookie names a session no row holds");
}

/// A begin whose session is stored redirects to the IdP with the session's
/// cookie.
#[tokio::test]
async fn a_begin_whose_session_is_stored_redirects() {
    let clock = common::test_clock();
    let store = axess_core::session::store::MemorySessionStore::new()
        .with_clock(std::sync::Arc::new(clock.clone()));
    let (status, cookie) = begin_through(begin_router(store, &clock)).await;

    assert_eq!(status, axum::http::StatusCode::SEE_OTHER);
    assert!(cookie, "the redirect carries the session's cookie");
}
