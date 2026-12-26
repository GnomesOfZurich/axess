//! What the by-name helpers resolve and what their audit rows say: a
//! session that logged in through a tenant's provider reaches no global
//! provider of another name under its own scope, and reaches one through
//! `oauth_global_for_session` with its user and tenant on the rows, a
//! login-tenant record with an empty provider name refuses every name,
//! every failed UserInfo call writes a row with its reason, a provider's
//! own refusal text reaches a revocation's row escaped and cut, and each
//! row names the kind of the provider the call reached, though the tenant's
//! record changes between two reads, as do a login's rows and its session.
//!
//! Run with: `cargo test -p axess-core --features testing,oauth,jwt-aws-lc --test oauth_tenant_world scoped_audit`

use super::world::*;
use axess_core::authn::AuditContext;
use axess_core::authn::RequestAudit;
use axess_core::authn::event::{AuthEvent, AuthEventStatus, AuthEventType};
use axess_core::authn::factor::{FactorKind, FederatedProvider};
use axess_core::authn::ids::TenantId;
use axess_core::authn::service::{AuthnService, OAuthCallbackRoute};
use axess_core::federation::oauth_tenant::{
    MemoryTenantOAuthProviderStore, ReassignedPair, StoredTenantOAuthProviders,
    TenantOAuthProviderRecord, TenantOAuthProviderStore, TenantOAuthProviderStoreError,
};
use axess_core::session::store::MemorySessionRegistry;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_core::testing::test_session;
use axess_factors::oauth::{DpopSigner, OAuthError, OAuthLoginOptions, OAuthProvider};
use serde_json::json;
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use wiremock::{
    Mock, ResponseTemplate,
    matchers::{method, path},
};

// ── A provider of the deployment's own ───────────────────────────────────────

/// A refusal text a provider of the deployment's own chose: a forged log
/// line, an escape sequence and kilobytes.
fn hostile_text() -> String {
    format!("refused\r\nINFO forged line\u{1b}[2J{}", "x".repeat(10_000))
}

type Pending<'a, T> = std::pin::Pin<Box<dyn Future<Output = Result<T, OAuthError>> + Send + 'a>>;

/// A global provider called `custom`: its revocation refuses with
/// [`hostile_text`], it binds tokens to a DPoP key so a UserInfo call
/// without one is refused before anything is sent, and it counts the calls
/// that reach it.
struct CustomProvider {
    name: Arc<str>,
    calls: Arc<AtomicUsize>,
}

impl CustomProvider {
    fn new() -> (Self, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        (
            Self {
                name: Arc::from("custom"),
                calls: calls.clone(),
            },
            calls,
        )
    }
}

impl OAuthProvider for CustomProvider {
    fn name(&self) -> &Arc<str> {
        &self.name
    }
    fn issuer(&self) -> Option<&str> {
        Some("https://idp.example.com")
    }
    fn scopes(&self) -> &[String] {
        &[]
    }
    fn ceremony_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(600)
    }
    fn binds_to_dpop(&self) -> bool {
        true
    }
    fn refresh_token_unchecked<'a>(
        &'a self,
        _: &'a str,
        _: Option<&'a str>,
        _: Option<DpopSigner<'a>>,
    ) -> Pending<'a, axess_factors::oauth::RefreshOutcome> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Err(OAuthError::DpopKeyRequired) })
    }
    fn exchange_code<'a>(
        &'a self,
        _: &'a str,
        _: String,
        _: String,
        _: Option<DpopSigner<'a>>,
    ) -> Pending<'a, axess_factors::oauth::OAuthClaims> {
        Box::pin(async { Err(OAuthError::Config("no logins here".into())) })
    }
    fn fetch_userinfo_unchecked<'a>(
        &'a self,
        _: &'a str,
        dpop: Option<DpopSigner<'a>>,
    ) -> Pending<'a, axess_factors::oauth::UserInfoClaims> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let refused = match dpop {
            None => OAuthError::DpopKeyRequired,
            Some(_) => OAuthError::Config("no claims here".into()),
        };
        Box::pin(async move { Err(refused) })
    }
    fn revoke_token<'a>(
        &'a self,
        _: &'a str,
        _: Option<&'a str>,
        _: Option<DpopSigner<'a>>,
    ) -> Pending<'a, ()> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Err(OAuthError::TokenExchange(hostile_text())) })
    }
}

fn reason(row: &AuthEvent) -> &str {
    row.error.as_ref().map_or("", |e| e.as_str())
}

// ── The scope ────────────────────────────────────────────────────────────────

/// A session that logged in through acme's `sso` reaches that provider
/// only: a global provider of another name answers `UnknownProvider` under
/// the session's scope and is never called, and the global scope reaches
/// it.
#[tokio::test]
async fn a_tenant_session_reaches_no_global_provider_of_another_name() {
    let (custom, calls) = CustomProvider::new();
    let w = world_beside_global(custom).await;
    let a = tenant_login(&w.authn, &w.acme, "acme", "alice").await;
    let scoped = w.authn.oauth_for_session(&a.session).await;

    let revoked = scoped
        .revoke_oauth_token("custom", "token", None, None)
        .await;
    assert!(
        matches!(revoked, Err(OAuthError::UnknownProvider(_))),
        "{revoked:?}"
    );
    let info = scoped
        .fetch_userinfo("custom", "token", "subject", None)
        .await;
    assert!(
        matches!(info, Err(OAuthError::UnknownProvider(_))),
        "{info:?}"
    );
    let key = axess_factors::oauth::DpopKey::generate(&axess_rng::testing::MockRng::new(1));
    let proof = scoped
        .generate_dpop_proof("custom", &key, "GET", "https://api.example.com/", None)
        .await;
    assert!(
        matches!(proof, Err(OAuthError::UnknownProvider(_))),
        "{proof:?}"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "the global provider was reached"
    );

    let global = w
        .authn
        .oauth_global()
        .revoke_oauth_token("custom", "token", None, None)
        .await;
    assert!(
        matches!(global, Err(OAuthError::TokenExchange(_))),
        "{global:?}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

/// Nor does it reach acme's other provider: the session's token was issued by
/// `sso` and is not sent to `hr`, which exists and answers under the tenant's
/// own scope.
#[tokio::test]
async fn a_tenant_session_reaches_no_other_provider_of_its_tenant() {
    let w = world().await;
    let hr = Idp::start("hr", "client-hr").await;
    w.directory
        .upsert(TenantOAuthProviderRecord {
            name: "hr".into(),
            ..record(tenant("acme"), &hr)
        })
        .await
        .unwrap();
    let a = tenant_login(&w.authn, &w.acme, "acme", "alice").await;
    let revocations = async || {
        let calls = hr.calls().await;
        calls.iter().filter(|c| path_of(c) == "/revoke").count()
    };

    let scoped = w.authn.oauth_for_session(&a.session).await;
    assert_eq!(scoped.tenant(), Some(&tenant("acme")));
    let refused = scoped.revoke_oauth_token("hr", "token", None, None).await;
    assert!(
        matches!(refused, Err(OAuthError::UnknownProvider(_))),
        "{refused:?}"
    );
    assert_eq!(revocations().await, 0, "the token was sent to `hr`");

    let of_tenant = w.authn.oauth_in_tenant(&tenant("acme"));
    assert_eq!(of_tenant.tenant(), Some(&tenant("acme")));
    of_tenant
        .revoke_oauth_token("hr", "token", None, None)
        .await
        .expect("the tenant's own scope reaches it");
    assert_eq!(revocations().await, 1);
}

/// A session that logged in through acme's `sso` reaches a global provider
/// through `oauth_global_for_session`, and every row of the call names the
/// session's user and tenant, as the rows of the session's own scope do.
#[tokio::test]
async fn a_tenant_sessions_call_to_a_global_provider_names_its_user_and_tenant() {
    let (custom, calls) = CustomProvider::new();
    let w = world_beside_global(custom).await;
    let a = tenant_login(&w.authn, &w.acme, "acme", "alice").await;
    let before = w.identity.events().len();

    let scoped = w.authn.oauth_global_for_session(&a.session).await;
    let revoked = scoped
        .revoke_oauth_token("custom", "token", None, None)
        .await;

    assert_eq!(scoped.tenant(), None, "the global registration");
    assert!(
        matches!(revoked, Err(OAuthError::TokenExchange(_))),
        "{revoked:?}"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "the global provider was reached"
    );
    let rows = w.identity.events().split_off(before);
    assert_eq!(rows.len(), 2, "the request and its refusal: {rows:?}");
    for row in &rows {
        assert_eq!(row.user_id, Some(a.user.id), "{row:?}");
        assert_eq!(row.tenant_id, Some(tenant("acme")), "{row:?}");
    }
}

/// A login-tenant record whose provider name is empty does not read: the
/// session's scope refuses every name, and no global provider is read in
/// the tenant's stead.
#[tokio::test]
async fn a_login_tenant_record_with_an_empty_provider_refuses_every_name() {
    let (custom, calls) = CustomProvider::new();
    let w = world_beside_global(custom).await;
    let session = nameless_login(&w).await;
    let record = json!({ "tenant": tenant("acme").to_string(), "provider": "" });
    let key = axess_factors::oauth::keys::LOGIN_TENANT;
    assert_eq!(session.get_custom(key).await, Some(record));

    let scoped = w.authn.oauth_for_session(&session).await;

    assert!(scoped.is_refused());
    for name in ["custom", "sso"] {
        let revoked = scoped
            .revoke_oauth_token(name, "token-of-a-refused-scope", None, None)
            .await;
        assert!(
            matches!(revoked, Err(OAuthError::UnknownProvider(_))),
            "{name}: {revoked:?}"
        );
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "the global provider was reached"
    );
    assert_eq!(
        requests_carrying(&w.acme, "/revoke", "token-of-a-refused-scope").await,
        0,
        "the tenant's provider was reached"
    );
}

// ── UserInfo failures ────────────────────────────────────────────────────────

/// Each failed UserInfo call writes a `LoginAttempt` failure row with its
/// reason, naming the provider and the scope's user and tenant: no access
/// token, a name the scope does not resolve, a response about another
/// subject, a provider that refused the token, and a provider that binds
/// tokens asked without the key.
#[tokio::test]
async fn each_failed_userinfo_call_writes_its_row() {
    let (custom, _) = CustomProvider::new();
    let w = world_beside_global(custom).await;
    let a = tenant_login(&w.authn, &w.acme, "acme", "alice").await;
    let before = w.identity.events().len();
    let scoped = w.authn.oauth_for_session(&a.session).await;
    let subject = w.acme.subject();

    let refusals = [
        scoped.fetch_userinfo("sso", "", &subject, None).await,
        scoped
            .fetch_userinfo("nobody", "access-from-acme", &subject, None)
            .await,
        scoped
            .fetch_userinfo("sso", "access-from-acme", "someone-else", None)
            .await,
    ];
    w.acme.server.reset().await;
    Mock::given(method("GET"))
        .and(path("/userinfo"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&w.acme.server)
        .await;
    let rejected = scoped
        .fetch_userinfo("sso", "access-from-acme", &subject, None)
        .await;
    let unbound = w
        .authn
        .oauth_global()
        .fetch_userinfo("custom", "token", "subject", None)
        .await;
    for refused in refusals.iter().chain([&rejected, &unbound]) {
        assert!(refused.is_err(), "{refused:?}");
    }
    assert!(
        matches!(refusals[2], Err(OAuthError::SubjectMismatch)),
        "{:?}",
        refusals[2]
    );

    let rows = w.identity.events().split_off(before);
    let written: Vec<(&str, Option<FactorKind>)> = rows
        .iter()
        .map(|row| (reason(row), row.factor_kind.clone()))
        .collect();
    let sso = || {
        Some(FactorKind::Federated(FederatedProvider::Custom(
            "sso".into(),
        )))
    };
    let named = |name: &str| {
        Some(FactorKind::Federated(FederatedProvider::Custom(
            name.into(),
        )))
    };
    assert_eq!(
        written,
        vec![
            ("userinfo_no_token", sso()),
            ("userinfo_unknown_provider", named("nobody")),
            ("userinfo_subject_mismatch", sso()),
            ("userinfo_provider_rejected", sso()),
            ("userinfo_dpop_key_missing", named("custom")),
        ],
        "{rows:?}"
    );
    for row in &rows {
        assert_eq!(row.event_type, AuthEventType::LoginAttempt, "{row:?}");
        assert_eq!(row.event_status, AuthEventStatus::Failure, "{row:?}");
    }
    for row in &rows[..4] {
        assert_eq!(row.user_id, Some(a.user.id), "{row:?}");
        assert_eq!(row.tenant_id, Some(tenant("acme")), "{row:?}");
    }
    assert!(
        rows[4].user_id.is_none() && rows[4].tenant_id.is_none(),
        "the global scope names no user and no tenant: {:?}",
        rows[4]
    );
}

// ── A provider's own text ────────────────────────────────────────────────────

/// A provider of the deployment's own refuses a revocation with a text of
/// its choosing: the outcome row carries it escaped and cut at the bound
/// every remote error text is held to, so it neither forges a log line nor
/// runs to kilobytes.
#[tokio::test]
async fn a_providers_refusal_text_reaches_the_revocation_row_escaped_and_cut() {
    let (custom, _) = CustomProvider::new();
    let w = world_beside_global(custom).await;

    let refused = w
        .authn
        .oauth_global()
        .revoke_oauth_token("custom", "token", None, None)
        .await;

    assert!(
        matches!(refused, Err(OAuthError::TokenExchange(_))),
        "{refused:?}"
    );
    let rows: Vec<_> = w
        .identity
        .events()
        .into_iter()
        .filter(|row| row.event_type == AuthEventType::LogoutAttempt)
        .collect();
    assert_eq!(rows.len(), 2, "{rows:?}");
    let outcome = reason(&rows[1]);
    let prefix = "oauth token revocation refused: ";
    assert!(outcome.starts_with(prefix), "{outcome}");
    assert!(
        outcome.len() <= prefix.len() + axess_factors::http_body::ERROR_BODY_BYTES,
        "{} bytes",
        outcome.len()
    );
    assert!(
        !outcome.chars().any(char::is_control),
        "a control character reached the row: {outcome:?}"
    );
    assert!(
        outcome.contains("refused\\r\\nINFO forged line"),
        "{outcome}"
    );
}

// ── The kind a row names ─────────────────────────────────────────────────────

/// A store that, once armed, answers reads and, after the read it was armed
/// for, writes the record it was armed with: a tenant's record that changes
/// between two reads of one call.
struct ChangesAfterARead {
    inner: Arc<MemoryTenantOAuthProviderStore>,
    /// The reads still to answer before the change, the one that makes it
    /// included, and the record it writes.
    next: Mutex<Option<(usize, TenantOAuthProviderRecord)>>,
}

impl ChangesAfterARead {
    /// Write `record` once the `after`th read from now is answered.
    fn arm(&self, record: TenantOAuthProviderRecord, after: usize) {
        *self.next.lock().unwrap() = Some((after, record));
    }

    /// The record to write after the read being answered, when it is the
    /// read the change waits for.
    fn due(&self) -> Option<TenantOAuthProviderRecord> {
        let mut next = self.next.lock().unwrap();
        match next.take() {
            Some((after, record)) if after > 1 => {
                *next = Some((after - 1, record));
                None
            }
            due => due.map(|(_, record)| record),
        }
    }
}

type Answer<T> = Result<T, TenantOAuthProviderStoreError>;

impl TenantOAuthProviderStore for ChangesAfterARead {
    async fn get(
        &self,
        tenant: &TenantId,
        name: &str,
    ) -> Answer<Option<TenantOAuthProviderRecord>> {
        let found = self.inner.get(tenant, name).await;
        if let Some(next) = self.due() {
            self.inner.put(next).await.expect("the change is written");
        }
        found
    }

    fn put(
        &self,
        record: TenantOAuthProviderRecord,
    ) -> impl Future<Output = Answer<TenantOAuthProviderRecord>> + Send {
        self.inner.put(record)
    }

    fn put_if_revision(
        &self,
        record: TenantOAuthProviderRecord,
        expected: u64,
    ) -> impl Future<Output = Answer<Option<TenantOAuthProviderRecord>>> + Send {
        self.inner.put_if_revision(record, expected)
    }

    fn reassign_pair(
        &self,
        record: TenantOAuthProviderRecord,
    ) -> impl Future<Output = Answer<ReassignedPair>> + Send {
        self.inner.reassign_pair(record)
    }

    fn delete(&self, tenant: &TenantId, name: &str) -> impl Future<Output = Answer<bool>> + Send {
        self.inner.delete(tenant, name)
    }

    fn list_by_issuer(
        &self,
        issuer: &str,
    ) -> impl Future<Output = Answer<Vec<TenantOAuthProviderRecord>>> + Send {
        self.inner.list_by_issuer(issuer)
    }

    fn list(
        &self,
        tenant: &TenantId,
    ) -> impl Future<Output = Answer<Vec<TenantOAuthProviderRecord>>> + Send {
        self.inner.list(tenant)
    }

    fn list_all(&self) -> impl Future<Output = Answer<Vec<TenantOAuthProviderRecord>>> + Send {
        self.inner.list_all()
    }
}

/// A helper the test calls under acme's session.
#[derive(Debug, Clone, Copy)]
enum Helper {
    Revoke,
    Refresh,
    Userinfo,
}

impl Helper {
    /// The endpoint the call reaches at the identity provider.
    fn endpoint(self) -> &'static str {
        match self {
            Self::Revoke => "/revoke",
            Self::Refresh => "/token",
            Self::Userinfo => "/userinfo",
        }
    }

    /// The token the call sends, which no other request carries.
    fn token(self) -> &'static str {
        match self {
            Self::Revoke => "revoked-by-the-kind-test",
            Self::Refresh => "refreshed-by-the-kind-test",
            Self::Userinfo => "presented-by-the-kind-test",
        }
    }

    async fn call(self, authn: &Authn, login: &Login) -> Result<(), OAuthError> {
        let scoped = authn.oauth_for_session(&login.session).await;
        match self {
            Self::Revoke => {
                scoped
                    .revoke_oauth_token("sso", self.token(), None, None)
                    .await
            }
            Self::Refresh => scoped
                .refresh_oauth_token("sso", self.token(), "user-of-acme", None, None)
                .await
                .map(|_| ()),
            Self::Userinfo => scoped
                .fetch_userinfo("sso", self.token(), "someone-else", None)
                .await
                .map(|_| ()),
        }
    }
}

/// Acme's `sso` over [`ChangesAfterARead`], beside another identity
/// provider that a change of acme's record points it at.
struct ChangingWorld {
    acme: Idp,
    other: Idp,
    store: Arc<ChangesAfterARead>,
    identity: MockIdentityStore,
    authn: Authn,
}

impl ChangingWorld {
    async fn start() -> Self {
        let clock = frozen_clock();
        let acme = Idp::start("acme", "client-acme").await;
        let other = Idp::start("other", "client-other").await;
        let store = Arc::new(ChangesAfterARead {
            inner: Arc::new(MemoryTenantOAuthProviderStore::new()),
            next: Mutex::new(None),
        });
        let directory = Arc::new(
            StoredTenantOAuthProviders::new_unencrypted(
                store.clone(),
                axess_core::testing::oauth_tenant::ownership_assumed(),
            )
            .with_egress_policy(
                axess_factors::egress::EgressPolicy::screened_allowing_loopback_http(),
            )
            .with_clock(Arc::new(clock.clone())),
        );
        directory
            .upsert(record(tenant("acme"), &acme))
            .await
            .unwrap();
        let identity = MockIdentityStore::new()
            .with_clock(clock.clone())
            .with_tenant(tenant_row("acme"))
            .with_user(user("alice", "acme"));
        let authn = AuthnService::builder(identity.clone(), MockFactorStore::new())
            .with_clock(clock.clone())
            .with_tenant_oauth_providers(directory)
            .with_registry(MemorySessionRegistry::new().with_clock(Arc::new(clock.clone())))
            .build()
            .with_audit_context(RequestAudit::for_test(AuditContext::default()));
        Self {
            acme,
            other,
            store,
            identity,
            authn,
        }
    }

    /// Re-point acme's `sso` at the other identity provider, configured as
    /// `Microsoft`, once the `after`th read of the record from now is
    /// answered.
    fn change_after(&self, after: usize) {
        self.store.arm(
            TenantOAuthProviderRecord {
                issuer: self.other.issuer.clone(),
                client_id: self.other.client_id.clone(),
                kind: Some(FederatedProvider::Microsoft),
                ..record(tenant("acme"), &self.acme)
            },
            after,
        );
    }

    /// The kind of the provider a call reached: that of the one identity
    /// provider that received the call's request at `endpoint`, the one
    /// carrying `token`.
    async fn kind_reached(&self, endpoint: &str, token: &str) -> Result<FederatedProvider, String> {
        match (
            requests_carrying(&self.acme, endpoint, token).await,
            requests_carrying(&self.other, endpoint, token).await,
        ) {
            (1, 0) => Ok(FederatedProvider::Custom("sso".into())),
            (0, 1) => Ok(FederatedProvider::Microsoft),
            calls => Err(format!("one provider is reached, not {calls:?}")),
        }
    }
}

/// `Ok` when `rows` are some and each names `kind`; what is wrong
/// otherwise.
fn each_names(rows: &[AuthEvent], kind: &FederatedProvider) -> Result<(), String> {
    if rows.is_empty() {
        return Err("no row was written".into());
    }
    let named = Some(FactorKind::Federated(kind.clone()));
    match rows.iter().find(|row| row.factor_kind != named) {
        Some(row) => Err(format!("a row does not name {kind:?}: {row:?}")),
        None => Ok(()),
    }
}

/// Acme's record changes after the `after`th read of `helper`'s call: `Ok`
/// when the call answers as it should and each row it wrote names the kind
/// of the provider it reached.
async fn a_helper_call_while_the_record_changes(
    helper: Helper,
    after: usize,
) -> Result<(), String> {
    let w = ChangingWorld::start().await;
    let login = tenant_login(&w.authn, &w.acme, "acme", "alice").await;
    let before = w.identity.events().len();
    w.change_after(after);

    let answered = helper.call(&w.authn, &login).await;

    let as_it_should = match helper {
        Helper::Userinfo => matches!(answered, Err(OAuthError::SubjectMismatch)),
        Helper::Revoke | Helper::Refresh => answered.is_ok(),
    };
    if !as_it_should {
        return Err(format!("the call answered {answered:?}"));
    }
    let reached = w.kind_reached(helper.endpoint(), helper.token()).await?;
    each_names(&w.identity.events()[before..], &reached)
}

/// Acme's `sso` is re-pointed at another identity provider, with another
/// kind, once the first, the second or the third read of its record in one
/// call is answered: before the call reads the provider, between the
/// provider and a kind read apart from it, or after both. Whichever
/// provider the call reached, every row it wrote names that provider's
/// kind.
#[tokio::test]
async fn a_helpers_rows_name_the_kind_of_the_provider_it_reached() {
    let mut mislabelled = Vec::new();
    for helper in [Helper::Revoke, Helper::Refresh, Helper::Userinfo] {
        for after in 1..=3 {
            if let Err(wrong) = a_helper_call_while_the_record_changes(helper, after).await {
                mislabelled.push(format!("{helper:?}, changed after read {after}: {wrong}"));
            }
        }
    }
    assert!(mislabelled.is_empty(), "{mislabelled:#?}");
}

/// Acme's record changes after the `after`th read once a login has begun:
/// `Ok` when the login finishes and completes, and the rows that carry a
/// kind (the finish's and the login's) and the session's assurance name the
/// kind of the provider its callback reached.
async fn a_login_while_the_record_changes(after: usize) -> Result<(), String> {
    const CODE: &str = "code-of-the-kind-test";
    let w = ChangingWorld::start().await;
    let session = test_session();
    let acme = tenant("acme");
    w.authn
        .begin_oauth_login_with_tenant_provider(
            "sso",
            &OAuthLoginOptions::default(),
            &acme,
            &session,
        )
        .await
        .map_err(|e| format!("begin: {e:?}"))?;
    let (nonce, csrf) = nonce_and_csrf(&session).await;
    w.acme.issue(&nonce);
    let before = w.identity.events().len();
    w.change_after(after);

    let claims = w
        .authn
        .finish_oauth_login(
            OAuthCallbackRoute::of_tenant(&acme, "sso"),
            CODE,
            &csrf,
            None,
            &session,
        )
        .await
        .map_err(|e| format!("finish: {e:?}"))?;
    w.authn
        .complete_oauth_login(&user("alice", "acme"), &claims, &session)
        .await
        .map_err(|e| format!("complete: {e:?}"))?;

    let reached = w.kind_reached("/token", CODE).await?;
    let rows: Vec<_> = w.identity.events()[before..]
        .iter()
        .filter(|row| row.factor_kind.is_some())
        .cloned()
        .collect();
    if rows.len() != 2 {
        return Err(format!("the finish's row and the login's, not {rows:?}"));
    }
    each_names(&rows, &reached)?;
    let assurance = session.assurance().await;
    match assurance.as_slice() {
        [one] if one.kind == FactorKind::Federated(reached.clone()) => Ok(()),
        other => Err(format!(
            "the session's assurance is {other:?}, not {reached:?}"
        )),
    }
}

/// Acme's `sso` is re-pointed at another identity provider, with another
/// kind, once the first, the second or the third read of its record after
/// a login has begun is answered. Whichever provider the callback reached,
/// the finish's row, the login's row and the session's assurance name that
/// provider's kind.
#[tokio::test]
async fn a_logins_rows_and_session_name_the_kind_of_the_provider_its_callback_reached() {
    let mut mislabelled = Vec::new();
    for after in 1..=3 {
        if let Err(wrong) = a_login_while_the_record_changes(after).await {
            mislabelled.push(format!("changed after read {after}: {wrong}"));
        }
    }
    assert!(mislabelled.is_empty(), "{mislabelled:#?}");
}
