//! No call of the service begins or completes anything on a session that
//! could not be checked.
//!
//! Nothing of such a request's session is stored, so a person told that they
//! are signed in would go on as whoever the client's session belongs to. The
//! walk makes every call that takes a session, and the list it is held to is
//! read from the sources, so a call added without a refusal fails here.

use super::super::error::AuthnError;
use super::super::{AuditContext, RequestAudit, SessionUnverified};
use super::AuthnService;
use crate::session::extractor::AuthSession;
use crate::session::layer::{SessionHandle, SessionInner};
use crate::testing::MemoryRefreshTokenStore;
use crate::testing::fixtures::{session_for, test_clock, test_tenant, test_user};
use crate::testing::mock_authn::{CallLog, MockFactorStore, MockIdentityStore};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Every public call that takes an `AuthSession` and refuses one that could
/// not be checked. The walk makes each.
const REFUSING: [&str; 23] = [
    "begin_discoverable_login",
    "begin_discoverable_login_in_tenant",
    "begin_discoverable_login_with",
    "begin_fido2_registration",
    "begin_fido2_registration_with",
    "begin_impersonation",
    "begin_impersonation_across_tenants",
    "begin_login",
    "begin_oauth_login",
    "begin_oauth_login_in_tenant",
    "begin_oauth_login_with_tenant_provider",
    "begin_signup",
    "begin_step_up",
    "begin_step_up_for",
    "complete_oauth_login",
    "complete_signup",
    "delete_fido2_credential",
    "finish_discoverable_login",
    "finish_fido2_registration",
    "finish_oauth_login",
    "finish_oauth_login_jarm",
    "issue_refresh_token",
    "login_with_password",
];

/// The calls of a login in progress, and of a session's key, which refuse as
/// well.
const REFUSING_ON_THE_WAY: [&str; 4] = [
    "prepare_factor",
    "prepare_factor_choice",
    "rotate_session",
    "verify_factor",
];

/// The public calls that take an `AuthSession` and answer for an unchecked one
/// in a way of their own, with that way.
const ANSWERING: [(&str, &str); 7] = [
    ("check_session", "`SessionUnverified`, its own error"),
    ("enforce", "`SessionUnverified`, its own error"),
    ("end_impersonation", "`SessionNotEnded`"),
    ("logout", "`SessionNotEnded`"),
    ("new", "`SessionResolver`, which resolves to `Unavailable`"),
    ("oauth_for_session", "a scope that reaches no provider"),
    ("oauth_global_for_session", "rows that name nobody"),
];

/// Whether an error is the refusal of a session that could not be checked.
trait Refusal {
    fn is_unverified(&self) -> bool;
}

impl<E: std::error::Error + Send + Sync + 'static> Refusal for AuthnError<E> {
    fn is_unverified(&self) -> bool {
        matches!(self, Self::SessionUnverified(SessionUnverified))
    }
}

#[cfg(feature = "oauth")]
impl Refusal for axess_factors::oauth::OAuthError {
    fn is_unverified(&self) -> bool {
        matches!(self, Self::SessionUnverified)
    }
}

/// The calls made so far, over one session that could not be checked and
/// stores that log every call.
struct Walk {
    session: AuthSession,
    log: CallLog,
    made: BTreeSet<&'static str>,
}

impl Walk {
    /// Hold `answer`, of the call `name`, to the refusal, before any store
    /// was asked and with the session as it was.
    async fn refused<T, E: Refusal + std::fmt::Debug>(
        &mut self,
        name: &'static str,
        answer: Result<T, E>,
    ) {
        match answer {
            Ok(_) => panic!("{name} went on"),
            Err(error) => assert!(error.is_unverified(), "{name}: {error:?}"),
        }
        assert_eq!(self.log.calls(), Vec::<&str>::new(), "{name} asked a store");
        let inner = self.session.handle().0.read().await;
        assert!(
            inner.data.auth_state.is_guest() && !inner.modified && !inner.regenerate,
            "{name} wrote to the session"
        );
        drop(inner);
        self.made.insert(name);
    }
}

#[tokio::test]
async fn every_call_refuses_a_session_that_could_not_be_checked() {
    let log = CallLog::new();
    let clock = test_clock();
    let (alice, bob) = (test_user("u1", "alice"), test_user("u2", "bob"));
    let service = AuthnService::builder(
        MockIdentityStore::new()
            .with_clock(clock.clone())
            .with_call_log(&log)
            .with_tenant(test_tenant())
            .with_user(alice.clone())
            .with_user(bob.clone()),
        MockFactorStore::new().with_call_log(&log),
    )
    .with_clock(clock.clone())
    .build()
    .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = AuthSession::from_handle(SessionHandle::new(SessionInner::detached_unverified()));
    let mut walk = Walk {
        session: session.clone(),
        log,
        made: BTreeSet::new(),
    };
    let s = &session;

    let answer = service.begin_login("alice", "default", s).await;
    walk.refused("begin_login", answer).await;
    let answer = service
        .login_with_password("alice", "default", "Sample2+", s)
        .await;
    walk.refused("login_with_password", answer).await;
    let answer = service.prepare_factor(s).await;
    walk.refused("prepare_factor", answer).await;
    let totp = crate::authn::factor::FactorKind::Totp;
    let answer = service.prepare_factor_choice(s, totp.clone()).await;
    walk.refused("prepare_factor_choice", answer).await;
    let password = crate::authn::factor::FactorCredential::Password(
        crate::authn::factor::ZeroizedString::new("Sample2+"),
    );
    let answer = service.verify_factor(&password, s).await;
    walk.refused("verify_factor", answer).await;
    let answer = service.begin_step_up(s, vec![totp]).await;
    walk.refused("begin_step_up", answer).await;
    let step_up = crate::authn::assurance::StepUp::Totp;
    let answer = service.begin_step_up_for(s, &step_up).await;
    walk.refused("begin_step_up_for", answer).await;
    let answer = service
        .begin_signup(test_user("u3", "carol"), None, "default", s)
        .await;
    walk.refused("begin_signup", answer).await;
    let answer = service.complete_signup(s, "secret").await;
    walk.refused("complete_signup", answer).await;
    let answer = service.begin_impersonation(&alice, &bob, s).await;
    walk.refused("begin_impersonation", answer).await;
    let answer = service
        .begin_impersonation_across_tenants(&alice.id, &bob, s)
        .await;
    walk.refused("begin_impersonation_across_tenants", answer)
        .await;
    let answer = service.rotate_session(s).await;
    walk.refused("rotate_session", answer).await;
    let tokens = MemoryRefreshTokenStore::new().with_clock(Arc::new(clock));
    let config = crate::session::RefreshTokenConfig::default();
    let answer = service
        .issue_refresh_token(s, &tokens, &config, None, None)
        .await;
    walk.refused("issue_refresh_token", answer).await;

    #[cfg(feature = "fido2")]
    passkeys(&service, &alice, &mut walk).await;
    #[cfg(feature = "oauth")]
    oauth(&service, &alice, &mut walk).await;

    #[cfg(all(feature = "fido2", feature = "oauth"))]
    {
        let named = REFUSING.into_iter().chain(REFUSING_ON_THE_WAY);
        assert_eq!(walk.made, named.collect::<BTreeSet<_>>());
    }
}

#[cfg(any(feature = "fido2", feature = "oauth"))]
type Service = super::RequestAuthnService<MockIdentityStore, MockFactorStore>;

#[cfg(feature = "fido2")]
async fn passkeys(service: &Service, user: &crate::authn::types::User, walk: &mut Walk) {
    use crate::testing::fixtures::tid;
    use webauthn_rs::prelude::{CredentialID, PublicKeyCredential, RegisterPublicKeyCredential};

    let session = walk.session.clone();
    let s = &session;
    let answer = service.begin_discoverable_login(s).await;
    walk.refused("begin_discoverable_login", answer).await;
    let answer = service
        .begin_discoverable_login_in_tenant(&tid("t1"), s)
        .await;
    walk.refused("begin_discoverable_login_in_tenant", answer)
        .await;
    let answer = service
        .begin_discoverable_login_with(s, super::DiscoverableLogin::default())
        .await;
    walk.refused("begin_discoverable_login_with", answer).await;
    let assertion: PublicKeyCredential = serde_json::from_value(serde_json::json!({
        "id": "AAAA", "rawId": "AAAA", "type": "public-key",
        "response": { "authenticatorData": "AAAA", "clientDataJSON": "AAAA",
                      "signature": "AAAA", "userHandle": null }
    }))
    .expect("an assertion");
    let answer = service
        .finish_discoverable_login(&assertion, user, &[], s)
        .await;
    walk.refused("finish_discoverable_login", answer).await;
    let answer = service.begin_fido2_registration(user, s).await;
    walk.refused("begin_fido2_registration", answer).await;
    let ceremony = crate::authn::factor::Fido2Ceremony::Passkey;
    let answer = service
        .begin_fido2_registration_with(user, s, &ceremony)
        .await;
    walk.refused("begin_fido2_registration_with", answer).await;
    let attestation: RegisterPublicKeyCredential = serde_json::from_value(serde_json::json!({
        "id": "AAAA", "rawId": "AAAA", "type": "public-key",
        "response": { "attestationObject": "AAAA", "clientDataJSON": "AAAA" }
    }))
    .expect("an attestation");
    let answer = service
        .finish_fido2_registration(user, &attestation, "a key", s)
        .await;
    walk.refused("finish_fido2_registration", answer).await;
    let credential = CredentialID::from(vec![0u8; 3]);
    let answer = service
        .delete_fido2_credential(user, s, &credential, 0)
        .await;
    walk.refused("delete_fido2_credential", answer).await;
}

#[cfg(feature = "oauth")]
async fn oauth(service: &Service, user: &crate::authn::types::User, walk: &mut Walk) {
    use super::OAuthCallbackRoute;
    use crate::testing::fixtures::tid;
    use axess_factors::oauth::{OAuthClaims, OAuthLoginOptions};

    let session = walk.session.clone();
    let s = &session;
    let options = OAuthLoginOptions::default();
    let route = OAuthCallbackRoute::global("sso");
    let answer = service.begin_oauth_login("sso", &options, s).await;
    walk.refused("begin_oauth_login", answer).await;
    let answer = service
        .begin_oauth_login_in_tenant("sso", &options, &tid("t1"), s)
        .await;
    walk.refused("begin_oauth_login_in_tenant", answer).await;
    let answer = service
        .begin_oauth_login_with_tenant_provider("sso", &options, &tid("t1"), s)
        .await;
    walk.refused("begin_oauth_login_with_tenant_provider", answer)
        .await;
    let answer = service
        .finish_oauth_login(route, "code", "state", None, s)
        .await;
    walk.refused("finish_oauth_login", answer).await;
    let route = OAuthCallbackRoute::global("sso");
    let answer = service.finish_oauth_login_jarm(route, "a.b.c", s).await;
    walk.refused("finish_oauth_login_jarm", answer).await;
    let claims = OAuthClaims {
        provider: "sso".into(),
        subject: "external-sub-123".into(),
        email: None,
        email_verified: None,
        name: None,
        groups: vec![],
        roles: vec![],
        access_token: None,
        refresh_token: None,
        oidc_sid: None,
        id_token_hint: None,
        additional_claims: serde_json::Value::Null,
        nonce: None,
        dpop_key: None,
    };
    let answer = service.complete_oauth_login(user, &claims, s).await;
    walk.refused("complete_oauth_login", answer).await;

    assert!(service.oauth_for_session(s).await.is_refused());
}

/// Nor does a call that names no call of its own go unnoticed: a session that
/// was checked passes the refusal, so the walk proves the refusal and not a
/// service that refuses everything.
#[tokio::test]
async fn a_checked_session_passes_the_refusal() {
    let session = session_for(&test_user("u1", "alice")).await;
    assert_eq!(session.require_checked().await, Ok(()));
}

/// Every `.rs` file under `dir` that is no test's.
fn sources(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("the crate's sources") {
        let path = entry.expect("an entry").path();
        let name = path
            .file_name()
            .expect("a name")
            .to_string_lossy()
            .into_owned();
        if name.contains("test") {
            continue;
        }
        if path.is_dir() {
            sources(&path, found);
        } else if name.ends_with(".rs") {
            found.push(path);
        }
    }
}

/// The names of the public functions of `text` that take an `AuthSession`.
fn takes_a_session(text: &str) -> Vec<String> {
    let mut names = Vec::new();
    for start in [
        "\n    pub async fn ",
        "\n    pub fn ",
        "\npub async fn ",
        "\npub fn ",
    ] {
        for (at, _) in text.match_indices(start) {
            let rest = &text[at + start.len()..];
            let name: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            // Up to the body: the parameters and the answer.
            let signature = rest.split(['{', ';']).next().unwrap_or_default();
            let parameters = signature.split("->").next().unwrap_or_default();
            if parameters.contains("AuthSession") {
                names.push(name);
            }
        }
    }
    names
}

/// The lists above are the sources': a public call that takes a session is
/// refused in the walk, or answers in a way that is written down.
#[test]
fn no_call_that_takes_a_session_is_left_out() {
    let mut files = Vec::new();
    sources(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    assert!(files.len() > 100, "{} files", files.len());
    let mut in_the_sources = BTreeSet::new();
    for file in files {
        let text = std::fs::read_to_string(&file).expect("a source file");
        in_the_sources.extend(takes_a_session(&text));
    }
    let listed: BTreeSet<String> = REFUSING
        .into_iter()
        .chain(REFUSING_ON_THE_WAY)
        .chain(ANSWERING.map(|(name, _)| name))
        .map(str::to_owned)
        .collect();
    assert_eq!(
        in_the_sources, listed,
        "a public call that takes an `AuthSession` refuses one that could not be checked \
         (`require_checked`), and the walk makes it"
    );
}
