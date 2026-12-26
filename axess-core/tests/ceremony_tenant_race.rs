//! A login begun for one tenant signs in no user of another, and nobody is
//! signed in by another person's passkey, wherever another request of the
//! same browser falls between the store calls of the first, and however much
//! custom data the session holds.

#![cfg(all(
    feature = "oauth",
    feature = "fido2",
    feature = "testing",
    feature = "memory"
))]

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axess_core::authn::factor::{
    FactorConfig, FactorCredential, FactorKind, FederatedProvider, Fido2Config, Fido2Credential,
};
use axess_core::authn::ids::{TenantId, UserId};
use axess_core::authn::service::{AuthnService, FactorOutcome, LoginOutcome, OAuthCallbackRoute};
use axess_core::authn::store::AuthMethod;
use axess_core::authn::types::{AuthnScope, User};
use axess_core::authn::{AuditContext, RequestAudit};
use axess_core::federation::oauth_tenant::{
    IssuerFuture, IssuerProviders, ProviderWithKindFuture, TenantOAuthProviders,
};
use axess_core::session::extractor::AuthSession;
use axess_core::session::store::{
    ConditionalUpdate, CycleOutcome, MemorySessionRegistry, MemorySessionStore, SessionStore,
};
use axess_core::session::{SessionData, SessionKey, Sessions, UnrecordedSessionEnds};
use axess_core::testing::MockClock;
use axess_core::testing::fixtures as common;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_factors::fido2::{
    DefaultFido2Provider, Fido2Authentication, Fido2Ceremony, Fido2Key, Fido2Provider,
    Fido2Registration,
};
use axess_factors::oauth::{
    MockOAuthProvider, OAuthClaims, OAuthLoginOptions, OAuthProvider, keys,
};
use axum::{
    Router,
    body::Body,
    http::{Request, header},
    routing::get,
};
use tower::ServiceExt;
use webauthn_rs::prelude::*;

type Interruption = Pin<Box<dyn Future<Output = ()> + Send>>;

/// A store that lets another request run whole before one of its loads or
/// writes.
#[derive(Clone)]
struct Interrupted {
    inner: MemorySessionStore,
    /// The calls still to pass, and what runs before the one after them.
    before: Arc<Mutex<Option<(usize, Interruption)>>>,
}

type Unanswered = <MemorySessionStore as SessionStore>::Error;

impl Interrupted {
    fn due(&self) -> Option<Interruption> {
        let mut before = self.before.lock().unwrap();
        match before.take()? {
            (0, other) => Some(other),
            (left, other) => {
                *before = Some((left - 1, other));
                None
            }
        }
    }
}

impl SessionStore for Interrupted {
    type Error = Unanswered;

    fn is_unreadable_row(error: &Self::Error) -> bool {
        MemorySessionStore::is_unreadable_row(error)
    }

    async fn find_sessions_for_user(
        &self,
        user: &UserId,
        limit: usize,
    ) -> Result<Vec<(SessionKey, SessionData)>, Unanswered> {
        self.inner.find_sessions_for_user(user, limit).await
    }

    async fn load(&self, key: &SessionKey) -> Result<Option<SessionData>, Unanswered> {
        if let Some(other) = self.due() {
            other.await;
        }
        self.inner.load(key).await
    }

    async fn save(
        &self,
        key: &SessionKey,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<(), Unanswered> {
        if let Some(other) = self.due() {
            other.await;
        }
        self.inner.save(key, data, ttl).await
    }

    async fn delete(&self, key: &SessionKey) -> Result<(), Unanswered> {
        self.inner.delete(key).await
    }

    async fn cycle(
        &self,
        old: &SessionKey,
        new: &SessionKey,
        data: &SessionData,
        ttl: Duration,
        require_old: bool,
    ) -> Result<CycleOutcome, Unanswered> {
        if let Some(other) = self.due() {
            other.await;
        }
        self.inner.cycle(old, new, data, ttl, require_old).await
    }

    async fn update(
        &self,
        key: &SessionKey,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<bool, Unanswered> {
        if let Some(other) = self.due() {
            other.await;
        }
        self.inner.update(key, data, ttl).await
    }

    async fn update_if_revision(
        &self,
        key: &SessionKey,
        expected_revision: u64,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<ConditionalUpdate, Unanswered> {
        if let Some(other) = self.due() {
            other.await;
        }
        self.inner
            .update_if_revision(key, expected_revision, data, ttl)
            .await
    }

    async fn prune_expired(&self) -> Result<u64, Unanswered> {
        self.inner.prune_expired().await
    }
}

/// Whom a login is begun for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum For {
    /// A tenant Alice is not in, with the global provider.
    Other,
    /// The same, with the provider that tenant configured.
    OthersProvider,
    /// Alice's tenant, with the global provider.
    Own,
    /// The same, with the provider her tenant configured.
    OwnProvider,
    /// No tenant.
    Nobody,
}

impl For {
    fn tenant(self) -> Option<TenantId> {
        match self {
            Self::Other | Self::OthersProvider => Some(common::tid("other")),
            Self::Own | Self::OwnProvider => Some(alice().tenant_id),
            Self::Nobody => None,
        }
    }

    /// Whether the login may sign Alice in.
    fn admits_alice(self) -> bool {
        self.tenant()
            .is_none_or(|tenant| tenant == alice().tenant_id)
    }

    /// The redirect URI registered for the provider the login began with.
    fn route(self, tenant: &TenantId) -> OAuthCallbackRoute<'_> {
        match self {
            Self::OthersProvider | Self::OwnProvider => {
                OAuthCallbackRoute::of_tenant(tenant, "idp")
            }
            _ => OAuthCallbackRoute::global("idp"),
        }
    }
}

/// Which login each proof belongs to, kept outside the session: what the
/// session says of itself is under test.
#[derive(Default)]
struct Ledger {
    /// The `state` or the challenge each begin handed out.
    begun: Mutex<HashMap<String, For>>,
    /// The claim lock each callback left, and the login it finished.
    finished: Mutex<HashMap<String, For>>,
    /// The challenge of the last assertion accepted.
    accepted: Mutex<Option<String>>,
    /// The logins that signed Alice in.
    signed_in: Mutex<Vec<For>>,
    /// Whose keys each challenge of a login with a user name is answered with.
    issued: Mutex<HashMap<String, UserId>>,
    /// Who answered a challenge of theirs.
    proved: Mutex<Vec<UserId>>,
    /// Who was found signed in, or let in, without having done so.
    impostors: Mutex<Vec<String>>,
}

impl Ledger {
    fn begun_for(&self, proof: &str) -> Option<For> {
        self.begun.lock().unwrap().get(proof).copied()
    }

    /// What signed somebody in who may not be: a login of another tenant, or
    /// another person's proof.
    fn wrong(&self) -> Vec<String> {
        let signed_in = self.signed_in.lock().unwrap();
        let others = signed_in.iter().filter(|login| !login.admits_alice());
        let mut wrong: Vec<_> = others.map(|login| format!("{login:?}")).collect();
        wrong.append(&mut self.impostors.lock().unwrap());
        wrong
    }

    /// Whether `user` answered a challenge that is theirs; if not, `how` they
    /// were let in is wrong.
    fn check_proof(&self, user: Option<UserId>, how: &str) {
        let Some(user) = user else { return };
        if !self.proved.lock().unwrap().contains(&user) {
            let name = if user == alice().id {
                "alice"
            } else {
                "mallory"
            };
            let mut impostors = self.impostors.lock().unwrap();
            impostors.push(format!("{name}, by another's proof, at {how}"));
        }
    }
}

/// Every tenant's own provider `idp`.
struct TenantsOwn(Arc<MockOAuthProvider>);

impl TenantOAuthProviders for TenantsOwn {
    fn built_providers(&self) -> Vec<Arc<dyn OAuthProvider>> {
        vec![self.0.clone()]
    }

    fn provider_with_kind<'a>(
        &'a self,
        _: &'a TenantId,
        name: &'a str,
    ) -> ProviderWithKindFuture<'a> {
        Box::pin(async move {
            let provider: Arc<dyn OAuthProvider> = self.0.clone();
            Ok(Some((provider, FederatedProvider::Custom(name.into()))))
        })
    }

    fn providers_for_issuer<'a>(&'a self, _: &'a str) -> IssuerFuture<'a> {
        Box::pin(async {
            Ok(IssuerProviders {
                providers: Vec::new(),
                broken: Vec::new(),
            })
        })
    }
}

/// A relying party whose every passwordless assertion verifies, so that only
/// what the session holds stands between the assertion and the login.
struct Accepting(DefaultFido2Provider, Arc<Ledger>);

impl Fido2Provider for Accepting {
    fn relying_party_id(&self) -> &str {
        self.0.relying_party_id()
    }
    fn start_authentication(
        &self,
        ceremony: &Fido2Ceremony,
        credentials: &[Fido2Key],
    ) -> WebauthnResult<(RequestChallengeResponse, Fido2Authentication)> {
        let begun = self.0.start_authentication(ceremony, credentials)?;
        let owner = if serde_json::to_string(&credentials[0])
            .expect("a key")
            .contains(&"A".repeat(43))
        {
            alice()
        } else {
            mallory()
        };
        let mut issued = self.1.issued.lock().unwrap();
        issued.insert(challenge_of(&begun.1), owner.id);
        Ok(begun)
    }
    fn finish_authentication(
        &self,
        _: &PublicKeyCredential,
        state: &Fido2Authentication,
    ) -> WebauthnResult<AuthenticationResult> {
        let owner = self.1.issued.lock().unwrap()[&challenge_of(state)];
        self.1.proved.lock().unwrap().push(owner);
        Ok(accepted())
    }
    fn start_registration(
        &self,
        ceremony: &Fido2Ceremony,
        id: uuid::Uuid,
        name: &str,
        display: &str,
        exclude: Option<Vec<CredentialID>>,
    ) -> WebauthnResult<(CreationChallengeResponse, Fido2Registration)> {
        self.0
            .start_registration(ceremony, id, name, display, exclude)
    }
    fn finish_registration(
        &self,
        response: &RegisterPublicKeyCredential,
        state: &Fido2Registration,
    ) -> WebauthnResult<Fido2Key> {
        self.0.finish_registration(response, state)
    }
    fn start_discoverable_authentication(
        &self,
    ) -> WebauthnResult<(RequestChallengeResponse, DiscoverableAuthentication)> {
        self.0.start_discoverable_authentication()
    }
    fn finish_discoverable_authentication(
        &self,
        assertion: &PublicKeyCredential,
        state: DiscoverableAuthentication,
        keys: &[DiscoverableKey],
    ) -> WebauthnResult<AuthenticationResult> {
        tracing::debug!(id = %assertion.id, keys = keys.len(), "accepted");
        let state = serde_json::to_value(state).expect("state");
        let challenge = state["ast"]["challenge"].as_str().expect("a challenge");
        *self.1.accepted.lock().unwrap() = Some(challenge.to_owned());
        Ok(accepted())
    }
}

/// The challenge of a ceremony in flight.
fn challenge_of(state: &Fido2Authentication) -> String {
    let state = serde_json::to_value(state).expect("state");
    let challenge = state["passkey"]["ast"]["challenge"].as_str();
    challenge.expect("a challenge").to_owned()
}

/// The verdict on an assertion of the passkey `aaaa`.
fn accepted() -> AuthenticationResult {
    serde_json::from_value(serde_json::json!({
        "cred_id": "YWFhYQ", "needs_update": true, "user_verified": true,
        "backup_state": false, "backup_eligible": false,
        "counter": 5, "extensions": {}
    }))
    .expect("an authentication result")
}

/// The passkey `aaaa` with a key made of `letter`: Alice's is `A`, and
/// Mallory registered a key of her own, `E`, under a copy of its id.
fn passkey_of(letter: char) -> Passkey {
    let coord = letter.to_string().repeat(43);
    serde_json::from_value(serde_json::json!({
        "cred": {
            "cred_id": "YWFhYQ",
            "cred": { "type_": "ES256",
                "key": { "EC_EC2": { "curve": "SECP256R1", "x": coord, "y": coord } } },
            "counter": 1, "transports": null, "user_verified": true,
            "backup_eligible": false, "backup_state": false,
            "registration_policy": "required", "extensions": {},
            "attestation": { "data": "None", "metadata": "None" },
            "attestation_format": "none"
        }
    }))
    .expect("passkey fixture")
}

fn alice() -> User {
    let mut user = common::test_user("u1", "alice");
    user.webauthn_id = Some(uuid::Uuid::from_bytes(*b"alice-handle-001"));
    user
}

/// Somebody of another tenant, with a login of her own.
fn mallory() -> User {
    common::test_user_in_tenant("u2", "mallory", "other")
}

/// The assertion of Alice's passkey, naming her handle.
fn assertion() -> PublicKeyCredential {
    serde_json::from_value(serde_json::json!({
        "id": "AAAA", "rawId": "AAAA", "type": "public-key",
        "response": { "authenticatorData": "AAAA", "clientDataJSON": "AAAA",
                      "signature": "AAAA", "userHandle": "YWxpY2UtaGFuZGxlLTAwMQ" }
    }))
    .unwrap()
}

/// One browser and the application it talks to, which takes everyone who
/// logs in for Alice.
struct Browser {
    ledger: Arc<Ledger>,
    app: Router,
    /// The application under a higher cap on the custom data of a session.
    higher: Router,
    before: Arc<Mutex<Option<(usize, Interruption)>>>,
    clock: MockClock,
    cookie: Option<String>,
}

impl Browser {
    fn new() -> Self {
        let user = alice();
        let mallory = mallory();
        let mut other_tenant = common::test_tenant();
        other_tenant.id = mallory.tenant_id;
        other_tenant.identifier = "other".into();
        let ledger = Arc::new(Ledger::default());
        let clock = common::test_clock();
        let registry = MemorySessionRegistry::new().with_clock(Arc::new(clock.clone()));
        let scope = AuthnScope::User {
            tenant_id: user.tenant_id,
            user_id: user.id,
        };
        let credentials = vec![Fido2Credential::new(
            passkey_of('A'),
            "first",
            common::start(),
        )];
        let factors = MockFactorStore::new()
            .with_method(
                &user.id,
                AuthMethod::sequential("passkey", vec![FactorKind::Fido2], scope.clone()),
            )
            .with_factor(
                scope,
                FactorConfig::Fido2(Fido2Config {
                    credentials: credentials.clone(),
                }),
            );
        let scope = AuthnScope::User {
            tenant_id: mallory.tenant_id,
            user_id: mallory.id,
        };
        let copied = Fido2Credential::new(passkey_of('E'), "copied id", common::start());
        let factors = factors
            .with_method(
                &mallory.id,
                AuthMethod::sequential("passkey", vec![FactorKind::Fido2], scope.clone()),
            )
            .with_factor(
                scope,
                FactorConfig::Fido2(Fido2Config {
                    credentials: vec![copied],
                }),
            );
        let webauthn =
            WebauthnBuilder::new("localhost", &"https://localhost:8443".parse().unwrap())
                .unwrap()
                .build()
                .unwrap();
        let idp = || {
            MockOAuthProvider::new("idp")
                .with_clock(Arc::new(clock.clone()))
                .with_user("idp-alice", "alice@example.org", vec![], vec![])
        };
        let service = AuthnService::builder(
            MockIdentityStore::new()
                .with_clock(clock.clone())
                .with_default_tenant(common::test_tenant())
                .with_tenant(other_tenant)
                .with_user(user)
                .with_user(mallory),
            factors,
        )
        .with_clock(clock.clone())
        .with_registry(registry.clone())
        .with_fido2(Accepting(
            DefaultFido2Provider::new(webauthn),
            ledger.clone(),
        ))
        .with_oauth_provider(idp())
        .with_tenant_oauth_providers(Arc::new(TenantsOwn(Arc::new(idp()))))
        .build();
        let authn =
            Arc::new(service.with_audit_context(RequestAudit::for_test(AuditContext::default())));
        let store = Interrupted {
            inner: MemorySessionStore::new().with_clock(Arc::new(clock.clone())),
            before: Arc::default(),
        };
        let before = store.before.clone();
        let held: Arc<Mutex<Option<OAuthClaims>>> = Arc::default();

        let passkey_begin = |login: For| {
            let (authn, ledger) = (authn.clone(), ledger.clone());
            move |session: AuthSession| async move {
                let begun = match login.tenant() {
                    Some(tenant) => {
                        authn
                            .begin_discoverable_login_in_tenant(&tenant, &session)
                            .await
                    }
                    None => authn.begin_discoverable_login(&session).await,
                };
                let Ok(challenge) = begun else {
                    return "refused";
                };
                let challenge = challenge["publicKey"]["challenge"]
                    .as_str()
                    .expect("a challenge");
                let mut begun = ledger.begun.lock().unwrap();
                begun.insert(challenge.to_owned(), login);
                "begun"
            }
        };
        let passkey_finish = |drafted: bool| {
            let (authn, ledger) = (authn.clone(), ledger.clone());
            let credentials = credentials.clone();
            move |session: AuthSession| async move {
                assert_eq!(session.get_custom("draft").await.is_some(), drafted);
                let done = authn
                    .finish_discoverable_login(&assertion(), &alice(), &credentials, &session)
                    .await;
                if done.is_err() {
                    return "refused";
                }
                let accepted = ledger.accepted.lock().unwrap().take().expect("accepted");
                let login = ledger.begun_for(&accepted).expect("a begun login");
                ledger.signed_in.lock().unwrap().push(login);
                "signed in"
            }
        };
        // The passkey login that begins with a user name: the name, the
        // challenge, or both in one request, and the answer to the challenge.
        let named_login = |name: Option<(&'static str, &'static str)>, prepare: bool| {
            let authn = authn.clone();
            move |session: AuthSession| async move {
                if let Some((name, tenant)) = name {
                    let begun = authn.begin_login(name, tenant, &session).await;
                    if !matches!(begun, Ok(LoginOutcome::FactorRequired(_))) {
                        return "refused";
                    }
                }
                if prepare && authn.prepare_factor(&session).await.is_err() {
                    return "refused";
                }
                "begun"
            }
        };
        let named_verify = {
            let (authn, ledger) = (authn.clone(), ledger.clone());
            move |session: AuthSession| async move {
                let answer = FactorCredential::fido2_assertion(&assertion()).unwrap();
                match authn.verify_factor(&answer, &session).await {
                    Ok(FactorOutcome::Authenticated) => {
                        ledger.check_proof(session.pending_user_id().await, "the answer");
                        "signed in"
                    }
                    _ => "refused",
                }
            }
        };
        let named_signed_in = {
            let ledger = ledger.clone();
            move |session: AuthSession| async move {
                if session.is_authenticated().await {
                    ledger.check_proof(session.pending_user_id().await, "the next request");
                }
                ""
            }
        };
        let (alices, mallorys) = (Some(("alice", "default")), Some(("mallory", "other")));
        let oauth_begin = |login: For| {
            let (authn, ledger) = (authn.clone(), ledger.clone());
            move |session: AuthSession| async move {
                let options = OAuthLoginOptions::default();
                let begun = match (login, login.tenant()) {
                    (For::OwnProvider | For::OthersProvider, Some(tenant)) => {
                        authn
                            .begin_oauth_login_with_tenant_provider(
                                "idp", &options, &tenant, &session,
                            )
                            .await
                    }
                    (_, Some(tenant)) => {
                        authn
                            .begin_oauth_login_in_tenant("idp", &options, &tenant, &session)
                            .await
                    }
                    (_, None) => authn.begin_oauth_login("idp", &options, &session).await,
                };
                let Ok((_, state)) = begun else {
                    return "refused";
                };
                ledger.begun.lock().unwrap().insert(state, login);
                "begun"
            }
        };
        // The provider answers the login whose `state` the session holds, on
        // the redirect URI registered for it; `elsewhere`, on another's. The
        // application completes in the same request when `complete` says so.
        let oauth_callback = |elsewhere: bool, complete: bool| {
            let (authn, ledger, held) = (authn.clone(), ledger.clone(), held.clone());
            move |session: AuthSession| async move {
                let state = session.get_custom(keys::CSRF_STATE).await;
                let state = state.as_ref().and_then(|s| s.as_str()).unwrap_or("none");
                let Some(login) = ledger.begun_for(state) else {
                    return "no login";
                };
                let tenant = login.tenant().unwrap_or(alice().tenant_id);
                let route = if elsewhere {
                    OAuthCallbackRoute::global("another")
                } else {
                    login.route(&tenant)
                };
                let Ok(claims) = authn
                    .finish_oauth_login(route, "code", state, None, &session)
                    .await
                else {
                    return "refused";
                };
                let lock = session.get_custom(keys::CLAIM_LOCK).await.expect("a lock");
                let lock = lock["lock"].as_str().expect("text").to_owned();
                ledger.finished.lock().unwrap().insert(lock, login);
                *held.lock().unwrap() = Some(claims.clone());
                if !complete {
                    return "finished";
                }
                let done = authn
                    .complete_oauth_login(&alice(), &claims, &session)
                    .await;
                if done.is_err() {
                    return "refused";
                }
                ledger.signed_in.lock().unwrap().push(login);
                "signed in"
            }
        };
        let oauth_complete = {
            let (authn, ledger, held) = (authn.clone(), ledger.clone(), held.clone());
            move |session: AuthSession| async move {
                let Some(claims) = held.lock().unwrap().clone() else {
                    return "no login";
                };
                let lock = session.get_custom(keys::CLAIM_LOCK).await;
                let done = authn
                    .complete_oauth_login(&alice(), &claims, &session)
                    .await;
                if done.is_err() {
                    return "refused";
                }
                let lock = lock.as_ref().and_then(|left| left["lock"].as_str());
                let finished = ledger.finished.lock().unwrap();
                let login = finished[lock.expect("a completion has a lock")];
                ledger.signed_in.lock().unwrap().push(login);
                "signed in"
            }
        };
        let routes = Router::new()
            .route("/passkey/begin/other", get(passkey_begin(For::Other)))
            .route("/passkey/begin/own", get(passkey_begin(For::Own)))
            .route("/passkey/begin/nobody", get(passkey_begin(For::Nobody)))
            .route("/passkey/finish", get(passkey_finish(false)))
            .route("/passkey/finish-with-draft", get(passkey_finish(true)))
            .route("/named/begin/alice", get(named_login(alices, false)))
            .route("/named/begin/mallory", get(named_login(mallorys, false)))
            .route("/named/start/alice", get(named_login(alices, true)))
            .route("/named/start/mallory", get(named_login(mallorys, true)))
            .route("/named/prepare", get(named_login(None, true)))
            .route("/named/verify", get(named_verify))
            .route("/named/signed-in", get(named_signed_in))
            .route("/oauth/begin/other", get(oauth_begin(For::Other)))
            .route(
                "/oauth/begin/others-provider",
                get(oauth_begin(For::OthersProvider)),
            )
            .route("/oauth/begin/own", get(oauth_begin(For::Own)))
            .route(
                "/oauth/begin/own-provider",
                get(oauth_begin(For::OwnProvider)),
            )
            .route("/oauth/begin/nobody", get(oauth_begin(For::Nobody)))
            .route("/oauth/callback", get(oauth_callback(false, false)))
            .route(
                "/oauth/callback-elsewhere",
                get(oauth_callback(true, false)),
            )
            .route(
                "/oauth/callback-and-complete",
                get(oauth_callback(false, true)),
            )
            .route("/oauth/complete", get(oauth_complete));
        let sessions = || {
            Sessions::new(
                store.clone(),
                axess_core::testing::test_signing_key(46),
                registry.clone().handle(),
                UnrecordedSessionEnds::insecure(),
            )
            .with_clock(clock.clone())
            .with_secure(false)
        };
        let app = common::serve_session_only(routes, sessions());
        let higher = common::serve_session_only(
            Router::new().route("/draft", get(leave_draft)),
            sessions().with_max_custom_bytes(100 * 1024),
        );
        Self {
            ledger,
            app,
            higher,
            before,
            clock,
            cookie: None,
        }
    }

    /// Open `path` a second after what came before, keep the cookie answered,
    /// and return the body.
    async fn open(&mut self, path: &'static str) -> String {
        self.clock.advance_secs(1);
        let (body, cookie) = request(self.app.clone(), path, self.cookie.clone()).await;
        if cookie.is_some() {
            self.cookie = cookie;
        }
        body
    }

    /// Open `path`, and before its store call after the first `passed` ones
    /// open `other` with the same cookie. Answers the cookies the browser may
    /// then hold, or `None` when `path` makes no such call.
    async fn open_while(
        &mut self,
        path: &'static str,
        passed: usize,
        other: &'static str,
    ) -> Option<Vec<Option<String>>> {
        let (app, cookie) = (self.app.clone(), self.cookie.clone());
        let answered: Arc<Mutex<Option<String>>> = Arc::default();
        let slot = answered.clone();
        *self.before.lock().unwrap() = Some((
            passed,
            Box::pin(async move {
                let (_, cookie) = request(app, other, cookie).await;
                *slot.lock().unwrap() = cookie;
            }),
        ));
        self.open(path).await;
        if self.before.lock().unwrap().take().is_some() {
            return None;
        }
        let other = answered.lock().unwrap().take();
        Some(vec![self.cookie.clone(), other])
    }
}

/// Custom data past the 64 KiB a session holds under the default cap.
async fn leave_draft(session: AuthSession) -> &'static str {
    let draft = "x".repeat(70 * 1024);
    match session.set_custom("draft", draft.into()).await {
        true => "kept",
        false => "refused",
    }
}

async fn request(
    app: Router,
    path: &'static str,
    cookie: Option<String>,
) -> (String, Option<String>) {
    let mut request = Request::get(path);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let answer = app
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let cookie = answer
        .headers()
        .get(header::SET_COOKIE)
        .map(|set| set.to_str().unwrap().split(';').next().unwrap().to_owned());
    let body = axum::body::to_bytes(answer.into_body(), 1 << 16)
        .await
        .unwrap();
    (String::from_utf8(body.to_vec()).unwrap(), cookie)
}

/// Every overlap of two of `requests`, after each of `begun`, and then each of `finishes` with either
/// cookie the two answered: nobody is signed in who may not be.
async fn no_overlap_signs_in(
    begun: &[&[&'static str]],
    requests: &[&'static str],
    finishes: &'static [&'static [&'static str]],
) {
    let mut runs = tokio::task::JoinSet::new();
    for before in begun {
        for path in requests {
            for other in requests {
                let (before, path, other) = (before.to_vec(), *path, *other);
                runs.spawn(async move { overlap(&before, path, other, finishes).await });
            }
        }
    }
    let (mut overlaps, mut wrong) = (0, Vec::new());
    while let Some(run) = runs.join_next().await {
        let (met, found) = run.expect("the run ends");
        overlaps += met;
        wrong.extend(found);
    }
    assert!(
        wrong.is_empty(),
        "{} of {overlaps} overlaps:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    assert!(overlaps > 100, "only {overlaps} overlaps were met");
}

/// `other` before each store call of `path` in turn: how many were met, and
/// those that let in somebody who may not be.
async fn overlap(
    before: &[&'static str],
    path: &'static str,
    other: &'static str,
    finishes: &[&[&'static str]],
) -> (usize, Vec<String>) {
    let (mut overlaps, mut wrong) = (0, Vec::new());
    for passed in 0.. {
        let mut fell_between = false;
        for (finish, which) in finishes.iter().flat_map(|f| [(f, 0), (f, 1)]) {
            let mut browser = Browser::new();
            for path in before {
                browser.open(path).await;
            }
            let Some(cookies) = browser.open_while(path, passed, other).await else {
                continue;
            };
            fell_between = true;
            overlaps += 1;
            browser.cookie = cookies[which].clone();
            for path in *finish {
                browser.open(path).await;
            }
            let logins = browser.ledger.wrong();
            if !logins.is_empty() {
                wrong.push(format!(
                    "{before:?}, {other} before store call {passed} of {path}, then {finish:?} \
                     with cookie {which}: {logins:?}"
                ));
            }
        }
        if !fell_between {
            return (overlaps, wrong);
        }
    }
    unreachable!("a request makes finitely many store calls")
}

/// The login of each kind with nothing beside it: Alice is signed in by one
/// for her tenant or for none, and by no other.
#[tokio::test]
async fn a_login_signs_in_a_user_of_its_tenant_alone() {
    for (begin, finish, signs_in) in [
        ("/passkey/begin/own", "/passkey/finish", true),
        ("/passkey/begin/nobody", "/passkey/finish", true),
        ("/passkey/begin/other", "/passkey/finish", false),
        ("/named/start/alice", "/named/verify", true),
        ("/named/start/mallory", "/named/verify", true),
        ("/oauth/begin/own", "/oauth/callback-and-complete", true),
        (
            "/oauth/begin/own-provider",
            "/oauth/callback-and-complete",
            true,
        ),
        ("/oauth/begin/nobody", "/oauth/callback-and-complete", true),
        ("/oauth/begin/other", "/oauth/callback-and-complete", false),
        (
            "/oauth/begin/others-provider",
            "/oauth/callback-and-complete",
            false,
        ),
    ] {
        let mut browser = Browser::new();
        assert_eq!(browser.open(begin).await, "begun");
        let want = if signs_in { "signed in" } else { "refused" };
        assert_eq!(browser.open(finish).await, want, "{begin}");
    }
}

/// The application completes the login in a request after the callback's.
#[tokio::test]
async fn an_oauth_login_completes_in_a_later_request() {
    let mut browser = Browser::new();
    browser.open("/oauth/begin/own").await;
    assert_eq!(browser.open("/oauth/callback").await, "finished");
    assert_eq!(browser.open("/oauth/complete").await, "signed in");
}

/// Custom data over the limit, which a passkey login for the user's own
/// tenant signs in with, does not sign in one begun for another.
#[tokio::test]
async fn oversized_custom_data_never_skips_the_tenant_of_a_passkey_login() {
    for (begin, want) in [
        ("/passkey/begin/own", "signed in"),
        ("/passkey/begin/other", "refused"),
    ] {
        let mut browser = Browser::new();
        browser.open(begin).await;
        let (drafted, _) = request(browser.higher.clone(), "/draft", browser.cookie.clone()).await;
        assert_eq!(drafted, "kept");
        let answer = browser.open("/passkey/finish-with-draft").await;
        assert_eq!(answer, want, "{begin}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn no_overlap_skips_the_tenant_of_a_passkey_login() {
    no_overlap_signs_in(
        &[&[], &["/passkey/begin/other"], &["/passkey/begin/nobody"]],
        &[
            "/passkey/begin/other",
            "/passkey/begin/own",
            "/passkey/begin/nobody",
            "/passkey/finish",
        ],
        &[&["/passkey/finish"]],
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn no_overlap_skips_the_tenant_of_an_oauth_login() {
    no_overlap_signs_in(
        &[
            &[],
            &["/oauth/begin/other"],
            &["/oauth/begin/others-provider"],
            &["/oauth/begin/nobody"],
            &["/oauth/begin/other", "/oauth/callback"],
            &["/oauth/begin/others-provider", "/oauth/callback"],
        ],
        &[
            "/oauth/begin/other",
            "/oauth/begin/others-provider",
            "/oauth/begin/own",
            "/oauth/begin/nobody",
            "/oauth/callback",
            "/oauth/callback-elsewhere",
            "/oauth/complete",
        ],
        &[
            &["/oauth/complete"],
            &["/oauth/callback-and-complete"],
            &["/oauth/callback", "/oauth/complete"],
        ],
    )
    .await;
}

/// Two people log in by name on one session, one with a passkey under a copy
/// of the other's credential id: whoever is signed in answered a challenge
/// issued for their own keys.
#[tokio::test(flavor = "multi_thread")]
async fn no_overlap_signs_one_person_in_with_anothers_passkey() {
    no_overlap_signs_in(
        &[
            &[],
            &["/named/begin/mallory"],
            &["/named/start/mallory"],
            &["/named/begin/alice"],
            &["/named/start/alice"],
        ],
        &[
            "/named/begin/alice",
            "/named/begin/mallory",
            "/named/start/alice",
            "/named/start/mallory",
            "/named/prepare",
            "/named/verify",
        ],
        &[
            &["/named/verify", "/named/signed-in"],
            &["/named/signed-in"],
        ],
    )
    .await;
}
