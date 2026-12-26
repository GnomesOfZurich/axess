//! What the blocks of the sessions chapters leave out: the service of an
//! application with one account, its routes served for a test, the browser
//! that calls them, and a device that holds a key.

use std::{collections::BTreeMap, sync::Arc};

use axess::authn::{
    AuthnError, AuthnService, DeviceId, FactorCredential, FactorOutcome, IdentityLookup,
    RequestAudit, TenantId, UserId, ZeroizedString,
};
use axess::client_address::TrustedProxies;
use axess::device::{Device, DeviceBinding, DeviceStore, DeviceTrustLevel, FingerprintHash};
use axess::device_key::key_proof::testing::SoftwareKey;
use axess::device_key::{KeyChallenge, KeyProofShape, KeyThumbprint};
use axess::stack::{Level, SessionWritable};
use axess::{
    App, AuthSession, AuthStack, Edge, InMemoryBackend, MemorySessionRegistry, SecureRng,
    SessionOnly, SessionPrincipals, SessionStore, Sessions, StackError, Stacked, Timestamp,
};
use axum::body::Body;
use axum::http::{Request, header};
use axum::response::Response;
use axum::{Router, routing::get};
use tower::ServiceExt as _;

/// The service of the application.
pub type Authn = AuthnService<InMemoryBackend, InMemoryBackend>;

/// The error of a login through [`Authn`].
pub type LoginError = AuthnError<<InMemoryBackend as IdentityLookup>::Error>;

/// The state of the application.
#[derive(Clone)]
pub struct AppState {
    /// Its authentication service.
    pub authn: Arc<Authn>,
}

/// One account: `alice` of the tenant `acme`, whose password is `Sample2+`.
pub fn backend() -> InMemoryBackend {
    InMemoryBackend::new()
        .with_default_tenant("acme", "Acme Inc.")
        .with_user_password("alice", "acme", "Sample2+")
}

/// The application over `backend`, with a session registry.
pub fn application(backend: InMemoryBackend) -> AppState {
    let authn = AuthnService::builder_from_backend(backend)
        .with_registry(MemorySessionRegistry::new())
        .build();
    AppState {
        authn: Arc::new(authn),
    }
}

/// `/sign-in` signs `alice` in and `/whoami` says whether the session is
/// signed in. Both answer a `GET`, so a block that has a CSRF step needs no
/// token to call them.
pub fn routes<L: Level + SessionWritable>() -> Router<Stacked<L, AppState>> {
    Router::new()
        .route("/sign-in", get(sign_in))
        .route("/whoami", get(whoami))
}

async fn sign_in(
    session: AuthSession,
    App(state): App<AppState>,
    audit: RequestAudit,
) -> Result<&'static str, LoginError> {
    let service = state.authn.with_audit_context(audit);
    service.begin_login("alice", "acme", &session).await?;
    let password = FactorCredential::Password(ZeroizedString::new("Sample2+"));
    match service.verify_factor(&password, &session).await? {
        FactorOutcome::Authenticated => Ok("signed in"),
        _ => Ok("refused"),
    }
}

async fn whoami(session: AuthSession) -> &'static str {
    if session.is_authenticated().await {
        "alice"
    } else {
        "guest"
    }
}

/// `routes` inside `sessions`, behind a proxy on the loopback address.
pub fn serve<St: SessionStore>(
    routes: Router<Stacked<SessionOnly, AppState>>,
    state: AppState,
    sessions: Sessions<St>,
) -> Result<Router, StackError> {
    let stack = AuthStack::new(state, Edge::new(TrustedProxies::loopback_only()));
    let routes = stack
        .session_without_csrf(routes)
        .sessions(sessions, SessionPrincipals::session())?;
    Ok(stack.edge(routes).serve().into_test_router(PROXY))
}

/// The peer of every request: the proxy in front of the application.
pub const PROXY: std::net::SocketAddr =
    std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 40_000);

/// A browser on the application: it keeps the cookies it is given.
#[derive(Clone)]
pub struct Browser {
    app: Router,
    user_agent: &'static str,
    cookies: BTreeMap<String, String>,
}

impl Browser {
    /// A browser with no cookies.
    pub fn new(app: Router) -> Self {
        Self {
            app,
            user_agent: "browser/1",
            cookies: BTreeMap::new(),
        }
    }

    /// Has the browser call `app` from now on, with the cookies it holds, as
    /// after a deployment.
    pub fn move_to(&mut self, app: Router) {
        self.app = app;
    }

    /// A browser that sends `user_agent` and holds a copy of this one's
    /// cookies, as somebody who captured them does.
    pub fn copied_to(&self, user_agent: &'static str) -> Self {
        Self {
            user_agent,
            ..self.clone()
        }
    }

    /// `GET path`: the body of the answer.
    pub async fn get(&mut self, path: &str) -> Result<String, Box<dyn std::error::Error>> {
        let answer = self.send(Request::get(path).body(Body::empty())?).await?;
        let body = axum::body::to_bytes(answer.into_body(), 4096).await?;
        Ok(String::from_utf8(body.to_vec())?)
    }

    /// The answer to `request`, sent with the cookies held.
    pub async fn send(
        &mut self,
        mut request: Request<Body>,
    ) -> Result<Response, Box<dyn std::error::Error>> {
        let held: Vec<_> = self
            .cookies
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect();
        let headers = request.headers_mut();
        headers.insert(header::USER_AGENT, self.user_agent.parse()?);
        if !held.is_empty() {
            headers.insert(header::COOKIE, held.join("; ").parse()?);
        }
        let answer = self.app.clone().oneshot(request).await?;
        for set in answer.headers().get_all(header::SET_COOKIE) {
            let pair = set.to_str()?.split(';').next().unwrap_or_default();
            if let Some((name, value)) = pair.split_once('=') {
                self.cookies.insert(name.to_owned(), value.to_owned());
            }
        }
        Ok(answer)
    }
}

/// A device of `user` that registered `key` at `now`, and the challenge its
/// next proof must answer.
pub async fn device_with_key<D: DeviceStore>(
    devices: &D,
    (tenant_id, user_id): (TenantId, UserId),
    key: &SoftwareKey,
    rng: &impl SecureRng,
    now: Timestamp,
) -> Result<(DeviceId, KeyChallenge), D::Error> {
    let (id, challenge) = (DeviceId::new(rng), KeyChallenge::mint(rng));
    let device = Device {
        id,
        tenant_id,
        user_id: Some(user_id),
        trust_level: DeviceTrustLevel::Seen,
        fingerprint_hash: FingerprintHash::from_bytes([7; 32]),
        first_seen_at: now,
        last_seen_at: now,
        revoked_at: None,
        demoted_at: None,
        bindings: vec![DeviceBinding::Key {
            thumbprint: KeyThumbprint::from_bytes(key.public().thumbprint()),
            public_key: key.public().into(),
            shape: KeyProofShape::App,
            bound_at: now,
            proven_at: now,
            challenge: challenge.clone(),
            challenge_issued_at: now,
        }],
    };
    devices.save(&device, now).await?;
    Ok((id, challenge))
}

/// Holds the backends chapter's listing of the session store trait to the
/// library's, in both directions: a store of the library's trait is one of
/// the listed trait, and a store of the listed trait is one of the
/// library's, each through the same eleven methods. A method or a signature
/// that either side alone has does not compile.
#[macro_export]
macro_rules! same_session_store {
    ($listed:ident) => {
        const _: () = {
            #[derive(Clone)]
            struct OfLibrary<S>(S);
            #[derive(Clone)]
            struct OfListing<S>(S);
            impl<S: ::axess::SessionStore> $listed for OfLibrary<S> {
                $crate::same_session_store!(@through ::axess::SessionStore);
            }
            impl<S: $listed> ::axess::SessionStore for OfListing<S> {
                $crate::same_session_store!(@through $listed);
            }
        };
    };
    (@through $inner:path) => {
        type Error = <S as $inner>::Error;

        fn max_row_bytes(&self) -> Option<usize> {
            <S as $inner>::max_row_bytes(&self.0)
        }

        fn is_unreadable_row(error: &Self::Error) -> bool {
            <S as $inner>::is_unreadable_row(error)
        }

        fn load(
            &self,
            key: &::axess::SessionKey,
        ) -> impl Future<Output = Result<Option<::axess::SessionData>, Self::Error>> + Send {
            <S as $inner>::load(&self.0, key)
        }

        fn save(
            &self,
            key: &::axess::SessionKey,
            data: &::axess::SessionData,
            ttl: ::std::time::Duration,
        ) -> impl Future<Output = Result<(), Self::Error>> + Send {
            <S as $inner>::save(&self.0, key, data, ttl)
        }

        fn delete(
            &self,
            key: &::axess::SessionKey,
        ) -> impl Future<Output = Result<(), Self::Error>> + Send {
            <S as $inner>::delete(&self.0, key)
        }

        fn update(
            &self,
            key: &::axess::SessionKey,
            data: &::axess::SessionData,
            ttl: ::std::time::Duration,
        ) -> impl Future<Output = Result<bool, Self::Error>> + Send {
            <S as $inner>::update(&self.0, key, data, ttl)
        }

        fn update_if_revision(
            &self,
            key: &::axess::SessionKey,
            expected_revision: u64,
            data: &::axess::SessionData,
            ttl: ::std::time::Duration,
        ) -> impl Future<Output = Result<::axess::ConditionalUpdate, Self::Error>> + Send {
            <S as $inner>::update_if_revision(&self.0, key, expected_revision, data, ttl)
        }

        fn cycle(
            &self,
            old: &::axess::SessionKey,
            new: &::axess::SessionKey,
            data: &::axess::SessionData,
            ttl: ::std::time::Duration,
            require_old: bool,
        ) -> impl Future<Output = Result<::axess::session::CycleOutcome, Self::Error>> + Send {
            <S as $inner>::cycle(&self.0, old, new, data, ttl, require_old)
        }

        fn cycle_if_revision(
            &self,
            old: &::axess::SessionKey,
            new: &::axess::SessionKey,
            data: &::axess::SessionData,
            ttl: ::std::time::Duration,
            require_old: bool,
            expected_revision: u64,
        ) -> impl Future<Output = Result<::axess::session::CycleOutcome, Self::Error>> + Send {
            <S as $inner>::cycle_if_revision(
                &self.0,
                old,
                new,
                data,
                ttl,
                require_old,
                expected_revision,
            )
        }

        fn prune_expired(&self) -> impl Future<Output = Result<u64, Self::Error>> + Send {
            <S as $inner>::prune_expired(&self.0)
        }

        fn find_sessions_for_user(
            &self,
            user_id: &::axess::authn::UserId,
            limit: usize,
        ) -> impl Future<
            Output = Result<Vec<(::axess::SessionKey, ::axess::SessionData)>, Self::Error>,
        > + Send {
            <S as $inner>::find_sessions_for_user(&self.0, user_id, limit)
        }
    };
}
