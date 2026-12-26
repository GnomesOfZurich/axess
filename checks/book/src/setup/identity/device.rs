//! A device with a refresh token, a first request to a resolver, a sign-in
//! on a browser that has a device, and the check of the listed resolver
//! trait.

use std::collections::HashMap;
use std::error::Error;
use std::sync::Arc;

use axess::authn::{
    AuthnService, DeviceId, FactorCredential, IdentityLookup, LoginOutcome, RequestAudit,
    RequestAuthnService, TenantId,
};
use axess::backends::memory::{DeviceStore as MemoryDeviceStore, RefreshTokenStore};
use axess::client_address::TrustedProxies;
use axess::device::{
    DefaultFingerprintExtractor, Device, DeviceLifecycleService, DeviceResolver, DeviceStore,
    DeviceTrustLevel, FingerprintHash, LifecycleDeviceResolver, ResolveContext, TenantSource,
};
use axess::session::{IssueRequest, RefreshTokenConfig, issue_refresh_token};
use axess::testing::{MockClock, MockRng, device, tenant, test_signing_key, user};
use axess::{
    AuthSession, AuthStack, Clock, Edge, InMemoryBackend, MemorySessionRegistry,
    MemorySessionStore, SessionOnly, SessionPrincipals, Stacked, Timestamp,
};
use axum::Router;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, get};
use tower::ServiceExt;

/// Holds the `DeviceResolver` a chapter lists to the library's, whole.
#[macro_export]
macro_rules! same_device_resolver {
    ($listed:ident) => {
        struct Held<S>(S);
        $crate::same_trait!(axess::device::DeviceResolver => $listed as Held {
            type Error;
            async fn resolve(cx: &ResolveContext<'_>) -> Result<Option<BoundDevice>, Self::Error>;
        });
    };
}

/// A user's device with a refresh token issued to it, and the stores both
/// are in.
pub struct DeviceToken {
    /// The token, as the client holds it.
    pub plaintext: String,
    /// The tenant of the device and the token.
    pub tenant: TenantId,
    /// The device the token names.
    pub device: DeviceId,
    /// Holds the device.
    pub devices: MemoryDeviceStore,
    /// Holds the token.
    pub refresh_store: RefreshTokenStore,
    /// What the token was issued under.
    pub config: RefreshTokenConfig,
    /// Draws the replacement tokens.
    pub rng: MockRng,
    /// The time the token was issued at.
    pub now: Timestamp,
}

impl DeviceToken {
    /// Issues a refresh token bound to `device_info` to a `Seen` device.
    pub async fn issue(device_info: &str) -> Result<Self, Box<dyn Error>> {
        let (tenant, owner, device) = (tenant("acme"), user("alice"), device("laptop"));
        let now = MockClock::reference_time();
        let devices = MemoryDeviceStore::new();
        let row = Device {
            id: device,
            tenant_id: tenant,
            user_id: Some(owner),
            trust_level: DeviceTrustLevel::Seen,
            fingerprint_hash: FingerprintHash::from_bytes([1; 32]),
            first_seen_at: now,
            last_seen_at: now,
            revoked_at: None,
            demoted_at: None,
            bindings: Vec::new(),
        };
        devices.save(&row, now).await?;

        let config = RefreshTokenConfig {
            hash_pepper: Some(b"a sample pepper of thirty-two bytes".to_vec().into()),
            ..RefreshTokenConfig::default()
        };
        let refresh_store = RefreshTokenStore::new().with_clock(Arc::new(MockClock::at(now)));
        let rng = MockRng::new(1);
        let request = IssueRequest {
            user_id: &owner,
            tenant_id: &tenant,
            device_info: Some(device_info.to_owned()),
            device_id: Some(device),
            tenant_provider: None,
        };
        let (plaintext, _) =
            issue_refresh_token(request, &config, &refresh_store, &rng, now).await?;
        Ok(Self {
            plaintext,
            tenant,
            device,
            devices,
            refresh_store,
            config,
            rng,
            now,
        })
    }
}

/// The application's own lookup of the tenant a host name belongs to:
/// `acme.example.com` is the tenant `acme`.
#[derive(Clone, Default)]
pub struct Tenants;

impl Tenants {
    /// The tenant the request's `Host` header names.
    pub async fn for_host(&self, headers: &HeaderMap) -> Option<TenantId> {
        let host = headers.get(header::HOST)?;
        (host == "acme.example.com").then(|| tenant("acme"))
    }
}

/// Whether `resolver` creates a device, and leaves its cookie, for the
/// first request alice makes to `host` signed in to `acme`.
pub async fn creates_a_device<R: DeviceResolver>(
    resolver: &R,
    host: &str,
) -> Result<bool, Box<dyn Error>> {
    let request = axum::http::Request::builder()
        .header(header::HOST, host)
        .header(header::USER_AGENT, "a sample browser")
        .body(())?;
    let (parts, ()) = request.into_parts();
    let cx = ResolveContext::for_test(&parts)
        .with_session_user(user("alice"))
        .with_session_tenant(tenant("acme"));
    let resolved = resolver.resolve(&cx).await?;
    Ok(resolved.is_some() && cx.issued_device_cookie().is_some())
}

/// The devices of a deployment, for a login on a browser that has one.
#[derive(Clone)]
pub struct Logins {
    service: Arc<AuthnService<InMemoryBackend, InMemoryBackend>>,
    lifecycle: DeviceLifecycleService<MemoryDeviceStore>,
    clock: MockClock,
}

/// What a handler that completes a login has at hand.
pub struct BegunLogin {
    /// The service, for this request.
    pub authn: RequestAuthnService<InMemoryBackend, InMemoryBackend>,
    /// The password the user sent.
    pub credential: FactorCredential,
    /// Promotes the device.
    pub lifecycle: DeviceLifecycleService<MemoryDeviceStore>,
    /// The time of the request.
    pub now: Timestamp,
}

impl Logins {
    /// Begins alice's login on `session`.
    pub async fn begin(
        &self,
        audit: RequestAudit,
        session: &AuthSession,
    ) -> Result<BegunLogin, LoginFault> {
        let authn = self.service.with_audit_context(audit);
        let outcome = authn.begin_login("alice", "acme", session).await?;
        if !matches!(outcome, LoginOutcome::FactorRequired(_)) {
            return Err(LoginFault(format!("{outcome:?}")));
        }
        Ok(BegunLogin {
            authn,
            credential: FactorCredential::Password("Sample2+".into()),
            lifecycle: self.lifecycle.clone(),
            now: self.clock.now(),
        })
    }
}

/// Why a login handler failed, as the text of its response.
pub struct LoginFault(String);

impl<E: Error> From<E> for LoginFault {
    fn from(error: E) -> Self {
        Self(error.to_string())
    }
}

impl IntoResponse for LoginFault {
    fn into_response(self) -> Response {
        (StatusCode::INTERNAL_SERVER_ERROR, self.0).into_response()
    }
}

/// Signs alice in twice through `login` on one browser. The first login
/// finds no device, and the next request is given one; the second login
/// finds it. Answers its trust level before the second login and after it.
pub async fn sign_in_twice(
    login: MethodRouter<Stacked<SessionOnly, Logins>>,
) -> Result<[Option<DeviceTrustLevel>; 2], Box<dyn Error>> {
    let clock = MockClock::at_reference();
    let backend = InMemoryBackend::new()
        .with_default_tenant("acme", "Acme")
        .with_user_password("alice", "acme", "Sample2+");
    let owner = backend.default_tenant().await?;
    let service = AuthnService::builder_from_backend(backend)
        .with_clock(Arc::new(clock.clone()))
        .with_registry(MemorySessionRegistry::new().with_clock(Arc::new(clock.clone())))
        .build();
    let devices = MemoryDeviceStore::new();
    let lifecycle = DeviceLifecycleService::new(devices.clone());
    let resolver = LifecycleDeviceResolver::new(
        DefaultFingerprintExtractor::new(Arc::new(|_: &TenantId| [1; 32])),
        lifecycle.clone(),
        clock.clone(),
        TenantSource::from_fn(move |_| Box::pin(async move { Some(owner.id) })),
    );
    let sessions = service
        .sessions(
            MemorySessionStore::new().with_clock(Arc::new(clock.clone())),
            test_signing_key(1),
        )?
        .with_device_resolver(resolver);
    let routes = Router::new()
        .route("/login", login)
        .route("/device", get(device_of_session));
    let logins = Logins {
        service: Arc::new(service),
        lifecycle,
        clock,
    };
    let stack = AuthStack::new(logins, Edge::new(TrustedProxies::loopback_only()));
    let app = stack
        .session_without_csrf(routes)
        .sessions(sessions, SessionPrincipals::session())?;
    let app = stack
        .edge(app)
        .serve()
        .into_test_router(std::net::SocketAddr::from(([127, 0, 0, 1], 40_000)));

    let mut browser = Browser::default();
    browser.send(&app, "POST", "/login").await?;
    let device = browser.send(&app, "GET", "/device").await?.parse()?;
    let level = async || -> Result<_, Box<dyn Error>> {
        let row = devices.load_fresh(&owner.id, &device).await?;
        Ok(row.map(|row| row.trust_level))
    };
    let before = level().await?;
    browser.send(&app, "POST", "/login").await?;
    Ok([before, level().await?])
}

async fn device_of_session(session: AuthSession) -> String {
    let device = session.device_id().await;
    device.map_or_else(String::new, |id| id.to_string())
}

/// The cookies of one browser.
#[derive(Default)]
struct Browser(HashMap<String, String>);

impl Browser {
    /// Sends a request with the cookies held, keeps the cookies the answer
    /// sets and returns its body.
    async fn send(
        &mut self,
        app: &Router,
        method: &str,
        uri: &str,
    ) -> Result<String, Box<dyn Error>> {
        let cookies: Vec<_> = self.0.iter().map(|(n, v)| format!("{n}={v}")).collect();
        let request = axum::http::Request::builder()
            .method(method)
            .uri(uri)
            .header(header::USER_AGENT, "a sample browser")
            .header(header::COOKIE, cookies.join("; "))
            .body(axum::body::Body::empty())?;
        let response = app.clone().oneshot(request).await?;
        for set in response.headers().get_all(header::SET_COOKIE) {
            let pair = set.to_str()?.split(';').next().unwrap_or_default();
            if let Some((name, value)) = pair.split_once('=') {
                self.0.insert(name.to_owned(), value.to_owned());
            }
        }
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 4096).await?;
        let body = String::from_utf8(body.to_vec())?;
        if status.is_success() {
            Ok(body)
        } else {
            Err(format!("{method} {uri} answered {status}: {body}").into())
        }
    }
}
