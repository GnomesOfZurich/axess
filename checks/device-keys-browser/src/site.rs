//! The application a browser is run against: device keys on the in-memory
//! stores, inside CSRF as an application mounts them, served over TLS on the
//! loopback address, with a record of every request it answered.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axess_clock::{Clock, SystemClock};
use axess_core::authn::ids::TenantId;
use axess_core::device_key::{DeviceKeyConfig, DeviceKeyService, DevicePublicKey, MissingKeyProof};
use axess_core::session::extractor::AuthSession;
use axess_core::session::store::MemorySessionStore;
use axess_core::session::{UnrecordedSessionEnds, layer::Sessions};
use axess_core::stack::{Guarded, Stacked};
use axess_core::testing::fixtures::{serve_guarded_with_keys, test_tenant, uid};
use axess_core::testing::{
    AuthSessionTestExt as _, TEST_SESSION_KEY_SEED, test_csrf, test_signing_key,
};
use axess_core::{
    DefaultFingerprintExtractor, DeviceBinding, DeviceLifecycleService, DeviceStore as _,
    DeviceTrustLevel, LifecycleDeviceResolver, MemoryDeviceStore, TenantSource,
};
use axess_factors::key_proof::browser_draft as draft;
use axum::Router;
use axum::body::Body;
use axum::extract::RawQuery;
use axum::http::{HeaderMap, HeaderName, Request, Response, StatusCode, header};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{Html, IntoResponse};
use axum::routing::get;
use base64::Engine as _;
use sha2::Digest as _;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::{self, pki_types::PrivateKeyDer};
use tokio_rustls::server::TlsStream;
use tower::ServiceExt as _;

use crate::Fault;

/// How long a case waits for a request: a browser refreshes within a second
/// or two of its reason to.
const PATIENCE: Duration = Duration::from_secs(20);

/// The host of the application, which resolves to the loopback address in
/// the browser alone, as every host under `.example` does.
pub const HOST: &str = "app.example";

/// More devices than the one user of a case ever has.
const ALL: usize = 100;

/// The title of every page, by which a browser says that it has shown one.
pub const TITLE: &str = "shown";

/// How a page says whom it was served to.
const SERVED: HeaderName = HeaderName::from_static("x-served");

/// The name every proof cookie starts with.
pub const PROOF_COOKIE: &str = "__Host-axess_device_proof";

/// One request the application answered.
#[derive(Clone, Debug)]
pub struct Seen {
    /// Method, path and query.
    pub line: String,
    /// The status of the answer.
    pub status: u16,
    /// Whom a page was served to: `guest`, `unbound` or `bound`, or a guest
    /// in a bound session's place, with the reason its browser gave
    /// (`unproven: server_error`).
    pub served: Option<String>,
    /// Whether a device proof was presented in the draft's header.
    pub signed: bool,
    /// Whether the answer offered a registration.
    pub offered: bool,
    /// Whether the request carried a proof cookie.
    pub proof_cookie: bool,
    /// What the browser says of a refresh it skipped, as it says it.
    pub skipped: Option<String>,
    /// The cookies the request carried.
    pub cookies: String,
}

impl std::fmt::Display for Seen {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "  {} -> {}", self.line, self.status)?;
        if let Some(served) = &self.served {
            write!(f, ", served to {served}")?;
        }
        if let Some(skipped) = &self.skipped {
            write!(f, ", skipped: {skipped}")?;
        }
        for (what, holds) in [
            ("signed", self.signed),
            ("offered a key", self.offered),
            ("with a proof cookie", self.proof_cookie),
        ] {
            if holds {
                write!(f, ", {what}")?;
            }
        }
        Ok(())
    }
}

/// The application, running until it is dropped.
pub struct Site {
    /// The origin the browser reaches it at.
    pub origin: String,
    /// The base64 SHA-256 of its certificate's public key.
    pub trusted_key: String,
    /// The key service's configuration.
    pub config: DeviceKeyConfig,
    clock: Arc<dyn Clock>,
    router: watch::Sender<Router>,
    record: watch::Sender<Vec<Seen>>,
    devices: MemoryDeviceStore,
    sessions: MemorySessionStore,
    seen: watch::Receiver<Vec<Seen>>,
    outage: Arc<AtomicBool>,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Site {
    fn drop(&mut self) {
        self.server.abort();
    }
}

fn server_fault(error: impl std::fmt::Display) -> Fault {
    Fault::Server(error.to_string())
}

impl Site {
    /// Serve the application on a free port, its key service configured by
    /// `configure` from the default of its origin.
    pub async fn serve(
        configure: impl FnOnce(DeviceKeyConfig) -> DeviceKeyConfig,
    ) -> Result<Self, Fault> {
        let tcp = TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(server_fault)?;
        let port = tcp.local_addr().map_err(server_fault)?.port();
        let origin = format!("https://{HOST}:{port}");
        let config = configure(DeviceKeyConfig::new(origin.as_str()));

        // A browser keeps a cookie by the time of day, so the application
        // runs on it too.
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let (record, seen) = watch::channel(Vec::new());
        let (listener, trusted_key) = tls(tcp)?;
        let (router, current) = watch::channel(Router::new());
        // Every request goes to the application as it is configured then.
        let app = Router::new().fallback(move |request: Request<Body>| {
            let router = current.borrow().clone();
            router.oneshot(request)
        });
        let server = tokio::spawn(async move {
            if let Err(error) = axum::serve(listener, app).await {
                eprintln!("the server ended: {error}");
            }
        });
        let site = Self {
            origin,
            trusted_key,
            config,
            clock,
            router,
            record,
            devices: MemoryDeviceStore::new(),
            sessions: MemorySessionStore::new(),
            seen,
            outage: Arc::new(AtomicBool::new(false)),
            server,
        };
        site.deploy()?;
        Ok(site)
    }

    /// Go on with another configuration of the key service, on the same
    /// stores, as a deployment does that is started again with one.
    pub fn reconfigure(
        &mut self,
        configure: impl FnOnce(DeviceKeyConfig) -> DeviceKeyConfig,
    ) -> Result<(), Fault> {
        self.config = configure(self.config.clone());
        self.deploy()
    }

    /// Serve the application as it is configured now.
    fn deploy(&self) -> Result<(), Fault> {
        let keys = DeviceKeyService::new(self.devices.clone(), self.config.clone())
            .map_err(server_fault)?;
        let resolver = LifecycleDeviceResolver::new(
            DefaultFingerprintExtractor::new(Arc::new(|_: &TenantId| [9u8; 32])),
            DeviceLifecycleService::new(self.devices.clone()),
            self.clock.clone(),
            TenantSource::Session,
        );
        let refresh = RefreshPath {
            path: self.config.refresh_path().to_owned(),
            outage: self.outage.clone(),
        };
        let router = serve_guarded_with_keys(
            routes(self.clock.clone(), &self.origin),
            test_csrf(),
            keys,
            // The sign-in of these routes writes the session itself and enters
            // it in no registry.
            Sessions::without_registry_insecure(
                self.sessions.clone(),
                test_signing_key(TEST_SESSION_KEY_SEED),
                UnrecordedSessionEnds::insecure(),
            )
            .with_device_resolver(resolver),
        )
        .layer(from_fn_with_state(refresh, failing))
        .layer(from_fn_with_state(self.record.clone(), recorded));
        self.router.send_modify(|current| *current = router);
        Ok(())
    }

    /// The origin of `host`, another site served beside the application.
    pub fn origin_of(&self, host: &str) -> String {
        self.origin.replacen(HOST, host, 1)
    }

    /// Whether the refresh path answers 503 from now on, as it does while
    /// the device store does not answer.
    pub fn fail_refreshes(&self, fail: bool) {
        self.outage.store(fail, Ordering::Relaxed);
    }

    /// Everything answered so far.
    pub fn seen(&self) -> Vec<Seen> {
        self.seen.borrow().clone()
    }

    /// Everything answered so far, one a line.
    pub fn account(&self) -> String {
        let lines: Vec<String> = self.seen().iter().map(Seen::to_string).collect();
        lines.join("\n")
    }

    /// Wait until a request past the first `after` is one `is` accepts, and
    /// answer its place and the request.
    pub async fn wait(
        &self,
        after: usize,
        what: &str,
        is: impl Fn(&Seen) -> bool,
    ) -> Result<(usize, Seen), Fault> {
        let mut seen = self.seen.clone();
        let find = |all: &Vec<Seen>| {
            all.iter()
                .enumerate()
                .skip(after)
                .find(|(_, one)| is(one))
                .map(|(place, one)| (place, one.clone()))
        };
        let waited = tokio::time::timeout(PATIENCE, seen.wait_for(|all| find(all).is_some()))
            .await
            .ok()
            .and_then(Result::ok)
            .and_then(|all| find(&all));
        waited.ok_or_else(|| Fault::Missing {
            what: what.to_owned(),
            seen: self.account(),
        })
    }

    /// `what`, when it does not hold.
    pub fn check(&self, holds: bool, what: &str) -> Result<(), Fault> {
        if holds {
            return Ok(());
        }
        Err(Fault::Wrong {
            what: what.to_owned(),
            seen: self.account(),
        })
    }

    /// Whom the page is served to on `cookies` alone, sent by a client that
    /// is not the browser: what a copy of them is worth.
    pub async fn served_on(&self, cookies: &str) -> Result<String, Fault> {
        let request = Request::get("/page")
            .header(header::HOST, HOST)
            .header(header::COOKIE, cookies)
            .body(Body::empty())
            .map_err(server_fault)?;
        let router = self.router.borrow().clone();
        let answer = match router.oneshot(request).await {
            Ok(answer) => answer,
            Err(never) => match never {},
        };
        served(&answer).ok_or_else(|| Fault::Server("a page that names nobody".into()))
    }

    /// The curve of every device key on record.
    pub async fn curves(&self) -> Result<Vec<&'static str>, Fault> {
        let devices = self
            .devices
            .find_for_user(&test_tenant().id, &uid("u1"), ALL)
            .await
            .map_err(server_fault)?;
        let keys = devices.iter().flat_map(|device| &device.bindings);
        Ok(keys
            .filter_map(|binding| match binding {
                DeviceBinding::Key { public_key, .. } => Some(match public_key {
                    DevicePublicKey::P256 { .. } => "P-256",
                    DevicePublicKey::P384 { .. } => "P-384",
                }),
                _ => None,
            })
            .collect())
    }

    /// Revoke every device of the user, as an administrator does.
    pub async fn revoke_devices(&self) -> Result<(), Fault> {
        let tenant = test_tenant().id;
        let devices = self
            .devices
            .find_for_user(&tenant, &uid("u1"), ALL)
            .await
            .map_err(server_fault)?;
        for device in devices {
            self.devices
                .set_trust_level(
                    &tenant,
                    &device.id,
                    DeviceTrustLevel::Revoked,
                    self.clock.now(),
                )
                .await
                .map_err(server_fault)?;
        }
        Ok(())
    }
}

/// The refresh path, and whether it is failing.
#[derive(Clone)]
struct RefreshPath {
    path: String,
    outage: Arc<AtomicBool>,
}

async fn failing(
    axum::extract::State(refresh): axum::extract::State<RefreshPath>,
    request: Request<Body>,
    next: Next,
) -> Response<Body> {
    if refresh.outage.load(Ordering::Relaxed) && request.uri().path() == refresh.path {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    next.run(request).await
}

fn page(served: String) -> impl IntoResponse {
    // The icon is named so that the browser asks for none.
    let html = format!(
        "<!doctype html><title>{TITLE}</title><link rel=icon href=\"data:,\"><p>{served}</p>"
    );
    ([(SERVED, served)], Html(html))
}

fn routes(clock: Arc<dyn Clock>, origin: &str) -> Router<Stacked<Guarded>> {
    let origin = origin.to_owned();
    Router::new()
        // A page that sends its visitor on to the path its query names, on
        // the application's origin: opened on another host, it is another
        // site that starts the request.
        .route(
            "/link",
            get(move |RawQuery(to): RawQuery| async move {
                let to = to.unwrap_or_default();
                Html(format!(
                    "<!doctype html><title>on the way</title><link rel=icon href=\"data:,\">\
                     <meta http-equiv=refresh content=\"0;url={origin}{to}\">"
                ))
            }),
        )
        .route(
            "/sign-in",
            get(move |session: AuthSession| async move {
                session
                    .set_authenticated(uid("u1"), test_tenant().id, clock.now())
                    .await;
                page("signing in".to_owned())
            }),
        )
        .route(
            "/sign-out",
            get(|session: AuthSession| async move {
                session.clear().await;
                page("signing out".to_owned())
            }),
        )
        .route(
            "/page",
            get(|session: AuthSession| async move {
                let missing = session.missing_key_proof().await;
                page(match session.is_authenticated().await {
                    true if session.data().await.key_binding.is_some() => "bound".to_owned(),
                    true => "unbound".to_owned(),
                    false => match missing.map(MissingKeyProof::refresh_skipped) {
                        None => "guest".to_owned(),
                        Some(None) => "unproven".to_owned(),
                        Some(Some(reason)) => format!("unproven: {}", reason.as_str()),
                    },
                })
            }),
        )
        // The proof cookie taken away, as its lifetime does: the browser
        // has to refresh before its next request.
        .route(
            "/drop-proof",
            get(|headers: HeaderMap| async move {
                let mut dropped = HeaderMap::new();
                for name in cookies(&headers).split("; ").filter_map(proof_cookie_name) {
                    let expired = format!("{name}=; Path=/; Secure; HttpOnly; Max-Age=0");
                    if let Ok(value) = expired.parse() {
                        dropped.append(header::SET_COOKIE, value);
                    }
                }
                (dropped, page("dropping the proof".to_owned()))
            }),
        )
}

/// The name of a `name=value` pair that is a proof cookie.
fn proof_cookie_name(pair: &str) -> Option<&str> {
    let (name, _) = pair.split_once('=')?;
    name.starts_with(PROOF_COOKIE).then_some(name)
}

/// Every cookie of a request. A browser on HTTP/1.1 sends one header.
fn cookies(headers: &HeaderMap) -> String {
    headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned()
}

fn served(answer: &Response<Body>) -> Option<String> {
    let value = answer.headers().get(SERVED)?;
    value.to_str().ok().map(str::to_owned)
}

/// Record a request once it is answered.
async fn recorded(
    axum::extract::State(record): axum::extract::State<watch::Sender<Vec<Seen>>>,
    request: Request<Body>,
    next: Next,
) -> Response<Body> {
    let line = format!("{} {}", request.method(), request.uri());
    let cookies = cookies(request.headers());
    let signed = request.headers().contains_key(draft::RESPONSE_HEADER);
    let skipped = request
        .headers()
        .get(draft::SKIPPED_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let answer = next.run(request).await;
    record.send_modify(|all| {
        all.push(Seen {
            line,
            status: answer.status().as_u16(),
            served: served(&answer),
            signed,
            offered: answer.headers().contains_key(draft::REGISTRATION_HEADER),
            proof_cookie: cookies
                .split("; ")
                .any(|pair| proof_cookie_name(pair).is_some()),
            skipped,
            cookies,
        });
    });
    answer
}

/// TLS over `tcp` with a certificate minted now, and the base64 SHA-256 of
/// its public key.
fn tls(tcp: TcpListener) -> Result<(Tls, String), Fault> {
    let minted =
        rcgen::generate_simple_self_signed(vec!["*.example".to_owned()]).map_err(server_fault)?;
    let public_key = rcgen::PublicKeyData::subject_public_key_info(&minted.signing_key);
    let trusted_key =
        base64::engine::general_purpose::STANDARD.encode(sha2::Sha256::digest(public_key));
    let private_key =
        PrivateKeyDer::try_from(minted.signing_key.serialize_der()).map_err(server_fault)?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(server_fault)?
        .with_no_client_auth()
        .with_single_cert(vec![minted.cert.der().clone()], private_key)
        .map_err(server_fault)?;
    let address = tcp.local_addr().map_err(server_fault)?;
    let (ready, accepted) = mpsc::channel(16);
    tokio::spawn(accept(tcp, TlsAcceptor::from(Arc::new(config)), ready));
    Ok((Tls { accepted, address }, trusted_key))
}

/// Accept connections and shake hands with each on its own task: a browser
/// opens connections ahead of need and says nothing on them.
async fn accept(
    tcp: TcpListener,
    acceptor: TlsAcceptor,
    ready: mpsc::Sender<(TlsStream<TcpStream>, SocketAddr)>,
) {
    while !ready.is_closed() {
        let Ok((stream, peer)) = tcp.accept().await else {
            continue;
        };
        let (acceptor, ready) = (acceptor.clone(), ready.clone());
        tokio::spawn(async move {
            if let Ok(stream) = acceptor.accept(stream).await {
                // Refused only once the server is gone, and the connection
                // goes with it.
                ready.send((stream, peer)).await.ok();
            }
        });
    }
}

/// The connections whose handshake is done, as `axum::serve` takes them.
struct Tls {
    accepted: mpsc::Receiver<(TlsStream<TcpStream>, SocketAddr)>,
    address: SocketAddr,
}

impl axum::serve::Listener for Tls {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.accepted.recv().await {
            Some(connection) => connection,
            // The accepting task ended, which it does only with the process.
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        Ok(self.address)
    }
}
