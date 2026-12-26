//! A supervised WebSocket ends when its session would be refused on its next
//! request: an impersonation with the administrator who began it, and any
//! session at the age caps the session layer holds it to.

#![cfg(all(feature = "memory", feature = "testing", feature = "ws"))]

use std::sync::Arc;
use std::time::Duration;

use axess_core::Clock;
use axess_core::authn::service::AuthnService;
use axess_core::authn::types::{StatusDetail, User};
use axess_core::authn::{Actor, AuditContext, RequestAudit, RequestAuthnService};
use axess_core::middleware::ws::{RevocationAwareSocket, WatchOptions};
use axess_core::session::extractor::AuthSession;
use axess_core::session::store::{
    MemorySessionRegistry, MemorySessionStore, SessionRegistryAdapter, SessionRegistryHandle,
};
use axess_core::session::{Sessions, UnrecordedSessionEnds};
use axess_core::testing::fixtures as common;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_core::testing::{AuthSessionTestExt, MockClock, test_signing_key};
use axum::{
    Router,
    body::Body,
    extract::ws::WebSocketUpgrade,
    http::{Request, header},
    response::IntoResponse,
    routing::get,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt;

/// How long a socket that ought to close may take: its poll interval is a
/// second, and a busy machine gets the rest.
const PATIENCE: Duration = Duration::from_secs(30);

struct Rig {
    app: Router,
    clock: MockClock,
    svc: RequestAuthnService<MockIdentityStore, MockFactorStore>,
    admin: User,
    port: u16,
}

async fn rig() -> Rig {
    let clock = common::test_clock();
    let (admin, target) = (
        common::test_user("admin", "ops"),
        common::test_user("u2", "bob"),
    );
    let registry = MemorySessionRegistry::new().with_clock(Arc::new(clock.clone()));
    let svc = AuthnService::builder(
        MockIdentityStore::new()
            .with_clock(clock.clone())
            .with_tenant(common::test_tenant())
            .with_user(admin.clone())
            .with_user(target.clone()),
        MockFactorStore::new(),
    )
    .with_clock(clock.clone())
    .with_registry(registry.clone())
    .build()
    .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let handle: Arc<dyn SessionRegistryHandle> = Arc::new(SessionRegistryAdapter(registry.clone()));
    let login = {
        let (admin, registry, clock) = (admin.clone(), handle.clone(), clock.clone());
        move |s: AuthSession| async move {
            s.set_authenticated(admin.id, admin.tenant_id, clock.now())
                .await;
            let admission = axess_core::Admission::immediate();
            registry
                .register(&admin.id, &s.session_key().await, admission)
                .await;
            "in"
        }
    };
    let impersonate = {
        let (svc, admin) = (svc.clone(), admin.clone());
        move |s: AuthSession| async move {
            let begun = svc.begin_impersonation(&admin, &target, &s).await;
            begun.map_or("refused", |()| "impersonating")
        }
    };
    let who = |s: AuthSession| async move {
        match s.user_id().await {
            Some(user) if user == common::uid("admin") => "ops",
            Some(_) => "bob",
            None => "guest",
        }
    };
    let socket = move |upgrade: WebSocketUpgrade, s: AuthSession| async move {
        let who = s.snapshot().await.expect("signed in");
        upgrade
            .on_upgrade(move |socket| async move {
                let options = WatchOptions {
                    poll_interval: Duration::from_secs(1),
                    ..WatchOptions::default()
                };
                let mut socket =
                    RevocationAwareSocket::with_options(socket, registry, &who, options);
                while let Some(Ok(_)) = socket.recv().await {}
            })
            .into_response()
    };
    let app = common::serve_session_only(
        Router::new()
            .route("/login", get(login))
            .route("/impersonate", get(impersonate))
            .route("/who", get(who))
            .route("/socket", get(socket)),
        Sessions::new(
            MemorySessionStore::new().with_clock(Arc::new(clock.clone())),
            test_signing_key(47),
            handle,
            UnrecordedSessionEnds::insecure(),
        )
        .with_clock(clock.clone())
        .with_secure(false),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let served = app.clone();
    tokio::spawn(async move { axum::serve(listener, served).await });
    Rig {
        app,
        clock,
        svc,
        admin,
        port,
    }
}

impl Rig {
    async fn call(&self, jar: &mut Option<String>, path: &str) -> String {
        let mut request = Request::get(path);
        if let Some(cookie) = jar.as_deref() {
            request = request.header(header::COOKIE, cookie);
        }
        let request = request.body(Body::empty()).unwrap();
        let answer = self.app.clone().oneshot(request).await.unwrap();
        if let Some(set) = answer.headers().get(header::SET_COOKIE) {
            *jar = Some(set.to_str().unwrap().split(';').next().unwrap().to_owned());
        }
        let body = axum::body::to_bytes(answer.into_body(), 1024)
            .await
            .unwrap();
        String::from_utf8(body.to_vec()).unwrap()
    }

    /// The administrator signed in and impersonating.
    async fn impersonating(&self) -> Option<String> {
        let mut jar = None;
        assert_eq!(self.call(&mut jar, "/login").await, "in");
        assert_eq!(self.call(&mut jar, "/impersonate").await, "impersonating");
        jar
    }

    /// A socket opened with the cookie of `jar`.
    async fn open(&self, jar: &Option<String>) -> Socket {
        let mut tcp = TcpStream::connect(("127.0.0.1", self.port)).await.unwrap();
        let upgrade = format!(
            "GET /socket HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\n\
             Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nCookie: {}\r\n\r\n",
            jar.as_deref().unwrap()
        );
        tcp.write_all(upgrade.as_bytes()).await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(tcp.read_u8().await.expect("an answer"));
        }
        let head = String::from_utf8(head).unwrap();
        assert!(head.starts_with("HTTP/1.1 101"), "{head}");
        Socket(tcp)
    }
}

struct Socket(TcpStream);

impl Socket {
    /// The code of the close frame the server sends within `patience`.
    async fn close_code(&mut self, patience: Duration) -> Option<u16> {
        let mut frame = [0; 4];
        let read = tokio::time::timeout(patience, self.0.read_exact(&mut frame)).await;
        read.ok()?.expect("a frame");
        assert_eq!(frame[0], 0x88, "a close frame");
        Some(u16::from_be_bytes([frame[2], frame[3]]))
    }
}

/// A socket opened under an impersonation closes when the administrator is
/// suspended, as the session does on its next request.
#[tokio::test(flavor = "multi_thread")]
async fn a_socket_ends_with_the_administrator_of_its_impersonation() {
    let r = rig().await;
    let jar = r.impersonating().await;
    let mut socket = r.open(&jar).await;
    assert_eq!(
        socket.close_code(Duration::from_secs(3)).await,
        None,
        "it stands while the administrator does"
    );
    let detail = StatusDetail::administrative("compromised", r.clock.now());
    r.svc
        .suspend_user(Actor::System, &r.admin.id, &r.admin.tenant_id, detail)
        .await
        .unwrap();
    assert_eq!(socket.close_code(PATIENCE).await, Some(4001));
}

/// A socket is held to the age cap its session was upgraded under: one
/// opened a second before the cap is not open for a day more.
#[tokio::test(flavor = "multi_thread")]
async fn a_socket_ends_at_the_age_cap_of_its_session() {
    const DAY: i64 = 24 * 60 * 60;
    let r = rig().await;
    let mut jar = None;
    assert_eq!(r.call(&mut jar, "/login").await, "in");
    // Seven days is the cap by default; the row's own lifetime slides.
    for _ in 0..13 {
        r.clock.advance_secs(DAY / 2);
        assert_eq!(r.call(&mut jar, "/who").await, "ops");
    }
    r.clock.advance_secs(DAY / 2 - 1);
    let mut socket = r.open(&jar).await;
    assert_eq!(socket.close_code(PATIENCE).await, Some(4002));
}

/// The same for the cap of an impersonation, an hour by default.
#[tokio::test(flavor = "multi_thread")]
async fn a_socket_ends_at_the_age_cap_of_its_impersonation() {
    let r = rig().await;
    let jar = r.impersonating().await;
    r.clock.advance_secs(60 * 60 - 1);
    let mut socket = r.open(&jar).await;
    assert_eq!(socket.close_code(PATIENCE).await, Some(4002));
}
