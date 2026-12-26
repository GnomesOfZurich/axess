//! A client that stops reading holds nothing open: the session's end still
//! ends `recv` and interrupts a `send` that waits for the client.

use super::*;
use crate::session::store::MemorySessionRegistry;
use axum::{Router, extract::ws::WebSocketUpgrade, routing::get};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

/// How long the handler may take to notice, past the poll interval and the
/// time the close frame is given.
const PATIENCE: Duration = Duration::from_secs(20);

/// What the handler does with its socket.
#[derive(Clone, Copy)]
enum Handler {
    /// Sends without end, as a push stream does.
    OnlySends,
    /// Fills the connection until a send no longer completes, then waits for
    /// messages.
    FillsThenReceives,
}

/// A server on a registry that holds one session, whose handler reports once
/// it has left its loop.
async fn serve(
    registry: MemorySessionRegistry,
    user: UserId,
    session: SessionKey,
    handler: Handler,
) -> (
    u16,
    tokio::sync::mpsc::UnboundedReceiver<&'static str>,
    tokio::sync::mpsc::UnboundedReceiver<bool>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let (stalled, on_stall) = tokio::sync::mpsc::unbounded_channel();
    let (left, on_left) = tokio::sync::mpsc::unbounded_channel();
    let app = Router::new().route(
        "/ws",
        get(move |upgrade: WebSocketUpgrade| {
            let (registry, stalled, left) = (registry.clone(), stalled.clone(), left.clone());
            async move {
                upgrade.on_upgrade(move |socket| async move {
                    let options = WatchOptions {
                        poll_interval: Duration::from_secs(1),
                        ..WatchOptions::default()
                    };
                    let mut socket = RevocationAwareSocket::with_options(
                        socket,
                        registry,
                        &recv_tests::signed_in(user, session),
                        options,
                    );
                    let message = || Message::Binary(vec![0; 1 << 20].into());
                    while let Ok(sent) =
                        tokio::time::timeout(Duration::from_millis(500), socket.send(message()))
                            .await
                    {
                        sent.expect("the session is live");
                    }
                    stalled.send("stalled").expect("report");
                    match handler {
                        Handler::OnlySends => while socket.send(message()).await.is_ok() {},
                        Handler::FillsThenReceives => while socket.recv().await.is_some() {},
                    }
                    left.send(socket.is_closed()).expect("report");
                })
            }
        }),
    );
    tokio::spawn(async move { axum::serve(listener, app).await });
    (port, on_stall, on_left)
}

/// A client that shakes hands and never reads again.
async fn silent_client(port: u16) -> TcpStream {
    let mut tcp = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    tcp.write_all(
        b"GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
          Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
    )
    .await
    .expect("handshake");
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(tcp.read_u8().await.expect("response"));
    }
    tcp
}

async fn the_handler_leaves(handler: Handler) {
    let registry = MemorySessionRegistry::new();
    let user = axess_identity::testing::user("ws-user");
    let session = SessionKey::from_bytes([7; 32]);
    registry
        .register(&user, &session, crate::Admission::immediate())
        .await
        .expect("register");
    let (port, mut stalled, mut left) = serve(registry.clone(), user, session, handler).await;
    let client = silent_client(port).await;
    stalled.recv().await.expect("the connection fills up");
    registry
        .invalidate_session(&user, &session)
        .await
        .expect("revoke");
    let closed = tokio::time::timeout(PATIENCE, left.recv())
        .await
        .expect("the handler still holds the socket of an ended session")
        .expect("report");
    assert!(closed, "the supervisor closed the socket");
    drop(client);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_send_that_waits_for_the_client_ends_with_the_session() {
    the_handler_leaves(Handler::OnlySends).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn recv_ends_with_the_session_though_the_close_frame_cannot_leave() {
    the_handler_leaves(Handler::FillsThenReceives).await;
}
