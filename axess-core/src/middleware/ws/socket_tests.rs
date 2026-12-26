//! The wrapper over a real socket: the messages of a live session go both
//! ways, and once the supervisor ended the session nothing goes out but the
//! close frame that says why.

use super::*;
use crate::session::store::MemorySessionRegistry;
use axum::{Router, extract::ws::WebSocketUpgrade, routing::get};
use std::future::Future;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

/// One masked text frame ("x") with an all-zero mask key.
const FRAME: [u8; 7] = [0x81, 0x81, 0, 0, 0, 0, b'x'];

/// The close frame of a revoked session as the client reads it: code 4001
/// and its reason.
const REVOKED: &[u8] = b"\x88\x11\x0f\xa1session_revoked";

/// A client's connection to a server that runs `work` over its wrapped
/// socket and reports what `work` answers. With `revoked`, the session has
/// ended and the supervisor has reported it before `work` starts.
async fn over_a_socket<W, F, T>(revoked: bool, work: W) -> (TcpStream, mpsc::UnboundedReceiver<T>)
where
    W: Fn(RevocationAwareSocket) -> F + Clone + Send + Sync + 'static,
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let registry = MemorySessionRegistry::new();
    let user = axess_identity::testing::user("ws-user");
    let session = SessionKey::from_bytes([7; 32]);
    registry
        .register(&user, &session, crate::Admission::immediate())
        .await
        .expect("register");
    if revoked {
        registry
            .invalidate_session(&user, &session)
            .await
            .expect("revoke");
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let (report, reported) = mpsc::unbounded_channel();
    let app = Router::new().route(
        "/ws",
        get(move |upgrade: WebSocketUpgrade| {
            let (registry, work, report) = (registry.clone(), work.clone(), report.clone());
            async move {
                upgrade.on_upgrade(move |socket| async move {
                    let options = WatchOptions {
                        poll_interval: Duration::from_secs(1),
                        max_lifetime: None,
                        ..WatchOptions::default()
                    };
                    let socket = RevocationAwareSocket::with_options(
                        socket,
                        registry,
                        &recv_tests::signed_in(user, session),
                        options,
                    );
                    if revoked {
                        tokio::time::pause();
                        while !socket.watch_task().is_finished() {
                            tokio::time::advance(Duration::from_secs(1)).await;
                        }
                    }
                    let answer = work(socket).await;
                    assert!(report.send(answer).is_ok(), "the test takes the report");
                })
            }
        }),
    );
    tokio::spawn(async move { axum::serve(listener, app).await });

    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    client
        .write_all(
            b"GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\n\
              Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
              Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        )
        .await
        .expect("handshake");
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(client.read_u8().await.expect("response"));
    }
    (client, reported)
}

/// Everything the server still sends until it ends the connection.
async fn rest_of(mut client: TcpStream) -> Vec<u8> {
    let mut rest = Vec::new();
    client.read_to_end(&mut rest).await.expect("read");
    rest
}

/// While the session is live, `recv` hands over what the client sent, `send`
/// reaches the client, and the socket does not count as closed.
#[tokio::test]
async fn a_live_session_s_messages_go_both_ways() {
    let (mut client, mut reported) =
        over_a_socket(false, |mut socket: RevocationAwareSocket| async move {
            let received = match socket.recv().await {
                Some(Ok(Message::Text(text))) => Some(text.as_str().to_owned()),
                _ => None,
            };
            let closed = socket.is_closed();
            let sent = socket.send(Message::text("y")).await.is_ok();
            (received, closed, sent)
        })
        .await;
    client.write_all(&FRAME).await.expect("frame");
    let (received, closed, sent) = reported.recv().await.expect("report");
    assert_eq!(received.as_deref(), Some("x"));
    assert!(!closed, "nothing closed the socket");
    assert!(sent);
    let mut answer = [0u8; 3];
    client.read_exact(&mut answer).await.expect("the answer");
    assert_eq!(answer, [0x81, 1, b'y']);
}

/// A handler that only sends stops at the revocation: the first send after
/// it is refused and the client gets the close frame in its place, never the
/// message, and every later send is refused too.
#[tokio::test]
async fn a_send_after_the_session_ended_sends_the_close_frame_instead() {
    let (client, mut reported) =
        over_a_socket(true, |mut socket: RevocationAwareSocket| async move {
            let first = socket.send(Message::text("late")).await.is_err();
            let second = socket.send(Message::text("later")).await.is_err();
            (first, second, socket.is_closed())
        })
        .await;
    let (first, second, closed) = reported.recv().await.expect("report");
    assert!(first, "the send after the revocation is refused");
    assert!(second, "and every one after it");
    assert!(closed, "the supervisor closed the socket");
    assert_eq!(rest_of(client).await, REVOKED);
}

/// `recv` ends the stream at the revocation, tells the client why, and
/// leaves the socket closed.
#[tokio::test]
async fn a_recv_after_the_session_ended_sends_the_close_frame_and_ends() {
    let (client, mut reported) =
        over_a_socket(true, |mut socket: RevocationAwareSocket| async move {
            let ended = socket.recv().await.is_none();
            (ended, socket.is_closed())
        })
        .await;
    let (ended, closed) = reported.recv().await.expect("report");
    assert!(ended, "no message after the revocation");
    assert!(closed, "the supervisor closed the socket");
    assert_eq!(rest_of(client).await, REVOKED);
}
