//! The login limit over a body extractor of the application's own, a
//! multipart login, and over bodies an extractor refuses on their head: a
//! length trip is 413 however the body is framed, and every other refusal
//! is the extractor's own.

use super::fixtures::*;
use crate::middleware::ratelimit::login::LENGTH_TRIP_TEXT;
use crate::middleware::ratelimit::{
    LimitedLogin, LoginHandlers, LoginIdentified, RateLimiter, limit_key,
};
use crate::stack::{Sessionless, Stacked};
use axum::Form;
use axum::Router;
use axum::body::{Body, Bytes, HttpBody};
use axum::extract::{FromRequest, Multipart};
use axum::http::{Method, Request, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use http_body_util::Full;
use std::borrow::Cow;
use std::collections::VecDeque;
use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use tower::ServiceExt;

type Login = RateLimiter<limit_key::LoginIdentifier>;

/// A login read from a multipart form: every field is read in
/// `from_request`, and the identifier is the `username` field's text.
struct MultipartLogin {
    username: Option<String>,
}

impl<S: Send + Sync> FromRequest<S> for MultipartLogin {
    type Rejection = Response;

    async fn from_request(req: Request<Body>, state: &S) -> Result<Self, Response> {
        let mut multipart = Multipart::from_request(req, state)
            .await
            .map_err(IntoResponse::into_response)?;
        let mut username = None;
        while let Some(field) = multipart
            .next_field()
            .await
            .map_err(IntoResponse::into_response)?
        {
            let name = field.name().map(str::to_owned);
            let text = field.text().await.map_err(IntoResponse::into_response)?;
            if name.as_deref() == Some("username") {
                username = Some(text);
            }
        }
        Ok(Self { username })
    }
}

impl LoginIdentified for MultipartLogin {
    fn login_identifier(&self) -> Option<Cow<'_, str>> {
        self.username.as_deref().map(Cow::Borrowed)
    }
    fn fold(normalised: String) -> String {
        normalised
    }
}

#[derive(serde::Deserialize)]
struct LoginForm {
    username: String,
}

impl LoginIdentified for LoginForm {
    fn login_identifier(&self) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed(&self.username))
    }
    fn fold(normalised: String) -> String {
        normalised
    }
}

/// What one poll of a framed body yields.
type NextFrame = <http_body_util::combinators::Frame<'static, Full<Bytes>> as Future>::Output;

/// A body sent in frames, with no declared length.
struct Framed(VecDeque<Full<Bytes>>);

impl HttpBody for Framed {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<NextFrame> {
        while let Some(front) = self.0.front_mut() {
            match Pin::new(front).poll_frame(cx) {
                Poll::Ready(None) => {
                    self.0.pop_front();
                }
                other => return other,
            }
        }
        Poll::Ready(None)
    }
}

/// `text` in frames of `size` bytes.
fn framed(text: &str, size: usize) -> Body {
    let frames = text
        .as_bytes()
        .chunks(size)
        .map(|chunk| Full::new(Bytes::copy_from_slice(chunk)))
        .collect();
    Body::new(Framed(frames))
}

const BOUNDARY: &str = "login-boundary";

/// A multipart login naming `victim`, with a password of `filler` bytes.
fn multipart_text(filler: usize) -> String {
    let password = "x".repeat(filler);
    format!(
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"username\"\r\n\r\nvictim\r\n\
         --{BOUNDARY}\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n{password}\r\n\
         --{BOUNDARY}--\r\n"
    )
}

fn peer(n: u8) -> [u8; 4] {
    [198, 51, 100, n]
}

fn store_keys(limiter: &Login) -> Vec<String> {
    let mut keys: Vec<String> = limiter.shared.store.keys();
    keys.sort();
    keys
}

fn multipart_app(limiter: &Login) -> Router {
    let handler = |LimitedLogin(_): LimitedLogin<MultipartLogin>| async { "ok" };
    Router::<Stacked<Sessionless>>::new()
        .route("/login", post(handler.limit_logins(limiter.clone())))
        .with_state(Stacked::new(()))
}

fn multipart_login(content_type: &str, body: Body, ip: [u8; 4]) -> Request<Body> {
    as_served(
        Request::post("/login")
            .header(header::CONTENT_TYPE, content_type)
            .body(body)
            .unwrap(),
        ip,
        None,
    )
}

async fn body_text(response: Response) -> String {
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[tokio::test]
async fn a_multipart_login_counts_on_the_name_it_reads() {
    let limiter = RateLimiter::by_login_identifier(cfg(1), 16 * 1024);
    let app = multipart_app(&limiter);
    let content_type = format!("multipart/form-data; boundary={BOUNDARY}");
    let first = multipart_login(&content_type, framed(&multipart_text(10), 7), peer(1));
    assert_eq!(send(&app, first).await, StatusCode::OK);
    let second = multipart_login(&content_type, Body::from(multipart_text(10)), peer(2));
    assert_eq!(send(&app, second).await, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(store_keys(&limiter), ["login:u:victim"]);
}

#[tokio::test]
async fn a_multipart_body_over_the_bound_is_413_in_one_frame_and_in_many() {
    let content_type = format!("multipart/form-data; boundary={BOUNDARY}");
    let text = multipart_text(20 * 1024);
    for (n, body) in [(1, Body::from(text.clone())), (2, framed(&text, 4 * 1024))] {
        let limiter = RateLimiter::by_login_identifier(cfg(100), 16 * 1024);
        let app = multipart_app(&limiter);
        let response = app
            .oneshot(multipart_login(&content_type, body, peer(n)))
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::PAYLOAD_TOO_LARGE,
            "frames: {n}"
        );
        assert_eq!(body_text(response).await, LENGTH_TRIP_TEXT, "frames: {n}");
        assert!(
            store_keys(&limiter)
                .iter()
                .all(|key| key.starts_with("anon:")),
            "drawn per address"
        );
    }
}

#[tokio::test]
async fn a_multipart_body_without_a_boundary_gets_the_extractor_s_400() {
    let limiter = RateLimiter::by_login_identifier(cfg(100), 16 * 1024);
    let app = multipart_app(&limiter);
    let request = multipart_login(
        "multipart/form-data",
        framed(&multipart_text(20 * 1024), 4 * 1024),
        peer(1),
    );
    assert_eq!(send(&app, request).await, StatusCode::BAD_REQUEST);
    let keys = store_keys(&limiter);
    assert!(!keys.is_empty() && keys.iter().all(|key| key.starts_with("anon:")));
}

/// A `Form` on a `GET` reads the query alone, whatever body comes with it;
/// on a `HEAD` axum's `Form` reads the body as on a `POST`, so one without a
/// form content type gets its 415, limited per address.
#[tokio::test]
async fn a_get_form_reads_the_query_alone_and_a_head_gets_the_form_s_answer() {
    let handler = |LimitedLogin(Form(_)): LimitedLogin<Form<LoginForm>>| async { "ok" };
    for (method, status, key) in [
        (Method::GET, StatusCode::OK, "login:u:victim"),
        (Method::HEAD, StatusCode::UNSUPPORTED_MEDIA_TYPE, "anon:"),
    ] {
        let limiter = RateLimiter::by_login_identifier(cfg(100), 16 * 1024);
        let app = Router::<Stacked<Sessionless>>::new()
            .route("/login", get(handler.limit_logins(limiter.clone())))
            .with_state(Stacked::new(()));
        let request = as_served(
            Request::builder()
                .method(method.clone())
                .uri("/login?username=victim&password=g")
                .body(framed(&"x".repeat(20 * 1024), 4 * 1024))
                .unwrap(),
            peer(1),
            None,
        );
        assert_eq!(send(&app, request).await, status, "{method}");
        let keys = store_keys(&limiter);
        assert!(
            keys.len() == 1 && keys[0].starts_with(key),
            "{method}: {keys:?}"
        );
    }
}
