//! `Origin` and `Referer` values of nested `blob:` URLs, and values whose
//! scheme is not `http` or `https`: the checks that read an origin from a
//! request refuse them, on a stack the size of a Tokio worker's, without
//! reading the URLs they wrap.

use super::*;
use crate::middleware::csrf::guards::normalize_origin;
use axum::http::Method;
use proptest::prelude::*;
use std::convert::Infallible;
use tower::{Layer, ServiceExt, service_fn};

/// The stack of a Tokio worker thread, on which a handler and the layers
/// around it run.
const STACK_BYTES: usize = 2 * 1024 * 1024;

/// How deeply the values below nest: about 50 KB, which fits in one header
/// of an HTTP/1 request.
pub(in crate::middleware::csrf) const LEVELS: usize = 10_000;

/// `inner` wrapped in `levels` `blob:` prefixes.
pub(in crate::middleware::csrf) fn nested_blob(levels: usize, inner: &str) -> String {
    format!("{}{inner}", "blob:".repeat(levels))
}

/// `work` on a thread of its own with a stack of [`STACK_BYTES`]. A panic in
/// it is raised again on the caller's thread.
fn on_a_small_stack<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    let thread = std::thread::Builder::new()
        .stack_size(STACK_BYTES)
        .spawn(work)
        .expect("a thread starts");
    match thread.join() {
        Ok(value) => value,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

/// `work` run to its end on a current-thread runtime, on a thread with a
/// stack of [`STACK_BYTES`].
pub(in crate::middleware::csrf) fn served_on_a_small_stack<F>(work: F) -> F::Output
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    on_a_small_stack(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime starts")
            .block_on(work)
    })
}

/// The status of a state-changing request with a valid token pair, through a
/// layer that allows `https://app.example`, carrying `name: value` as well.
async fn post_with(name: header::HeaderName, value: &str) -> StatusCode {
    let key = [29u8; 32];
    let config = CsrfConfig::new(key).require_origin(["https://app.example"]);
    let service =
        CsrfConfig::into_layer(config.clone()).layer(service_fn(|_: Request<Body>| async {
            Ok::<_, Infallible>(Response::builder().status(200).body(Body::empty()).unwrap())
        }));
    let handle = session_handle(5);
    let session_key = *handle.0.read().await.session.key();
    let token = mint(session_key.as_bytes(), &key);
    let req = Request::builder()
        .method(Method::POST)
        .uri("/state-changing")
        .header(
            header::COOKIE,
            format!("{}={token}", config.effective_cookie_name()),
        )
        .header(config.header_name.as_ref(), &token)
        .header(name, value)
        .extension(handle)
        .body(Body::empty())
        .unwrap();
    service.oneshot(req).await.unwrap().status()
}

/// A state-changing request whose `Origin` is the allowed origin inside
/// 10,000 `blob:` prefixes is refused with 403, and the same request from the
/// allowed origin passes.
#[test]
fn an_origin_of_nested_blob_urls_is_refused_without_exhausting_the_stack() {
    let (nested, allowed) = served_on_a_small_stack(async {
        let nested = nested_blob(LEVELS, "https://app.example/");
        (
            post_with(header::ORIGIN, &nested).await,
            post_with(header::ORIGIN, "https://app.example").await,
        )
    });
    assert_eq!(nested, StatusCode::FORBIDDEN);
    assert_eq!(allowed, StatusCode::OK, "the allowed origin");
}

/// The same value as `Referer`, on a request with no `Origin`, is refused as
/// well.
#[test]
fn a_referer_of_nested_blob_urls_is_refused_without_exhausting_the_stack() {
    let (nested, allowed) = served_on_a_small_stack(async {
        let nested = nested_blob(LEVELS, "https://app.example/page");
        (
            post_with(header::REFERER, &nested).await,
            post_with(header::REFERER, "https://app.example/page").await,
        )
    });
    assert_eq!(nested, StatusCode::FORBIDDEN);
    assert_eq!(allowed, StatusCode::OK, "a page of the allowed origin");
}

/// A configured entry whose scheme is not `http` or `https` is dropped, and
/// one `blob:` URL around an allowed origin is not read as that origin.
#[test]
fn require_origin_drops_an_entry_whose_scheme_is_not_http_or_https() {
    let config = CsrfConfig::new([0u8; 32]).require_origin([
        "https://app.example.com",
        "wss://app.example.com",
        "ws://app.example.com",
        "ftp://app.example.com",
        "blob:https://other.example.com/7f3c",
    ]);
    assert_eq!(
        config.allowed_origins.as_ref(),
        &[Arc::<str>::from("https://app.example.com")]
    );
}

/// A list of nothing but such entries is refused as a list of malformed ones
/// is, since it would leave the check off.
#[test]
#[should_panic(expected = "all 2 supplied origin(s) failed to canonicalize")]
fn require_origin_panics_when_no_entry_is_http_or_https() {
    let _ = CsrfConfig::new([0u8; 32])
        .require_origin(["wss://app.example.com", "ftp://app.example.com"]);
}

/// A scheme a value can nest. `blob` is the one whose origin is the origin
/// of the URL it wraps, so it is drawn most often.
fn scheme() -> impl Strategy<Value = &'static str> {
    prop_oneof![
        3 => Just("blob"),
        1 => prop::sample::select(
            &[
                "BLOB", "http", "https", "HTTPS", "ws", "wss", "ftp", "file", "data",
                "javascript", "about", "chrome-extension",
            ][..]
        ),
    ]
}

proptest! {
    /// At any depth of nesting, of any schemes, `normalize_origin` returns,
    /// and it returns an origin only for a value whose own scheme is `http`
    /// or `https`, and then an `http` or `https` one. Half the depths are
    /// three or less, where one `blob:` around an `http` or `https` URL has
    /// that URL's origin in every `url` release.
    #[test]
    fn an_origin_is_read_only_from_an_http_or_https_url_at_any_depth(
        pattern in prop::collection::vec(scheme(), 1..4),
        depth in prop_oneof![0usize..=3, 0usize..=20_000],
        inner in prop::sample::select(
            &[
                "https://app.example/",
                "http://app.example:8080/page",
                "ws://app.example/",
                "null",
                "app.example",
            ][..]
        ),
    ) {
        let prefix: String = pattern
            .iter()
            .cycle()
            .take(depth)
            .map(|scheme| format!("{scheme}:"))
            .collect();
        let value = format!("{prefix}{inner}");
        let outer = value
            .split(':')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let read = on_a_small_stack(move || normalize_origin(&value));
        if outer != "http" && outer != "https" {
            prop_assert_eq!(&read, &None);
        }
        prop_assert!(
            read.as_deref()
                .is_none_or(|o| o.starts_with("http://") || o.starts_with("https://")),
            "{:?}",
            read
        );
        if depth == 0 {
            let expected = match inner {
                "https://app.example/" => Some("https://app.example"),
                "http://app.example:8080/page" => Some("http://app.example:8080"),
                _ => None,
            };
            prop_assert_eq!(read.as_deref(), expected);
        }
    }
}
