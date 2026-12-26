//! A handler that rotates the session and embeds a CSRF token in the page it
//! renders must embed the token the response cookie carries.

use super::*;
use crate::session::layer::CookieSession;
use crate::session::layer::SessionInner;
use crate::testing::mock_random::MockRng;
use axum::http::Method;
use std::convert::Infallible;
use tower::{Layer, ServiceExt, service_fn};

fn handle(seed: u64) -> SessionHandle {
    let rng = MockRng::new(seed);
    SessionHandle::new(SessionInner {
        session: CookieSession::mint(&rng),
        ..SessionInner::detached(std::sync::Arc::new(axess_rng::SystemRng))
    })
}

fn set_cookie_value(resp: &Response<Body>) -> String {
    let raw = resp
        .headers()
        .get(header::SET_COOKIE)
        .expect("rotation must set a fresh csrf cookie")
        .to_str()
        .unwrap();
    raw.split('=')
        .nth(1)
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string()
}

/// The handler rotates, then renders the issuer's token plus the stale
/// extension token, separated by a newline.
fn rotate_then_render()
-> impl tower::Service<Request<Body>, Response = Response<Body>, Error = Infallible, Future: Send>
+ Clone {
    service_fn(|req: Request<Body>| async move {
        if req.method() != Method::GET {
            return Ok(Response::builder().status(200).body(Body::empty()).unwrap());
        }
        let issuer = req.extensions().get::<Issuer>().unwrap().clone();
        let stale = issuer.entry_token();
        let before = issuer.current_token().await;
        req.extensions()
            .get::<SessionHandle>()
            .unwrap()
            .0
            .write()
            .await
            .rotate_id();
        let after = issuer.current_token().await;
        let again = issuer.current_token().await;
        let body = format!("{stale}\n{before}\n{after}\n{again}");
        Ok(Response::builder()
            .status(200)
            .body(Body::from(body))
            .unwrap())
    })
}

#[tokio::test]
async fn rotated_token_is_reachable_in_the_same_request_and_matches_the_cookie() {
    let key = [41u8; 32];
    let config = CsrfConfig::new(key);
    let service = CsrfConfig::into_layer(config.clone()).layer(rotate_then_render());
    let h = handle(3);
    let sid_before = *h.0.read().await.session.key();

    let req = Request::builder()
        .method(Method::GET)
        .uri("/login-done")
        .extension(h.clone())
        .body(Body::empty())
        .unwrap();
    let resp = service.clone().oneshot(req).await.unwrap();
    let cookie = set_cookie_value(&resp);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let body = String::from_utf8(body.to_vec()).unwrap();
    let [stale, before, after, again]: [&str; 4] =
        body.split('\n').collect::<Vec<_>>().try_into().unwrap();

    let sid_after = *h.0.read().await.session.key();
    assert_ne!(sid_before, sid_after, "precondition: the handler rotated");
    assert_eq!(
        before, stale,
        "before rotation the issuer matches the extension"
    );
    assert_ne!(after, stale, "after rotation the token must change");
    assert_eq!(after, again, "the rotated token is minted once");
    assert_eq!(
        after, cookie,
        "the embedded token is the cookie the response sets"
    );
    assert!(validate_token(
        after,
        sid_after.as_bytes(),
        &TokenKey::new(&key)
    ));
    assert!(
        !validate_token(stale, sid_after.as_bytes(), &TokenKey::new(&key)),
        "the extension token is bound to the pre-rotation id"
    );

    // The rotate-then-check path: a client that submits the embedded token
    // alongside the cookie passes the check under the rotated id.
    let post = Request::builder()
        .method(Method::POST)
        .uri("/next")
        .header(
            "cookie",
            format!("{}={cookie}", config.effective_cookie_name()),
        )
        .header(DEFAULT_CSRF_HEADER, after)
        .extension(h.clone())
        .body(Body::empty())
        .unwrap();
    assert_eq!(service.oneshot(post).await.unwrap().status(), 200);
}

/// A handler that rotates the session twice gets a token for each key: the
/// second is bound to the key the session ends the request under, and it is
/// the token the response's cookie carries.
#[tokio::test]
async fn a_second_rotation_in_one_request_mints_a_token_for_the_last_key() {
    let key = [43u8; 32];
    let rotate_twice = service_fn(|req: Request<Body>| async move {
        let issuer = req.extensions().get::<Issuer>().unwrap().clone();
        let session = req.extensions().get::<SessionHandle>().unwrap().clone();
        session.0.write().await.rotate_id();
        let first = issuer.current_token().await;
        session.0.write().await.rotate_id();
        let second = issuer.current_token().await;
        Ok::<_, Infallible>(Response::new(Body::from(format!("{first}\n{second}"))))
    });
    let service = CsrfConfig::into_layer(CsrfConfig::new(key)).layer(rotate_twice);
    let h = handle(5);
    let req = Request::builder()
        .method(Method::GET)
        .uri("/login-done")
        .extension(h.clone())
        .body(Body::empty())
        .unwrap();
    let resp = service.oneshot(req).await.unwrap();
    let cookie = set_cookie_value(&resp);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let body = String::from_utf8(body.to_vec()).unwrap();
    let (first, second) = body.split_once('\n').unwrap();

    let last_key = *h.0.read().await.session.key();
    assert_ne!(first, second, "each key has a token of its own");
    assert!(!validate_token(
        first,
        last_key.as_bytes(),
        &TokenKey::new(&key)
    ));
    assert!(validate_token(
        second,
        last_key.as_bytes(),
        &TokenKey::new(&key)
    ));
    assert_eq!(second, cookie, "the cookie carries the last token");
}
