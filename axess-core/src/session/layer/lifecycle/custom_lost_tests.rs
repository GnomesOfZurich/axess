//! Custom data two requests set at once, each within the cap and together
//! past it: the request that writes first keeps what it was told is stored,
//! and the other one's loss is an answer it can ask for.

use crate::MemorySessionStore;
use crate::session::{AuthSession, Sessions, SigningKey, UnrecordedSessionEnds};
use crate::testing::fixtures::serve_session_only;
use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode, header};
use axum::routing::get;
use serde_json::{Value, json};
use tower::ServiceExt as _;

const CAP: usize = 200;

fn sessions(store: &MemorySessionStore) -> Sessions<MemorySessionStore> {
    Sessions::without_registry_insecure(
        store.clone(),
        SigningKey::try_from(crate::testing::test_key(13)).expect("a test key"),
        UnrecordedSessionEnds::insecure(),
    )
    .with_max_custom_bytes(CAP)
}

/// The status, the session cookie set, and the body.
async fn ask(app: &Router, path: &str, cookie: Option<&str>) -> (StatusCode, String, String) {
    let mut request = Request::get(path);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let request = request.body(Body::empty()).expect("a request");
    let response = app.clone().oneshot(request).await.expect("an answer");
    let status = response.status();
    let set = response.headers().get(header::SET_COOKIE);
    let set = set.map_or("", |set| set.to_str().expect("text"));
    let set = set.split(';').next().unwrap_or_default().to_owned();
    let body = axum::body::to_bytes(response.into_body(), 4 * CAP).await;
    let body = String::from_utf8(body.expect("a body").to_vec()).expect("text");
    (status, set, body)
}

/// The requests the race is between: `/begin` starts the session, `/other`
/// sets its half, `/read` answers the bag.
fn other(store: &MemorySessionStore) -> Router {
    serve_session_only(
        Router::new()
            .route(
                "/begin",
                get(|session: AuthSession| async move {
                    session.set_custom("ticket", json!(1)).await.to_string()
                }),
            )
            .route(
                "/other",
                get(|session: AuthSession| async move {
                    session.must_persist().await;
                    let half = json!("o".repeat(120));
                    session.set_custom("other", half).await.to_string()
                }),
            )
            .route(
                "/read",
                get(|session: AuthSession| async move { session.data().await.custom.to_string() }),
            ),
        sessions(store),
    )
}

/// How the losing request goes on after the other one wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Then {
    Nothing,
    /// Takes the one-shot value, which writes the session at once.
    Takes,
    /// Rotates the session's id.
    Rotates,
}

/// The status of a request that sets `len` bytes, lets the other request
/// write the same session and goes on as `then` says, and the bag stored
/// afterwards.
async fn raced(len: usize, then: Then, required: bool) -> (StatusCode, Value) {
    let store = MemorySessionStore::new();
    let other = other(&store);
    let racing = {
        let other = other.clone();
        serve_session_only(
            Router::new().route(
                "/mine",
                get(move |session: AuthSession, headers: HeaderMap| async move {
                    if required {
                        session.must_persist().await;
                    }
                    assert!(session.set_custom("mine", json!("m".repeat(len))).await);
                    let cookie = headers[header::COOKIE].to_str().expect("text");
                    let (status, _, told) = ask(&other, "/other", Some(cookie)).await;
                    assert_eq!((status, told.as_str()), (StatusCode::OK, "true"));
                    match then {
                        Then::Nothing => {}
                        Then::Takes => {
                            assert_eq!(session.take_custom("ticket").await, Some(json!(1)));
                        }
                        Then::Rotates => session.regenerate().await,
                    }
                    String::new()
                }),
            ),
            sessions(&store),
        )
    };
    let (_, begun, _) = ask(&other, "/begin", None).await;
    let (status, rotated, _) = ask(&racing, "/mine", Some(&begun)).await;
    let current = match then {
        Then::Rotates => rotated,
        _ => begun,
    };
    let (_, _, bag) = ask(&other, "/read", Some(&current)).await;
    (status, serde_json::from_str(&bag).expect("the bag"))
}

/// What fits together is merged, and the response stands.
#[tokio::test]
async fn both_halves_are_stored_when_they_fit() {
    for then in [Then::Nothing, Then::Takes, Then::Rotates] {
        let (status, bag) = raced(10, then, true).await;
        assert_eq!(status, StatusCode::OK, "{then:?}");
        assert_eq!(bag["mine"], "m".repeat(10), "{then:?}");
        assert_eq!(bag["other"], "o".repeat(120), "{then:?}");
        assert_eq!(bag.get("ticket").is_none(), then == Then::Takes, "{then:?}");
    }
}

/// What does not fit together leaves the half that was stored first: that
/// request answered its client already. The other one answers 500 when it
/// required its session to be stored.
#[tokio::test]
async fn the_half_stored_first_is_kept_when_they_do_not_fit() {
    for then in [Then::Nothing, Then::Takes, Then::Rotates] {
        for required in [true, false] {
            let (status, bag) = raced(100, then, required).await;
            let of = format!("{then:?}, required {required}");
            assert_eq!(
                status == StatusCode::INTERNAL_SERVER_ERROR,
                required,
                "{of}"
            );
            assert_eq!(bag["other"], "o".repeat(120), "{of}");
            assert_eq!(bag.get("mine"), None, "{of}");
            assert_eq!(bag.get("ticket").is_none(), then == Then::Takes, "{of}");
        }
    }
}
