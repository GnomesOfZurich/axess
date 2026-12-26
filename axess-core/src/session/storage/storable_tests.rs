//! What `set_custom` and `mutate_custom` accept is stored: one contract,
//! asked of every store through the session layer, at the custom-data cap
//! and one byte to either side of it.

use crate::MemorySessionStore;
use crate::session::data::SessionData;
use crate::session::id::SessionKey;
use crate::session::store::SessionStore;
use crate::session::{AuthSession, Sessions, SigningKey, UnrecordedSessionEnds};
use crate::testing::fixtures::serve_session_only;
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum::routing::get;
use serde_json::{Map, Value, json};
use tower::ServiceExt as _;

/// The custom-data cap the contract is asked at: the default.
const CAP: usize = 64 * 1024;

/// A key every bag begins with, stored by an earlier request, so a refused
/// edit can be seen to leave the session as it was.
const KEPT: &str = "kept";

/// How the bytes of a bag are spent.
#[derive(Debug, Clone, Copy)]
enum Shape {
    /// One string.
    LongString,
    /// Entries of a short key and a small number.
    SmallEntries,
    /// One list of fractions: three characters of JSON each, nine bytes
    /// stored, the densest a value gets.
    Fractions,
}

/// Which call the bag is handed to.
#[derive(Debug, Clone, Copy)]
enum Call {
    Set,
    Mutate,
}

/// The entries that make a bag of exactly `size` bytes of JSON beside
/// [`KEPT`], in `shape`.
fn entries(shape: Shape, size: usize) -> Map<String, Value> {
    let mut entries = Map::new();
    match shape {
        Shape::LongString => {}
        Shape::SmallEntries => {
            for n in 0..(size - 2_000) / 13 {
                entries.insert(format!("k{n:05}"), json!(n % 10));
            }
        }
        Shape::Fractions => {
            let list: Vec<Value> = std::iter::repeat_n(json!(1.5), (size - 2_000) / 4).collect();
            entries.insert("list".to_owned(), Value::Array(list));
        }
    }
    entries.insert("pad".to_owned(), json!(""));
    let short = size - whole(&entries).to_string().len();
    entries.insert("pad".to_owned(), json!("x".repeat(short)));
    assert_eq!(whole(&entries).to_string().len(), size, "{shape:?}");
    entries
}

/// The bag the session holds once `entries` are in it.
fn whole(entries: &Map<String, Value>) -> Value {
    let mut bag = entries.clone();
    bag.insert(KEPT.to_owned(), json!(1));
    Value::Object(bag)
}

/// Hand `entries` to the session and answer whether every one was accepted.
async fn put(session: &AuthSession, call: Call, mut entries: Map<String, Value>) -> bool {
    match call {
        // The last key is the one that brings the bag to its size.
        Call::Set => {
            let last = entries.remove("pad").expect("every bag is padded");
            let rest = session.mutate_custom(|bag| bag.extend(entries)).await;
            rest.is_some() && session.set_custom("pad", last).await
        }
        Call::Mutate => session
            .mutate_custom(|bag| bag.extend(entries))
            .await
            .is_some(),
    }
}

fn sessions<S: SessionStore>(store: S) -> Sessions<S> {
    Sessions::without_registry_insecure(
        store,
        SigningKey::try_from(crate::testing::test_key(13)).expect("a test key"),
        UnrecordedSessionEnds::insecure(),
    )
}

/// The bag stored after a request put a bag of `size` bytes on a session
/// that holds [`KEPT`], and whether that request was told yes. Every
/// response is a 200.
async fn stored_after<S: SessionStore>(
    store: S,
    (shape, call, size): (Shape, Call, usize),
) -> (bool, Value) {
    let app = serve_session_only(
        Router::new()
            .route(
                "/begin",
                get(|session: AuthSession| async move {
                    session.set_custom(KEPT, json!(1)).await.to_string()
                }),
            )
            .route(
                "/put",
                get(move |session: AuthSession| async move {
                    put(&session, call, entries(shape, size)).await.to_string()
                }),
            )
            .route(
                "/read",
                get(|session: AuthSession| async move {
                    let held = session.mutate_custom(|held| held.clone()).await;
                    Value::Object(held.unwrap_or_default()).to_string()
                }),
            ),
        sessions(store),
    );
    let ask = |path: &'static str, cookie: Option<String>| {
        let app = app.clone();
        async move {
            let mut request = Request::get(path);
            if let Some(cookie) = cookie {
                request = request.header(header::COOKIE, cookie);
            }
            let response = app
                .oneshot(request.body(Body::empty()).expect("a request"))
                .await
                .expect("an answer");
            assert_eq!(response.status(), StatusCode::OK, "{path}");
            let set = response
                .headers()
                .get(header::SET_COOKIE)
                .and_then(|set| set.to_str().ok())
                .and_then(|set| set.split(';').next())
                .map(str::to_owned);
            let body = axum::body::to_bytes(response.into_body(), 4 * CAP)
                .await
                .expect("a body");
            (set, String::from_utf8(body.to_vec()).expect("text"))
        }
    };
    let (cookie, begun) = ask("/begin", None).await;
    assert_eq!(begun, "true");
    let (_, told) = ask("/put", cookie.clone()).await;
    let (_, read) = ask("/read", cookie).await;
    (
        told == "true",
        serde_json::from_str(&read).expect("the bag as JSON"),
    )
}

/// The largest row a store says it takes is stored and read back, and a row
/// one byte longer is refused with both sizes: what a store answers for
/// [`SessionStore::max_row_bytes`] is what its column holds.
async fn assert_largest_row_is_stored<S: SessionStore>(store: &S, max: usize) {
    let key = SessionKey::from_bytes([0x5a; 32]);
    let ttl = std::time::Duration::from_secs(60);
    let holding = |bytes: usize| SessionData {
        custom: json!({"k": "x".repeat(bytes)}),
        ..SessionData::default()
    };
    // What the store adds to the string is what a refusal says it wrote.
    let refused = store.save(&key, &holding(max), ttl).await;
    let (size, _) = super::row_too_large(&refused.expect_err("past the largest row"))
        .expect("the refusal names the sizes");
    let beside = size - max;

    let largest = holding(max - beside);
    store.save(&key, &largest, ttl).await.expect("the largest");
    let read = store.load(&key).await.expect("a read").expect("stored");
    assert_eq!(read.custom, largest.custom);

    let past = store.save(&key, &holding(max - beside + 1), ttl).await;
    let past = super::row_too_large(&past.expect_err("a byte past the largest row"));
    assert_eq!(past, Some((max + 1, max)));
    store.delete(&key).await.expect("the row is removed");
}

/// The contract, of a store whose largest row is `largest` bytes, or that
/// has none. The store states that row, for `sessions(..)` to hold the
/// custom-data cap to. At the cap and one byte under it the request is told
/// yes and the next one reads the bag; one byte over it the request is told
/// no and the next one reads the session as it was.
pub(crate) async fn assert_accepted_is_stored<S: SessionStore>(store: S, largest: Option<usize>) {
    assert_eq!(store.max_row_bytes(), largest, "the row the store states");
    if let Some(max) = largest {
        assert_largest_row_is_stored(&store, max).await;
    }
    for shape in [Shape::LongString, Shape::SmallEntries, Shape::Fractions] {
        for call in [Call::Set, Call::Mutate] {
            for size in [CAP - 1, CAP, CAP + 1] {
                let (told, read) = stored_after(store.clone(), (shape, call, size)).await;
                assert_eq!(told, size <= CAP, "{shape:?} {call:?} {size}: the answer");
                let whole_bag = read == whole(&entries(shape, size));
                assert_eq!(whole_bag, told, "{shape:?} {call:?} {size}: told {told}");
                assert_eq!(read[KEPT], 1, "{shape:?} {call:?} {size}: what was held");
            }
        }
    }
}

#[tokio::test]
async fn the_memory_store_holds_what_a_session_accepts() {
    assert_accepted_is_stored(MemorySessionStore::new(), None).await;
}
