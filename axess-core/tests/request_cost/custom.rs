//! A signed-in request whose session holds custom data: 1, 16 and 64 KB of
//! small entries, as a form or a cart leaves them.
//!
//! A request that only reads copies nothing of the session: what grows with
//! the data is the row's own way out of the store. A request that writes
//! holds the data it changes beside the row it loaded.

use axess_core::AuthSession;
use axess_core::session::store::SessionStore;
use axum::Router;
use axum::routing::post;
use serde_json::{Map, Value};

use crate::client::SENT;
use crate::count::{Cost, Counted};
use crate::requests::{memory, sqlite};
use crate::world::World;

/// About `kb` KB of JSON, in entries of 64 bytes; two entries' room is left
/// for what stands around them, as the cap is on the whole.
fn entries(kb: usize) -> Value {
    let entry = |n: usize| (format!("k{n:05}"), Value::from("v".repeat(52)));
    Value::Object((0..kb * 1024 / 64 - 2).map(entry).collect::<Map<_, _>>())
}

/// The cost of `method path` over `store`, in a session that holds `kb` KB
/// of custom data and writes itself `writes` times a request.
fn holding<S: SessionStore>(
    world: &World,
    store: S,
    kb: usize,
    (method, path): (&str, &str),
    writes: usize,
) -> Cost {
    let (store, calls) = Counted::new(store);
    let kept = entries(kb);
    let len = kept.as_object().map_or(0, Map::len);
    let keep = move |session: AuthSession| async move {
        assert!(session.set_custom("kept", kept).await, "within the cap");
        "kept"
    };
    let count = move |session: AuthSession| async move {
        let kept = session.get_custom("kept").await;
        let held = kept.as_ref().and_then(Value::as_object).map_or(0, Map::len);
        assert_eq!(held, len, "the store kept the whole of it");
        "whole"
    };
    let routes = Router::new()
        .route("/keep", post(keep))
        .route("/count", post(count));
    let app = world.session_only(store, routes);
    let mut client = world.signed_in(&app);
    for path in ["/keep", "/count"] {
        let request = client.request("POST", path, &[]);
        client.send(&world.runtime, &app, request);
    }
    calls.take();
    let cost = client.cost(&world.runtime, &app, method, path, &[]);
    assert_eq!(calls.take(), (SENT, writes * SENT));
    cost
}

const READ: (&str, &str) = ("GET", "/who");
const WRITE: (&str, &str) = ("POST", "/visit");

#[test]
fn a_read_with_64_kb_from_memory() {
    let world = World::new();
    let store = memory(&world);
    holding(&world, store, 64, READ, 0).at_most("a read with 64 KB, memory", 2_085, 304_900);
}

#[test]
fn a_read_with_1_kb_from_sqlite() {
    let world = World::new();
    let store = sqlite(&world);
    holding(&world, store, 1, READ, 0).at_most("a read with 1 KB, SQLite", 102, 32_300);
}

#[test]
fn a_read_with_16_kb_from_sqlite() {
    let world = World::new();
    let store = sqlite(&world);
    holding(&world, store, 16, READ, 0).at_most("a read with 16 KB, SQLite", 592, 189_100);
}

#[test]
fn a_read_with_64_kb_from_sqlite() {
    let world = World::new();
    let store = sqlite(&world);
    holding(&world, store, 64, READ, 0).at_most("a read with 64 KB, SQLite", 2_132, 679_100);
}

#[test]
fn a_write_with_1_kb_to_sqlite() {
    let world = World::new();
    let store = sqlite(&world);
    holding(&world, store, 1, WRITE, 1).at_most("a write with 1 KB, SQLite", 307, 76_000);
}

#[test]
fn a_write_with_16_kb_to_sqlite() {
    let world = World::new();
    let store = sqlite(&world);
    holding(&world, store, 16, WRITE, 1).at_most("a write with 16 KB, SQLite", 2_250, 641_300);
}

#[test]
fn a_write_with_64_kb_to_sqlite() {
    let world = World::new();
    let store = sqlite(&world);
    holding(&world, store, 64, WRITE, 1).at_most("a write with 64 KB, SQLite", 8_404, 2_423_000);
}
