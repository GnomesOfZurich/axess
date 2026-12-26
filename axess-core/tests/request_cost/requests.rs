//! The requests of an application behind the session layer.

use std::sync::Arc;

use axess_core::middleware::csrf::DEFAULT_CSRF_HEADER;
use axess_core::session::crypto::SessionCrypto;
use axess_core::session::store::{MemorySessionStore, SessionStore};
use axess_core::testing::{test_key, valkey_sweep::KeySweep};
use axess_core::{SqliteSessionStore, ValkeySessionStore};
use axum::Router;
use fred::prelude::{Client as Valkey, ClientLike, Config};
use sqlx::sqlite::SqlitePoolOptions;

use crate::client::{Client, ORIGIN, SENT, text};
use crate::count::{Cost, Counted};
use crate::world::World;

pub fn memory(world: &World) -> MemorySessionStore {
    MemorySessionStore::new().with_clock(Arc::new(world.clock.clone()))
}

/// A sealed SQLite store of its own database, in memory.
pub fn sqlite(world: &World) -> SqliteSessionStore {
    world.runtime.block_on(async {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .expect("a database");
        let clock = Arc::new(world.clock.clone());
        let crypto = SessionCrypto::new(test_key(44)).with_clock(clock.clone());
        let store = SqliteSessionStore::new(pool, crypto).with_clock(clock);
        store.init_schema().await.expect("a schema");
        store
    })
}

#[test]
fn an_anonymous_request() {
    let world = World::new();
    let (store, calls) = Counted::new(memory(&world));
    let app = world.session_only(store, Router::new());
    let cost = Client::default().cost(&world.runtime, &app, "GET", "/", &[]);
    assert_eq!(calls.take(), (0, 0), "no session, no store");
    assert_eq!(world.registry.take(), (0, 0));
    cost.at_most("an anonymous request", 29, 12_300);
}

/// A request that changes its session: one read of the store and one write.
#[test]
fn a_request_that_writes_its_session() {
    let world = World::new();
    let (store, calls) = Counted::new(memory(&world));
    let app = world.session_only(store, Router::new());
    let client = world.signed_in(&app);
    calls.take();
    let cost = client.cost(&world.runtime, &app, "POST", "/visit", &[]);
    assert_eq!(calls.take(), (SENT, SENT));
    cost.at_most("a request that writes its session", 74, 21_000);
}

/// The cost of a signed-in request served from `store`: one read of the
/// store, one of the registry, no write.
fn signed_in_over<S: SessionStore>(world: &World, store: S) -> Cost {
    let (store, calls) = Counted::new(store);
    let app = world.session_only(store, Router::new());
    let client = world.signed_in(&app);
    calls.take();
    world.registry.take();
    let cost = client.cost(&world.runtime, &app, "GET", "/who", &[]);
    let (reads, writes) = calls.take();
    assert_eq!((reads, writes), (SENT, 0));
    assert_eq!(world.registry.take(), (reads, 0));
    cost
}

#[test]
fn a_signed_in_request_from_memory() {
    let world = World::new();
    let store = memory(&world);
    signed_in_over(&world, store).at_most("a signed-in request, memory store", 37, 14_100);
}

#[test]
fn a_signed_in_request_from_sqlite() {
    let world = World::new();
    let store = sqlite(&world);
    signed_in_over(&world, store).at_most("a signed-in request, sealed SQLite store", 65, 26_000);
}

#[test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
fn a_signed_in_request_from_valkey() {
    let world = World::new();
    let url = std::env::var("VALKEY_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".into());
    let sweep = world
        .runtime
        .block_on(async { KeySweep::node(&url, "request_cost") });
    let store = world.runtime.block_on(async {
        let config = Config::from_url(&url).expect("a Valkey URL");
        let client = Valkey::new(config, None, None, None);
        client.init().await.expect("a connection");
        ValkeySessionStore::encrypted(client, test_key(45)).with_prefix(sweep.prefix())
    });
    signed_in_over(&world, store).at_most("a signed-in request, sealed Valkey store", 59, 35_900);
}

/// A gate that asks for a live session confirms it with the registry again:
/// the session may have been revoked since the layer asked.
#[test]
fn a_request_behind_a_live_gate() {
    let world = World::new();
    let (store, calls) = Counted::new(memory(&world));
    let app = world.session_only(store, Router::new());
    let client = world.signed_in(&app);
    calls.take();
    world.registry.take();
    let cost = client.cost(&world.runtime, &app, "GET", "/live", &[]);
    let (reads, writes) = calls.take();
    assert_eq!(writes, 0);
    assert_eq!(world.registry.take(), (2 * reads, 0));
    cost.at_most("a signed-in request behind a live gate", 46, 16_600);
}

/// The password hash runs on the pool's own thread, whose allocations are
/// not counted.
///
/// Ten of the blocks keep a login from being undone by another request, or
/// from undoing one. Two are the note of the registry entry, made before the
/// registry is asked, by which the finish removes an entry no stored session
/// stands for, and the list of the request's entries, by which those of a
/// person signed in before are ended. Eight are the second read of the login's
/// stamp: once before the password is judged, and again when the login is
/// claimed for this request. The registry is written twice and read never:
/// the login is registered pending before its session is stored, and stands
/// once it is, which is the confirmation an earlier release read for. Two
/// blocks are the rotation's own: its state, boxed so that a request that
/// rotates nothing carries no room for it, and the list of the entries that
/// stand once the row is stored.
#[test]
fn a_login_without_its_password_hash() {
    let world = World::new();
    let (store, calls) = Counted::new(memory(&world));
    let app = world.session_only(store, Router::new());
    let cost = Client::default().cost(&world.runtime, &app, "POST", "/login", &[]);
    assert_eq!(calls.take(), (0, SENT), "one write stores the session");
    assert_eq!(
        world.registry.take(),
        (0, 2 * SENT),
        "one write registers the login pending, one has it stand once its session is stored"
    );
    cost.at_most("a login", 190, 32_700);
}

#[test]
fn a_websocket_upgrade() {
    let world = World::new();
    let (store, calls) = Counted::new(memory(&world));
    let app = world.session_only(store, Router::new());
    let client = world.signed_in(&app);
    calls.take();
    let upgrade = [
        ("upgrade", "websocket"),
        ("connection", "Upgrade"),
        ("origin", ORIGIN),
    ];
    let cost = client.cost(&world.runtime, &app, "GET", "/who", &upgrade);
    assert_eq!(calls.take().1, 0);
    cost.at_most("a signed-in WebSocket upgrade", 47, 14_200);
}

/// A client signed in behind the CSRF check, and its token.
fn with_token(world: &World) -> (Router, Client, String) {
    let app = world.guarded(memory(world));
    let mut client = Client::default();
    let form = client.request("GET", "/form", &[]);
    let answer = client.send(&world.runtime, &app, form);
    let token = text(&world.runtime, answer);
    let login = client.request("POST", "/login", &[(DEFAULT_CSRF_HEADER, &token)]);
    client.send(&world.runtime, &app, login);
    let form = client.request("GET", "/form", &[]);
    let answer = client.send(&world.runtime, &app, form);
    let token = text(&world.runtime, answer);
    (app, client, token)
}

#[test]
fn a_state_changing_request_with_its_csrf_token() {
    let world = World::new();
    let (app, client, token) = with_token(&world);
    let presented = [(DEFAULT_CSRF_HEADER, token.as_str()), ("origin", ORIGIN)];
    client
        .cost(&world.runtime, &app, "POST", "/act", &presented)
        .at_most("a signed-in POST with its CSRF token", 50, 16_800);
}

#[test]
fn a_safe_request_under_the_csrf_check() {
    let world = World::new();
    let (app, client, token) = with_token(&world);
    assert!(!token.is_empty());
    client.cost(&world.runtime, &app, "GET", "/", &[]).at_most(
        "a signed-in GET under the CSRF check",
        48,
        16_700,
    );
}

#[test]
fn an_anonymous_request_under_the_csrf_check() {
    let world = World::new();
    let app = world.guarded(memory(&world));
    Client::default()
        .cost(&world.runtime, &app, "GET", "/", &[])
        .at_most("an anonymous GET under the CSRF check", 42, 16_000);
}
