# Backends: SQLite, Postgres, MySQL, Valkey

Axess ships four session store backends; pick the one for the database you
run, and your code stays the same. This chapter covers the store and registry
contracts, a capability matrix, and each backend's configuration and
operational notes.

The feature flags are `sqlite`, `postgres`, `mysql` and `valkey`, all off by
default. `sqlite-unbundled` is `sqlite` linked to the system's SQLite (see
[SQLite](#sqlite)).

## The `SessionStore` contract

A backend implements `SessionStore`: a key-value store with TTL, plus a few
session verbs.

```rust
# use axess::authn::UserId;
# use axess::{ConditionalUpdate, SessionData, SessionKey, session::CycleOutcome};
# use std::{future::Future, time::Duration};
pub trait SessionStore: Send + Sync + Clone + 'static {
    type Error: std::error::Error + Send + Sync + 'static;

    /// The most bytes a sealed row may take; the default, `None`, states no
    /// limit. A store that refuses large rows overrides it.
    fn max_row_bytes(&self) -> Option<usize> {
        None
    }

    fn load(
        &self,
        key: &SessionKey,
    ) -> impl Future<Output = Result<Option<SessionData>, Self::Error>> + Send;

    /// Whether `error`, answered by `load`, is of the one row, which does not
    /// open or decode: its user signs in again. For any other error the store
    /// did not answer, and a gate answers 503. A wrapper asks the store it
    /// wraps.
    fn is_unreadable_row(error: &Self::Error) -> bool;

    fn save(
        &self,
        key: &SessionKey,
        data: &SessionData,
        ttl: Duration,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    fn delete(
        &self,
        key: &SessionKey,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Replace a session that is still stored; `Ok(false)` when it is gone.
    fn update(
        &self,
        key: &SessionKey,
        data: &SessionData,
        ttl: Duration,
    ) -> impl Future<Output = Result<bool, Self::Error>> + Send;

    /// Replace a stored session only while it still carries
    /// `expected_revision`: `Conflict` when another write landed first,
    /// `Gone` when the row no longer exists. One atomic step.
    fn update_if_revision(
        &self,
        key: &SessionKey,
        expected_revision: u64,
        data: &SessionData,
        ttl: Duration,
    ) -> impl Future<Output = Result<ConditionalUpdate, Self::Error>> + Send;

    /// Atomically delete the old row and store the data under the new key.
    /// With `require_old`, a missing old row returns
    /// `CycleOutcome::SessionGone` and writes nothing.
    fn cycle(
        &self,
        old: &SessionKey,
        new: &SessionKey,
        data: &SessionData,
        ttl: Duration,
        require_old: bool,
    ) -> impl Future<Output = Result<CycleOutcome, Self::Error>> + Send;

    /// `cycle`, but only while the old row still holds `expected_revision`;
    /// a write that landed since the caller read it answers
    /// `CycleOutcome::Conflict` and writes nothing. The default reads the row
    /// and then calls `cycle`, which leaves a window open; override it where
    /// the backend can make the comparison part of its own delete.
    fn cycle_if_revision(
        &self,
        old: &SessionKey,
        new: &SessionKey,
        data: &SessionData,
        ttl: Duration,
        require_old: bool,
        expected_revision: u64,
    ) -> impl Future<Output = Result<CycleOutcome, Self::Error>> + Send;

    fn prune_expired(&self) -> impl Future<Output = Result<u64, Self::Error>> + Send;

    /// Required, with no default. A backend that cannot list (its rows are
    /// sealed blobs with the user inside) answers an error, as the SQL and
    /// Valkey stores do; only the memory store lists.
    fn find_sessions_for_user(
        &self,
        user_id: &UserId,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<(SessionKey, SessionData)>, Self::Error>> + Send;
}
# axess_check_book::same_session_store!(SessionStore);
```

### How large a row may be

The SQL and Valkey stores take rows of 256 KiB unless `with_max_payload` sets
another limit, and refuse larger ones with `PayloadTooLarge`. The session
layer reads that limit through `max_row_bytes`:

- `.sessions(..)` refuses a `max_custom_bytes` that does not fit in the row
  beside the most the library itself puts there (9,682 bytes), with
  `StackError::SessionSettings` naming every number.
- `set_custom` and `mutate_custom` refuse an edit the row could not hold, so
  one they accept is one the store takes. A `max_custom_bytes` of zero leaves
  the row as the only limit.
- An LDAP bind whose groups do not fit fails the login.

A row the store refuses all the same is a fault, not an outage: the
application's own names (of an authentication method, a federated provider)
are longer than the 256 bytes the count allows, a session holds more than
sixteen distinct factors, or the row was stored under a higher
`with_max_payload` than the present one. The layer logs it at error with both
sizes and counts it in `SessionMetrics::session_row_too_large`. A rotation it
refuses ends the session.

A store of your own that refuses large rows overrides `max_row_bytes`, and
one wrapped around another hands on the inner store's answer. The layer
measures a row as the shipped stores write it, in MessagePack; a build with
none of them takes two and a half times the JSON length instead.

### Keys, cloning, errors and expiry

A session is named by its `SessionKey`, never by the `SessionId` its cookie
carries. The key is SHA-256 of a fixed tag and the id: 64 lowercase hex
characters as text (`key.to_string()`), 32 bytes as `key.as_bytes()`. The
layer computes it from the cookie, and no trait method receives the id, so a
read of the session table or a backup names sessions and opens none. A store
of your own keeps the text form where it kept the id; a text column must hold
64 characters.

`Clone` is a supertrait: the layer clones the store per request, so put a
connection pool or an `Arc` behind the struct, never the data.

The error is your own `Self::Error`.

There is no row type. `load` and `save` take `SessionData`, and the TTL is a
`save` argument, because each backend enforces expiry its own way: a column
plus `prune_expired` in SQL, a key TTL in Valkey.

### Which verb the layer calls

- `load` reads a session by its key.
- `save` writes a session not stored yet (a fresh guest's first write).
- `update_if_revision` writes every change to a stored session, so two
  requests that loaded the same revision cannot both write; the layer merges
  and retries when it loses.
- A rotation of the id (at every state transition, logout included, and each
  `AuthSession::regenerate`) uses `cycle_if_revision` for a session the
  request loaded: it removes the old row only while it holds the revision
  the request read, then writes the new one. A session never stored (a fresh
  guest's) rotates through `cycle`, which the shipped stores also use for a
  rotation whose TTL is zero.
- Logout does not call `delete`: `AuthSession::clear` resets the session and
  rotates its id, so the old row goes with the rotation. A session the layer
  ends itself (past an age cap, gone from the registry) gets an
  `update_if_revision` that stamps the layer's claim (`SessionData::ending`),
  then, once the audit row is written, `delete`.
- `prune_expired` removes rows past their expiry.

### What `cycle` must guarantee

`cycle` is the session-fixation defence. It writes as well as moves: the data
and TTL come with it, so the rotation is one operation, not a delete and a
save. The caller supplies the new key: a login registers the key the response
will carry before the layer persists the rotation, and the layer moves the
registry entry after it.

The removal of the old row decides the rotation: with `require_old` set, a
removal that removed nothing answers `SessionGone` and writes nothing. Of two
racing rotations exactly one wins, and the user never holds both rows. A
backend that can remove and write in one step does (one transaction in SQL,
one script in Valkey), and so does `cycle_if_revision`, which rotates every
session the request loaded. One that cannot removes the old row first, so a failure
between the two leaves neither row: the user is signed out, which fails
closed.

### Ending sessions is the registry's job

`SessionRegistry::invalidate_user` ends every session of a user, not
`find_sessions_for_user`: the SQL and Valkey stores answer that method with an
error, because their rows are sealed blobs with the user inside.

`SessionRegistry::invalidate_other_sessions` ends every session but one (the
cut-off after a credential change) in one step: one lock over the user's set
in the memory registry, one script over the user's keys (which share a slot)
in Valkey, and a transaction or script in a registry of your own. A listing
followed by one removal per session would let a session that registers in
between survive.

## The `SessionRegistry` contract

A registry implements every method of `SessionRegistry`; only
`watch_revocation` has a default. Besides registering, checking, listing and
ending sessions, two methods carry a rotation:

- `SessionRegistry::move_session` moves a session to a new key in one step,
  under the lock or script that guards the user's entries. When the old key
  is live, the new key takes its place with the old key's registration time
  (so the session limit's eviction order does not change), the
  old key goes, and the registry records that the old key's session is now
  under the new one (`MoveOutcome::Moved`). When the old key is not live
  (never registered, revoked, lapsed), nothing changes (`MoveOutcome::OldGone`):
  moving never revives a revoked session. The same move asked for again, by a
  caller whose first answer was lost, changes nothing either, and may answer
  `MoveOutcome::Moved` while the new key is live, as both registries here do. Registering the new key and then
  removing the old is not enough: between the two the registry holds both,
  and a cut-off or revocation there misses one.
- `SessionRegistry::current_key` answers the key a session is under now for a
  key it held before, or `None`, by reading the records. A move re-points
  every record that led to the moved key, so resolving a former key is one
  hop. A record never makes a key valid: `is_valid` reads only the entries.

An entry must outlive the session's row, or the layer ends a session that is
still stored. `is_valid` moves an entry's stamp only once an eighth of the
registry's `ttl` has gone, so an entry is kept for nine eighths of it after
its stamp: at least one `ttl` after the last use. `active_sessions` lists
the entries whose stamp is a `ttl` or more old first, then the others oldest
registration first, and the session limit ends from the front. Give the registry a `ttl` no shorter
than the sessions' lifetime.

`SessionRegistry::invalidate_user` records when it ended the user's
sessions, on the registry's clock, for the registry's entry lifetime.
`SessionRegistry::register` takes an `Admission`: when the checks that
admitted the session ran (account status, credentials, refresh token), as an
age on the caller's clock. It refuses a session admitted at or before the last
ending (`RegisterOutcome::EndedSince`, nothing registered), and `is_valid`
holds no such entry either. A sign-in or refresh that passed its checks before
an ending and registers after it is therefore refused. The check and the write
are one step, as the ending is.

`SessionRegistry::invalidate_other_sessions` records its time the same way,
one tick of the registry's clock back, so a sign-in at that very instant
counts as later, and admits the session it kept again at the time it ran. A
session admitted before the cut-off is refused after it.

Two methods follow the records:

- `SessionRegistry::invalidate_session` ends the session the key names, or the
  one a move took it to, and removes the records that led to it. An ending by
  a key held before a rotation (the session limit evicting from a list read a
  moment earlier, a provider's logout by the key it knows) still ends the
  session.
- `SessionRegistry::invalidate_other_sessions` answers a `CutOff`. When the key
  to keep is live, every other session ends (`CutOff::KeptOne`). When it was
  moved before the step ran, another request with the same cookie rotated the
  session, and a second tab cannot be told from a copied cookie: every session
  ends, that one included (`CutOff::KeptNone`), and the person signs in again.
  Otherwise nothing ends (`CutOff::NotHeld`).

These endings answer `Ok` once the step is made. A registry that notifies
watchers afterwards (the Valkey registry publishes) and fails logs it, and
`invalidate_other_sessions` reports it in the answer's `missed` as well; the
service still deletes the rows, writes the success row and logs the missed
notice at `warn`.

Records live as long as the entry they lead to, within
`MAX_MOVE_RECORDS_PER_USER` (1024) per user, which bounds the work of every
registry step. At the bound, a move drops the oldest record that is not the
first former key of its session. The first one is kept: it is the key the
session was registered under, which the sid store and a provider's logout know
it by. So no session is ended for rotating often. `MoveOutcome::Full` comes
only when the user holds that many live sessions that each moved; the move
then changes nothing.

`testing::registry_contract::assert_registry_contract` checks a registry of
your own against all of this; run it against a fresh registry.

**The registry decides who is still signed in, not the store.**
`MemorySessionRegistry` lives in one process. Beside a SQL session store that
has two effects:

- a restart signs everyone out. The rows are still there, but the new
  registry holds none of their keys, so each session reads as revoked at its
  next request;
- each instance knows only the sessions it registered. A session begun on one
  is refused by another, and signing out everywhere reaches one instance.

It suits a test, a demonstration and a single instance whose users may be asked
to sign in again. Otherwise use the Valkey registry, with any session store, or
implement the trait over your database.

## Capability matrix

| Capability | Memory | SQLite | Postgres | MySQL | Valkey |
|---|---|---|---|---|---|
| Required feature | `memory` | `sqlite` or `sqlite-unbundled` | `postgres` | `mysql` | `valkey` |
| Encryption at rest | none | on, opt-out (AES-GCM) | on, opt-out (AES-GCM) | on, opt-out (AES-GCM) | on, opt-out (AES-GCM) |
| Cluster-safe | no | with care | yes | yes | yes |
| Native TTL | n/a | manual sweep | manual sweep | manual sweep | yes |
| Session registry | yes | your own | your own | your own | yes |
| Schema | n/a | `init_schema` | `init_schema` | `init_schema` | none needed |

- **Encryption at rest** is the AES-256-GCM envelope of the lifecycle chapter.
  Each store's `new` takes the key (the SQL stores as a `SessionCrypto`); only
  `plaintext_insecure` builds a store without it, for a deployment whose
  database is itself encrypted or whose threat model does not need it. Keep
  encryption on in production.
- **Cluster-safe** says whether several application instances can share the
  backend. SQLite is single-writer: one instance is fine; several would share
  the file over a network filesystem, which is risky.
- **Native TTL**: the SQL stores need a cleanup task
  (`spawn_cleanup_task(interval)`, called once at start); Valkey expires keys
  itself.

## The backends

### SQLite

SQLite suits development, tests, single-instance production and embedded
applications with the database on the same machine.

Configuration:

```rust
use axess::backends::sqlite::SessionStore;
use axess::session::SessionCrypto;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let scratch = tempfile::tempdir()?;
# std::env::set_current_dir(&scratch)?;
# let envelope_key = axess::testing::test_key(1);
let options = SqliteConnectOptions::new()
    .filename("axess.db")
    .create_if_missing(true)
    .journal_mode(SqliteJournalMode::Wal);
let pool = SqlitePoolOptions::new()
    .max_connections(5)
    .connect_with(options)
    .await?;

let crypto = SessionCrypto::new(envelope_key);
let store = SessionStore::new(pool.clone(), crypto);
store.init_schema().await?;
# let journal: String = sqlx::query_scalar("PRAGMA journal_mode").fetch_one(&pool).await?;
# assert_eq!(journal, "wal");
# Ok(())
# }
```

`SessionStore::plaintext_insecure(pool)` builds a store without encryption.

`init_schema` creates the `sessions` table and its expiry index, each only if
it is missing. `store.spawn_cleanup_task(interval)` runs
`cleanup_expired` on an interval, typically hourly; the
[`examples/sqlite/`](https://github.com/GnomesOfZurich/axess/tree/main/examples/sqlite)
application writes the loop out in `main.rs`.

- **Concurrency.** SQLite locks on writes. Use WAL mode for concurrent reads
  beside writes whenever more than one request runs at a time. sqlx takes it
  from `journal_mode`, as above, and refuses it in the connection string.
- **Migrations.** Axess ships none. `init_schema` leaves an existing table as
  it is, so a table created before the binary `data_bin` column needs the
  `ALTER TABLE` the store's module docs name, run once before the new code
  serves a request (in your own `sqlx::migrate!` directory, for example).
- **Backups.** `sqlite3 .backup` works on a live database. With the envelope
  configured, a backup is as protected as the live data.
- **Bundled SQLite.** The `sqlite` feature compiles the SQLite source that
  `libsqlite3-sys` bundles, so the SQLite is that of the `libsqlite3-sys`
  release in your lockfile. axess is tested with `libsqlite3-sys` 0.40.0
  (SQLite 3.54.1). sqlx 0.9.1 accepts 0.30.1 to 0.40, and releases before
  0.39.0 bundle a SQLite that RUSTSEC-2026-0459 affects: run
  `cargo update -p libsqlite3-sys` after upgrading.
- **System SQLite.** `sqlite-unbundled` enables the same stores and links the
  system's SQLite, so it is patched with the system. Enable it instead of
  `sqlite`; with both on, the bundled source is compiled. The build needs the
  system SQLite's header beside its library (`libsqlite3-dev` on Debian and
  Ubuntu, or `SQLITE3_INCLUDE_DIR` and `SQLITE3_LIB_DIR`) and libclang
  (`libclang-dev`) for the bindings; `--all-features` turns the feature on and
  needs libclang too. `libsqlite3-sys` 0.40 asks pkg-config for SQLite 3.45.3
  or later; otherwise it links `sqlite3` from the default search paths, so
  name a library elsewhere in `SQLITE3_LIB_DIR` and `SQLITE3_INCLUDE_DIR`. The
  feature enables only sqlx's `sqlite-unbundled`. Add sqlx's
  `sqlite-unlock-notify` (a connection waits out a table lock another
  connection of a shared-cache database holds, as with `sqlite::memory:`) to
  your own `sqlx` dependency if the system library is built with it.

### Postgres

Postgres suits most production deployments: it is cluster-safe and handles
concurrency well. The session is one sealed binary blob, so nothing inside
it, the custom map included, can be indexed or queried from SQL.

Configuration:

```rust,no_run
use axess::backends::postgres::SessionStore;
use axess::session::SessionCrypto;

# async fn configure(envelope_key: [u8; 32]) -> Result<(), Box<dyn std::error::Error>> {
let pool = sqlx::postgres::PgPoolOptions::new()
    .max_connections(20)
    .connect("postgres://app@db:5432/axess")
    .await?;

let store = SessionStore::new(pool.clone(), SessionCrypto::new(envelope_key));
store.init_schema().await?;
# Ok(())
# }
```

Size the pool to your request rate: twenty per instance is a reasonable
start, with the total across instances within the database's
`max_connections`.

- **Schema.** `init_schema` creates the `sessions` table with an index on the
  expiry (for `cleanup_expired`); keep it. There is no user or tenant column:
  a row is the session's key, the sealed blob, the expiry and a legacy `data`
  column that is written empty.
- **Isolation.** This store and `PostgresDeviceStore` are correct under any
  default isolation (`default_transaction_isolation`). Their writes are
  written for READ COMMITTED, where a write that waited on a row a concurrent
  transaction changed re-checks its condition against the committed row;
  REPEATABLE READ and SERIALIZABLE refuse such a write as a serialization
  failure (SQLSTATE 40001). So every multi-statement transaction (a rotation;
  a device's save, bindings swap and create) begins at READ COMMITTED. A lone
  write runs at the default in one round trip and, when refused, again in a
  transaction begun at READ COMMITTED; a lone read is run again as it is. A
  refused run retries after a random
  pause in the upper half of a step that starts at 1 ms and doubles per
  refusal up to 32 ms, so writers refused together do not retry together;
  after ten runs the refusal reaches the caller as a database error. Live
  tests run every write of both stores behind a concurrent commit under a
  READ COMMITTED, REPEATABLE READ and SERIALIZABLE default.
- **CockroachDB.** Both stores send CockroachDB the statements they send
  PostgreSQL. CI's CockroachDB Compatibility job runs both stores' live tests
  against one CockroachDB v26.3 node, and a release is published only after
  CI, that job included, passes on the tagged commit.
  - The device store creates a device (`DeviceStore::create_or_find`) under
    `pg_advisory_xact_lock`, which CockroachDB has from v26.3 once the
    cluster's upgrade is finalized; on an older version every first sighting
    of a device fails.
  - CockroachDB runs a transaction at SERIALIZABLE unless it asks for READ
    COMMITTED and the cluster enables it
    (`sql.txn.read_committed_isolation.enabled`, on by default). With the
    setting off, the stores' READ COMMITTED transactions run at SERIALIZABLE,
    and the stores retry a refused one. The job runs the isolation and create
    tests of both stores with the setting on and again with it off.
  - The health check runs `SELECT 1` without decoding the answer, which
    CockroachDB types as `INT8` and PostgreSQL as `INT4`.
- **pgcrypto.** Prefer the axess envelope: it encrypts in your process
  before the network write and uses the same key as the rest of axess.

### MySQL

The MySQL backend is for deployments that already run MySQL. It behaves as
the Postgres one does; the dialect differences stay inside the store.

Configuration:

```rust,no_run
use axess::backends::mysql::SessionStore;
use axess::session::SessionCrypto;

# async fn configure(envelope_key: [u8; 32]) -> Result<(), Box<dyn std::error::Error>> {
let pool = sqlx::mysql::MySqlPoolOptions::new()
    .max_connections(20)
    .connect("mysql://app@db:3306/axess")
    .await?;

let store = SessionStore::new(pool.clone(), SessionCrypto::new(envelope_key));
store.init_schema().await?;
# Ok(())
# }
```

- **Dialect.** `ON DUPLICATE KEY UPDATE` replaces `ON CONFLICT DO UPDATE`,
  placeholders are `?`, and the binary column is a `LONGBLOB`.
- **MariaDB.** 10.x and later should work with the same schema and SQL, but CI
  runs the live session and device suites against MySQL 8 only.
- **Authentication.** A MySQL 8 account uses `caching_sha2_password` by
  default, which sqlx signs in with only over TLS or with its `mysql-rsa`
  feature; otherwise the pool fails with "RSA auth backend disabled". Axess
  enables neither: in your own `sqlx` dependency, enable a TLS feature such as
  `tls-rustls-aws-lc-rs` and require TLS, or enable `mysql-rsa`.
- **Time zones.** The expiry is a `BIGINT` of Unix seconds, as in the other
  SQL stores, so the server's time zone never matters.
- **Connections.** Size the pool as for Postgres. MySQL closes idle
  connections after `wait_timeout` (eight hours by default); the sqlx pool
  reconnects.

### Valkey

Valkey suits deployments that already run a Redis-style store, or whose
session load is too high for a relational database. Keys expire by TTL, so no
cleanup task is needed.

Configuration:

```rust,no_run
use axess::backends::valkey::{SessionRegistry, SessionStore};
use fred::prelude::*;
use std::time::Duration;

# async fn configure(envelope_key: [u8; 32]) -> Result<(), Box<dyn std::error::Error>> {
// The client is `fred`'s, not the `redis` crate's.
let client = Client::new(Config::from_url("redis://valkey:6379")?, None, None, None);
client.init().await?;

// The key is the AES-256-GCM envelope key: encryption at rest is on,
// not opt-in. `with_prefix` overrides the default `axess` namespace,
// which is how one Valkey serves several deployments.
let store = SessionStore::new(client.clone(), envelope_key).with_prefix("axess");

// The registry has a prefix of its own, which `with_prefix` on the
// store does not change. `SessionRegistry::new(client).await?` takes
// `axess` and 24 hours; `with_options` names both. Either one checks, on
// the connected client, that the prefix keeps one user's keys in one
// cluster slot and that the server runs the registry's scripts and lets
// the user send every command they need, and refuses to start otherwise.
let registry =
    SessionRegistry::with_options(client, "axess", Duration::from_secs(24 * 60 * 60)).await?;
# Ok(())
# }
```

Valkey needs no schema initialisation; keys are written with TTLs.

Set `default_command_timeout` in the `PerformanceConfig` of the client: `fred`
sets no command timeout by default, and a request then waits for a server that
is down.

#### Keys

A clustered `fred` client needs no feature beyond those axess asks for
(`i-cluster` only adds cluster administration commands, which axess does not
call). Every member, field and value below is a session's key (the 64 hex
characters of its `SessionKey`), never a value a cookie carries. The braces
are literal: the user id is the hash tag.

| Key | Holds |
|---|---|
| `axess:sess:<key>` | one session |
| `axess:reg:{<user>}` | sorted set of the user's sessions, scored by when each was last seen (its expiry follows) |
| `axess:reg-at:{<user>}` | sorted set of the user's sessions, scored by when each was registered (a move keeps it) |
| `axess:fwd:{<user>}` | hash of move records: a former key to the key the session is under now |
| `axess:fwd-at:{<user>}` | sorted set of the same former keys, in the order of the moves |
| `axess:ended-at:{<user>}` | one member scored with when all the user's sessions were last ended, or all but one (then a millisecond earlier), in epoch milliseconds; written with `GT`, so of two overlapping endings the later stays |
| `axess:reg:{<user>}:answer:<mark>` | what one ending ended, for ten minutes: a client that sends the call twice over a lost connection gets the first answer again |

`axess:revoked-session:<key>` and `axess:revoked-user:<user>` are not keys:
they are the pub/sub channels revocations are published on, and take no slot.
A Valkey user made without a channel rule may use no channel, so give the
user the two patterns `&axess:revoked-session:*` and `&axess:revoked-user:*`,
exactly as written and with the registry's own prefix in place of `axess`
where it has one. They cover both subscribing and publishing. The registry
subscribes to these patterns, and Valkey admits a pattern only where a rule
of the user spells the same one: a wider one, such as `&axess:*`, admits the
publishing and not the subscription (`&*`, every channel, admits both). A
`*`, `?`, `[`, `]` or `\` in the prefix stands in the rule with a `\` before
it, as the registry writes it. The registry publishes a probe of its own,
`axess:revoked-session:probe:<client>`, to find out whether it is subscribed.
Where it hears none it logs a `warn` line, and a connection that waits in
`watch_revocation` asks the registry on a timer instead of being told at once.

#### What the Valkey user needs

A user that may do everything on its own keys (`+@all`) needs nothing more
than the key and channel rules. A user restricted by command needs these:

| Store | Commands | Keys |
|---|---|---|
| `ValkeySessionStore` | `+eval +get +set +del +exists`; `+scan` for `reseal_earlier_rows` | `~axess:sess:*` |
| `ValkeySessionRegistry` | `+eval +time +get +set +del +expire +hget +hgetall +hset +hdel +zadd +zrem +zscore +zmscore +zrange +zrangebyscore +zremrangebyscore`; `+publish +psubscribe` for the revocation channels | `~axess:reg:* ~axess:reg-at:* ~axess:fwd:* ~axess:fwd-at:* ~axess:ended-at:*` |
| `ValkeySidStore` | `+eval +get +mget +set +del +exists +expire +hget +hgetall +hrandfield +hset +hdel +sadd +srem +smembers +zadd +zrem +zrangebyscore` | `~{axess:logout}:v2:*` |
| `ValkeyReplayLog` | `+eval +get +set +del` | `~axess:logout:jti:*` |
| `ValkeyDeviceStore` | `+eval +type +get +mget +set +del +exists +sadd +srem +smembers +zadd +zrem +zrevrange`; `+scan` for `reseal_earlier_rows` | `~axess:dev:*` |
| `ValkeyJtiReplayStore` | `+get +set`; `+config\|get` for `new` | `~axess:jti:*` |
| `ValkeyEntityCache` | `+eval +time +get +set +del +scan +sadd +srem +srandmember +zadd +zrem +zrangebyscore +pttl +pexpire` | `~{axess}:authz-entities*` |

Each needs `+ping` as well, for the connection's own check and the health
checks. A client of a cluster needs `+cluster` too, and each node of it keeps
rules of its own: give the user the same ones on every node, since the
registry's check, at the start and in its health check, asks one. Put a store's
own prefix in place of the default where it has one. `~axess:reg:*` covers the
key an ending keeps its answer under, which stands behind the user's braces; a
pattern that ends at them, such as `~axess:reg:{*}`, does not. `HRANDFIELD`
exists from Redis 6.2 on, and in every Valkey.

`+client|setname` is optional: with it the registry's subscriber connection
carries its name in `CLIENT LIST`.

A registration and a validity check are O(log n) in the user's sessions. A
listing and a cut-off read every session of the user; a move, a cut-off and an
ending by key read at most `MAX_MOVE_RECORDS_PER_USER` records.

#### Rotation on a cluster

A rotation of a stored session reads the old row. Where the two keys share a
slot (a single node, or a cluster under a hash-tag prefix), one script
compares the old row, writes the new one and removes the old: no moment holds
neither row. Where they do not, it is a one-key compare-and-delete of the old
key, then the write of the new one, with no `warn` line.

Only a rotation of a session the request did not load goes through
`SessionStore::cycle` and its two-key script: a login or signup begun on a
fresh guest (or another change of id on one), a request reset to a fresh id
after a binding mismatch, or a direct call. Under the default prefix the two
keys rarely share a slot. The store checks both slots first, and on a cluster
where they differ sends no script: the call takes its sequenced form (delete
the old key, then write the new one). A server that refuses scripting
(`NOSCRIPT`, an ACL without `@scripting`) puts `cycle` in the same form.
Nothing else falls back: `update_if_revision` and `cycle_if_revision`, which
the layer uses for every change and rotation of a stored session, are scripts
and fail with an error on a server without scripting; `save`, `update` and
`delete` are plain commands. A
rotation whose TTL is zero goes to `cycle` and deletes both keys, one delete
each.

On such a cluster the sequenced form is the steady state: the store warns
once, on its first sequenced rotation, naming the hash tag that restores the
script, and logs later ones at `debug` (target `axess::session::valkey`).
`SessionStore::with_prefix("{axess}")` puts every session key in one slot,
and both rotations run as one script again.

#### The registry and scripts

The registry needs no hash tag in its prefix: a user's keys carry the user id
as their hash tag, so they share a slot under the default prefix, and every
registry script (registration, move, ending by a former key, cut-off, cleanup
of stale registration times) runs as one script on any cluster. A prefix
with its own closed tag, `SessionRegistry::with_options(client, "{axess}", ttl)`,
works and puts every user's keys on one node. A prefix with an unclosed brace
(`a{b`) would split a user's keys across slots:
`ValkeySessionRegistry::with_options` refuses it with
`ValkeyStoreError::Unsupported`, and every call under it fails the same way
and sends nothing.

The registry is built only on a server that runs scripts.
`ValkeySessionRegistry::new` and `ValkeySessionRegistry::with_options` send a
script that sends every command the registry needs, on a key of its own that
it removes again, and answer `ValkeyStoreError::ScriptsRefused` when it is
refused: an ACL without `eval`, scripting disabled, or a command or a key
pattern [the user needs](#what-the-valkey-user-needs) and does not have. The
error holds the server's text, which names a missing command and says of a
missing key pattern only that there is one. So a deployment learns it at start. Connect the client first
(`client.init().await?`). The health check sends the same script, so a server
that answers `PING` but refuses scripts reads as unhealthy. The pub/sub
commands are not part of it: without them the registry serves, and its
watchers ask it on a timer.

If the server stops running scripts after the registry was built, or refuses a
command inside one:

- a move and a cut-off answer `ValkeyStoreError::Unsupported`, or
  `ValkeyStoreError::Connection` with the server's text where the script had
  begun; the session is then still under its old key, and the cut-off ended
  nothing;
- the cleanup of registration times is skipped with a `warn` line (a stale
  registration time costs memory until its key expires, and decides nothing);
- an ending by key runs as separate commands, with a `warn` line, since a
  failed revocation would leave a session signed in. The session ends; its
  move records stay until the user's keys expire, never followed;
- a registration runs as separate commands, with a `warn` line, since
  refusing it would refuse the sign-in. The last ending's time is read, then
  the member written; an ending between the two leaves a member whose time is
  from before it, which `is_valid` holds not valid.

The store's and the registry's live tests run against a single node
(`VALKEY_URL`) and a three-node cluster (`VALKEY_CLUSTER_URL`), with and
without a hash tag.

#### The device store on a cluster

`ValkeyDeviceStore` has no sequenced form: every device write is one script
over several keys, so on a cluster its prefix must hold a hash tag.
`ValkeyDeviceStore::with_prefix` refuses a prefix without one there
(`try_with_prefix` returns `ValkeyDeviceStoreError::PrefixWithoutHashTag`), and
a store on the default prefix refuses its writes with the same error and
reports it in its health check, so a check at start shows it.

#### Persistence and eviction

- Valkey can run in memory only, with RDB snapshots, or with AOF. The store
  works on all three. In-memory loses every session on a restart; AOF is the
  usual choice when sessions matter.
- Every key the store and registry write has a TTL, so under `allkeys-lru` or
  `volatile-lru` Valkey can evict live sessions under memory pressure. Run
  `maxmemory-policy noeviction`, monitor memory, and scale up an instance that
  reaches its limit.

## Choosing between them

- An existing database: the matching backend (Valkey for Redis or Valkey).
- A new single-instance service: SQLite.
- A new multi-instance service: Postgres.
- Very high session throughput (tens of thousands of writes per second):
  Valkey, which has the lowest latency, needs no cleanup task and scales out
  as a cluster.

The choice is reversible: the data shape is the same in every backend. Neither
store trait lists rows, so a copy reads the old backend's own table or keys (a
one-off script against a paused application). Or point the application at the
new store and let users sign in again.

## Cross-backend `Store<K, V>` access

All four backends also implement the generic
`axess::store::Store<SessionKey, SessionData>`, for backend-agnostic code
(test doubles, ops endpoints). It has an associated error type and returns
`impl Future`, so it cannot be a `dyn Store`; code that picks a backend at run
time wraps the choices in its own enum:

```rust
use axess::store::Store;
use axess::{SessionData, SessionKey};

async fn dump_session<S: Store<SessionKey, SessionData>>(
    store: &S,
    key: &SessionKey,
) -> Option<SessionData> {
    store.get(key).await.ok().flatten()
}
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let pool = sqlx::SqlitePool::connect("sqlite::memory:").await?;
# let crypto = axess::session::SessionCrypto::new(axess::testing::test_key(1));
# let store = axess::backends::sqlite::SessionStore::new(pool, crypto);
# store.init_schema().await?;
# let key = SessionKey::of(&axess::SessionId::new(&axess::SystemRng));
# assert!(dump_session(&store, &key).await.is_none());
# store.put(&key, &SessionData::default(), std::time::Duration::from_secs(60)).await?;
# assert!(dump_session(&store, &key).await.is_some());
# Ok(())
# }
```

`Store` omits the session verbs (`cycle`, `find_sessions_for_user`); code that
needs them uses `SessionStore`.

## Further reading

*Session lifecycle and crypto envelope* covers the lifecycle these backends
serve. *Cookies, fingerprinting, hijack detection* covers the cookie and the
fingerprint the backends store. *Schema migration* covers changes of the
session data shape. *Operations runbook* covers signing-key and envelope-key
rotation.
