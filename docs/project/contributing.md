# Contributing

What a pull request needs before it is merged. The first half is
guidance for working on axess; the second is the repository's
[`CONTRIBUTING.md`](https://github.com/GnomesOfZurich/axess/blob/main/CONTRIBUTING.md),
included whole.

## Before you open a PR

**Read *Architecture at a glance*.** New code keeps its four decisions:
the verifier-versus-orchestrator boundary, the three state slices, the
DST discipline and the naming conventions.

**Find the ROADMAP entry or the issue.** The ROADMAP lists, by
name, what is still to be built and what waits on upstream. A PR that
lands an entry names it in its description and removes it from the
ROADMAP in the same PR. A bug fix links its GitHub issue when there is
one. Commit messages and code carry no tracking keys: they say what
holds.

**Discuss substantial changes before writing them.** Agree the shape
with the maintainers first, in an issue, a draft PR or an existing
thread. A PR that rewrites a module unannounced is usually declined.

## Testing requirements

Tests run on the mock implementations of `Clock`, `SecureRng` and the
backend traits, so a run is reproducible. Each test assembles its own
world from the mocks:

```rust,test_harness
use axess::authn::{AuditContext, AuthnService, FactorCredential, FactorOutcome, RequestAudit};
use axess::testing::{MockFactorStore, MockIdentityStore, test_session};
use axess_core::testing::fixtures::{
    password_config, password_method, test_clock, test_tenant, test_user, uid, user_scope,
};

#[tokio::test]
async fn login_succeeds_with_the_correct_password_alone() {
    // One clock for the whole world: it does not move unless the test
    // advances it, and every part is built on it.
    let clock = test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "alice"));
    let factors = MockFactorStore::new()
        .with_factor(user_scope(), password_config("Sample2+"))
        .with_method(&uid("u1"), password_method());
    // `begin_login` and `verify_factor` are on the request-scoped service.
    let service = AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    let session = test_session();
    service.begin_login("alice", "default", &session).await.unwrap();
    let wrong = FactorCredential::Password("wrong".into());
    let outcome = service.verify_factor(&wrong, &session).await.unwrap();
    assert!(matches!(outcome, FactorOutcome::InvalidCredential));
    assert!(!session.is_authenticated().await);

    clock.advance_secs(60); // past the wait that a wrong password costs
    let right = FactorCredential::Password("Sample2+".into());
    let outcome = service.verify_factor(&right, &session).await.unwrap();
    assert!(matches!(outcome, FactorOutcome::Authenticated));
    assert!(session.is_authenticated().await);
}
```

A test reads only its own world's clock. `axess_core::testing::fixtures`
(which the tests in `axess-core/tests` import as `common`) holds the world
a test starts in. `test_clock()` is that world's clock, built once per
test and handed to every part of it; `start()` is the instant the world
starts at, and the fixtures there stamp their records with it. Every service,
store, cipher, layer and provider an integration test drives is built on the
test's clock through its `with_clock`, and a helper that builds part of the
world takes the clock as a parameter. A test that measures real elapsed
time (a deliberately slow identity provider, the cost of a password hash)
reads `axess_testing::stopwatch::Stopwatch`. `scripts/check-clock-usage.sh`
holds every crate's tests and test modules to this rule, and doc examples,
which teach production code, to the library rule. Against an empty
baseline it refuses `Utc::now`, `SystemTime::now`, `Instant::now` in any spelling,
`MockClock::now`, `SystemClock`, a renamed clock type and a helper that can
only run on the system clock (`make_password_service`, where
`make_password_service_on` takes the clock). In an integration test it
also refuses a part built without its clock and a second clock in one
function. It finds the constructors that fall back to the system clock from their
signatures: a constructor of a type whose clock `with_clock` sets, handed
no clock and nothing carrying one (`MemorySessionStore::new`,
`oauth_discover_provider`), counts unless its chain sets the clock. A clock
that a test's helper builds, in the file or in a module it declares,
counts where the helper is called, so a test whose helpers each build
their own has more than one. The script's header lists what a text rule
cannot see.

A Rust block of the book or of a doc comment is a doctest. The book's are
those of `checks/book`, which `scripts/book-test.sh` compiles against the
facade and runs: `# ` hides a line from the reader, `no_run` is for a block
that needs a server, `test_harness` for one that shows a `#[test]`, which
is not compiled without it, and a block that lists a type ends in `same_struct!` or
`same_enum!`, which hold the list to the library's type. A block that cannot
compile is marked `ignore` with its reason on the line before the fence,
`<!-- not compiled: why -->`, which no reader sees;
`scripts/check-uncompiled-examples.sh` refuses one without.

There is no all-in-one harness. The pieces are `MockIdentityStore` and
`MockFactorStore` for the identity and factor halves of a backend,
`MemorySessionStore` and `MemorySessionRegistry` for sessions,
`MockClock` and `MockRng` for the injected clock and randomness, and
`MockOAuthProvider`, `MockFido2Provider`, `MockLdapProvider`,
`MockPolicyEvaluator` and `MockEntityProvider` where a test reaches
those seams. Each test wires what it depends on.

A test that needs a running server (a store's SQL or Valkey adapter,
the Keycloak login) sits behind the store's feature and is marked
`#[ignore]` with the server it needs as the reason:

```rust,test_harness
# use axess::backends::postgres::SessionStore as PostgresSessionStore;
# use axess::session::SessionCrypto;
# use axess::{SessionData, SessionId, SessionKey, SessionStore, SystemRng, testing::test_key};
# use std::time::Duration;
# async fn store() -> PostgresSessionStore {
#     let url = std::env::var("POSTGRES_URL").expect("POSTGRES_URL");
#     let pool = sqlx::PgPool::connect(&url).await.expect("a running Postgres");
#     let store = PostgresSessionStore::new(pool, SessionCrypto::new(test_key(1)));
#     store.init_schema().await.expect("the schema");
#     store
# }
#[tokio::test]
#[ignore = "requires a running Postgres (POSTGRES_URL)"]
async fn a_saved_session_is_loaded_again() {
    let store = store().await; // panics when POSTGRES_URL is unset or unreachable
    let key = SessionKey::of(&SessionId::new(&SystemRng));
    assert!(store.load(&key).await.unwrap().is_none());

    let (saved, ttl) = (SessionData::default(), Duration::from_secs(60));
    store.save(&key, &saved, ttl).await.unwrap();
    assert!(store.load(&key).await.unwrap().is_some());
}
```

The attribute keeps the test out of the default `cargo test` run. `scripts/check-live-stores.sh` runs
the ignored tests of the workspace against Valkey, a Valkey cluster,
PostgreSQL, MySQL and Keycloak; CI's Test Suite job and
the release preflight both run it, and it refuses to start without all
five URLs. A test run this way fails when its server is missing: it
never returns early as a pass. `scripts/check-ignore-reasons.sh` refuses
an `#[ignore]` with no reason. An `#[ignore]` marks a test of a live
server, run and judged by `scripts/check-live-stores.sh`. There are three
exceptions: the module `request_cost/instructions.rs` of `axess-core/tests`,
which counts instructions under valgrind in a release build and is run by
hand; a walk over every date in `axess-clock/src/date/tests.rs`; and
the module `wide_walks` of `axess-core/tests/session_orders`, whose walks
take minutes each and need no server: `scripts/walk-session-orders.sh` runs
them, optimised; [`session-orders.yml`](../../.github/workflows/session-orders.yml)
runs it weekly, and the release preflight does. Run it after a change of the
session layer's finish or of the login's claim. A test Miri cannot interpret (a
tokio runtime's I/O driver, hundreds of randomised sequences), and a test
that reaches a dependency's aligned SIMD load, which Miri's symbolic
alignment check reports as a possible alignment error, carries
`#[cfg_attr(miri, ignore = "...")]` instead: it is ignored under Miri
alone, and every other run executes it as an ordinary test. What is not a
test is not
written as one: a measurement of time is a benchmark (`axess-core/benches`,
which CI's benchmark job runs), a property that would be measured as time
is asserted as the work it costs (the Argon2 parameters of each run, as
`axess_factors::password::recording` reports them), and a program that
writes files is an example target run by name (the fixture generator of
the workload-identity example).

The servers are shared, so a live Valkey test leaves nothing on them: it
writes under a prefix from `axess_core::testing::valkey_sweep`, whose
`KeySweep` removes every key whose name holds the prefix when the test
ends, passed or failed. A module's live-store helper returns its store wrapped
with the sweep in a `Swept`, which a test uses as the store. Every
prefix holds the run's token, `AXESS_TEST_RUN`, and
`scripts/check-live-stores.sh` refuses a run that left a key holding it
on the node or on a primary of the cluster (`scripts/live-keys-left.sh`).
A key written outside every sweep holds no token, so that check cannot
see it; `scripts/check-live-sweeps.sh` refuses a live Valkey test that
holds no sweep, unless `scripts/live-sweep-exemptions.txt` names it with
the reason it writes no key.
A test that changes the server itself, its `maxmemory-policy` or a user
of its own, holds a guard from `axess-core/src/testing/valkey_server.rs`,
made before the change, that puts it back when the test ends, passed or
failed.

A test that needs a Valkey cluster sits under a module named
`valkey_cluster`, at any depth, since a run on one Valkey node leaves the
cluster tests out by that name (`--skip valkey_cluster`, and the live
mutation job's `test(valkey) - test(valkey_cluster)`). Two guards hold the
convention: `cluster_url` in `axess-core/src/testing/valkey_cluster.rs`
panics when a test named outside such a module takes the cluster's URL,
so the test fails in the run that has the cluster too, and
`scripts/check-cluster-url-reads.sh` refuses any other read of
`VALKEY_CLUSTER_URL`, so no test reaches the cluster past that guard.

## What good PR descriptions look like

A PR description has this shape:

- **Summary**: one sentence. "Add the bearer-token factor for inbound
  API authentication", not "Misc fixes". It shows in the PR list and the
  commit history.
- **Why**: the problem the change solves: a bug, a missing capability or
  an operational signal.
- **How**: the modules touched, the traits added or changed, the tests
  added.
- **Testing**: the tests that cover the change. Unit tests against the
  mocks by default; integration tests where the change crosses an
  integration boundary; manual notes for what cannot be automated, such
  as a migration.
- **Migration**, if the change breaks: what downstream code has to
  change. The author drafts it, and the maintainers put it on the
  *Migration guide* page at the merge.
- **The ROADMAP entry or issue**, by name or link.

## Naming and visibility

New code follows the naming conventions of *Architecture at a glance*:

- A type shared across authentication and authorisation takes the
  `Auth*` prefix; one used only for authentication `Authn*`; one used
  only for authorisation `Authz*`. A type that fits none picks the
  broader one or says in the PR why the convention does not apply.
- A type's suffix carries its role: `*Store`, `*Registry`, `*Provider`,
  `*Resolver`, `*Config`, `*Error`, `*Outcome`, `*Decision`. A type that
  fits none picks the closest or says why in the PR.
- A method's verb carries its cost: `get_*` is O(1) by primary key,
  `find_*` may scan, `load_*` and `save_*` are a serialisation pair,
  `begin_*` and `complete_*` start and finish a ceremony, `verify_*`
  checks a credential.

Visibility defaults to `pub(crate)`. A type becomes `pub` only when an
external consumer needs it, and the PR says which.

## No `#[non_exhaustive]`

Public enums and structs carry no `#[non_exhaustive]`, so a downstream
`match` that misses a new variant fails to compile. A new variant is a
breaking release (pre-1.0, the minor version) with a migration page
entry. CI's `ban_non_exhaustive` job refuses a PR that adds the
attribute.

## Clock, entropy and backends through traits

Every code path that reads wall time goes through `Clock`, every one
that draws entropy through `SecureRng`, and every backend trait has a
mock the tests use. A PR that reads the system clock
(`SystemTime::now()`, or another time library's), calls `getrandom()` or
reads a database outside the trait surface is not merged.

The exceptions: the `IntoResponse` impl for `AuthnError` (the trait
method cannot take a clock; call `into_response_at` where one is held),
and `SystemClock` and `SystemRng`, the only places that call the OS.

## Dependency versions wait seven days

No crates.io version younger than seven days enters a lockfile, with
two exceptions: an advisory fix and a yanked series. The section of the
same name below has the rule, the commands and the `Cooldown-Exempt`
trailers.

## CONTRIBUTING.md

The rest of this chapter is the repository's `CONTRIBUTING.md`.

{{#include ../../CONTRIBUTING.md}}

## Further reading

*Architecture at a glance* covers the architectural decisions.
*Publishing runbook* covers the maintainers' release process. The
[`CHANGELOG.md`](https://github.com/GnomesOfZurich/axess/blob/main/CHANGELOG.md)
lists what each release shipped.
