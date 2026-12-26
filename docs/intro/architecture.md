# Architecture at a glance

Which crate owns what, how the pieces compose, and where you plug in.
Four decisions carry the rest of the book: the
verifier-versus-orchestrator line, the three state slices, the
deterministic simulation testing (DST) foundation, and the naming
conventions.

## Workspace shape

Axess is ten library crates plus a set of example applications. The split
keeps leaf crates off the orchestrator and puts the
verifier-versus-orchestrator line into the dependency graph.

```mermaid
flowchart TD
  facade["axess<br/><i>facade</i>"]
  core["axess-core<br/><i>orchestrator</i>"]
  factors["axess-factors<br/><i>verifiers</i>"]
  identity["axess-identity<br/><i>typed IDs</i>"]
  events["axess-events<br/><i>audit payloads</i>"]
  cache["axess-cache<br/><i>TTL cache</i>"]
  clock["axess-clock<br/><i>Clock trait</i>"]
  rng["axess-rng<br/><i>SecureRng trait</i>"]
  strings["axess-strings<br/><i>ShortString</i>"]
  testing["axess-testing<br/><i>test fixtures</i>"]

  facade --> core
  facade --> factors
  facade --> identity

  core --> factors
  core --> identity
  core --> cache
  core --> clock
  core --> rng

  factors --> identity
  factors --> clock
  factors --> rng

  identity --> rng
  cache --> clock
  events --> identity
  events --> strings
```

The `axess` crate is a thin facade that re-exports the public API from
`axess-core` and `axess-factors`. Application code depends on this crate
alone.

`axess-core` is the orchestrator. It owns the session state machine,
`AuthnService`, `AuthzStore`, the stack around the application's routers
(`AuthStack`: the edge with the client address, request ids and the trace
context; the session assemblies with CSRF; the gates and the rate
limiter; the checks of machine callers), session storage backends, the
device-identity ladder, the workload identity resolvers, and the audit
dispatch. If a type drives a transition or owns persistent state, it
lives here.

`axess-factors` holds the per-credential verifiers:

- Argon2id, TOTP, HOTP, email OTP and recovery codes.
- FIDO2, LDAP bind and mTLS.
- OAuth and OIDC, with discovery, a JWKS cache and logout-token claim
  validation; plus JWT validation and the PKCE helpers.
- One generic resolver for JWT-bearer workload tokens (Kubernetes
  service accounts, GitHub Actions OIDC and the like); the per-issuer
  claim mappings are recipes in `examples/workload-identity`.
- A bearer-token extractor and an outbound OAuth client.

The crate works on its own and is the extension point for a custom
factor: implement the verifier trait and register it with the service.

The authorization macros (`require_authz!` and `route_gate!`) are
`macro_rules!` in `axess-core`, beside the types they name. Everything else
in the workspace is a leaf. Each leaf crate owns one concept (typed IDs,
TTL cache, the Clock trait) and depends on nothing in the workspace but
other leaf crates. No leaf crate depends on `axess-core`. For a leaf that
`axess-core` itself depends on, Cargo refuses the cycle; for the others
it is a workspace rule.

## The verifier-versus-orchestrator line

The most important line in the workspace runs between `axess-factors`
and `axess-core`. Per-credential algorithms and their data shapes live
on the verifier side. The sum types and the composition machinery that
combine them live on the orchestrator side.

For example, the `Fido2Config` struct, the `Fido2Provider` trait,
and the WebAuthn ceremony itself live in `axess-factors`. The
`FactorKind::Fido2` variant, the `FactorConfig::Fido2(Fido2Config)`
wrapping, and the `FactorStep::factor(FactorKind::Fido2)` composition
helper live in `axess-core`. The same pattern applies to LDAP, to OAuth,
to every factor: the algorithm and its config are verifier-side; the
enum variant and the composition are orchestrator-side.

The line separates two kinds of change. A verifier is what you swap: an
alternative WebAuthn library, a custom OTP scheme, an LDAP binding that
reads from a sidecar. The orchestrator is what you extend: add a factor,
a workflow or a backend to the state machine, the audit dispatch and the
storage interface. `axess-core` depends on `axess-factors`, never the
reverse.

## The in-process IdP

One module in `axess-core` is not RP-side orchestration: the in-process
IdP under `crate::local_idp` (feature `local-idp`, off by default).
`LocalIdp` mints workload-identity JWTs on the host, which is OP-side
issuance. It is one feature-gated module rather than a crate of its own;
without `local-idp` it is not compiled, and with it the facade exports it
as `axess::local_idp::*`.

The primitives that `LocalIdp` and the test `LocalIdpFixture` share live
in `axess-core/src/local_idp/primitives.rs`, outside the `testing/` tree.
The fixture, under `crate::testing::local_idp`, imports them: test code
depends on production code, never the reverse.

## The three state slices

Axess keeps three independent kinds of state apart. They answer
different questions and change at different rates.

```mermaid
flowchart LR
  subgraph auth["Authentication state"]
    direction TB
    s1["Guest"] --> s2["Identifying"]
    s2 --> s3["Authenticating"]
    s3 --> s4["Authenticated"]
    s3 --> s5["PendingWorkflow"]
    s5 --> s4
  end
  subgraph authz["Authorisation state"]
    direction TB
    a1["AuthzStore<br/><i>policies + schema<br/>(loaded once)</i>"]
    a2["AuthzSession<br/><i>per-request facade</i>"]
    a3["AuthzEntityProvider<br/><i>app-supplied graph</i>"]
    a1 --> a2
    a3 --> a2
  end
  subgraph principal["Principal state"]
    direction TB
    p1["Principal::Human"]
    p2["Principal::Workload"]
  end
```

*Authentication state* is `AuthState`, the session state machine
covered in Part II. It transitions through factor verification, lives
inside `SessionData` behind a cookie, and is what `RequestAuthnService::verify_factor`
mutates. It answers the question *"is this caller authenticated, and to
what tier?"* It changes on factor verification, which is rare.

*Authorisation state* is `AuthzStore`, holding the Cedar policy set and
its schema, loaded once at startup. A per-request `AuthzSession` then
evaluates those policies against an entity graph that the application
supplies through an `AuthzEntityProvider`. It does not live in the
session; it is rebuilt fresh per request. It answers the question
*"is this principal allowed to perform this action against this
resource?"* It changes when policies are redeployed, which is even
rarer.

*Principal state* is `Principal { Human | Workload }`. A human
principal carries a `UserId` and `TenantId`; a workload principal
carries a `WorkloadId`. The principal is extracted from the
authentication state for humans and from a workload-identity resolver
(bearer JWT, mTLS, K8s service account, and so on) for non-humans. It
changes on every request.

## Deterministic simulation testing

Every place in axess that reads wall time or sources entropy on the hot
path goes through an injected trait, so a timing or ordering bug
reproduces as a failing test.

Two traits carry the foundation. `Clock` is the first:

```rust
# use axess::Timestamp;
pub trait Clock: Send + Sync + 'static {
    fn now(&self) -> Timestamp;
}
# axess_check_book::same_clock!(Clock);
```

`SystemClock` reads the system's time. `MockClock` stands still until a
test moves it:

```rust
use axess::testing::MockClock;
use axess::{Clock, SignedDuration};

let clock = MockClock::at_reference();
let start = clock.now();
assert_eq!(clock.now(), start);

clock.advance(SignedDuration::minutes(5));
assert_eq!(clock.now().since(start), SignedDuration::minutes(5));
```

The reading is a `Timestamp`, one of the time types axess-clock builds on
the standard library alone, alongside `SignedDuration` (an exact signed span),
`Until` (an end that comes at a reading or never) and `UtcDate` (a day in
UTC). Their arithmetic is checked: a result past the range is `None`, never
a panic.

`SecureRng` is the second:

```rust
pub trait SecureRng: Send + Sync + 'static {
    fn fill_bytes(&self, dest: &mut [u8]);
}
# axess_check_book::same_rng!(SecureRng);
```

`SystemRng` draws from the operating system. `MockRng` repeats the bytes
of its seed:

```rust
use axess::SecureRng;
use axess::testing::MockRng;

let draw = |rng: MockRng| {
    let mut bytes = [0; 16];
    rng.fill_bytes(&mut bytes);
    bytes
};
assert_eq!(draw(MockRng::new(7)), draw(MockRng::new(7)));
assert_ne!(draw(MockRng::new(7)), draw(MockRng::new(8)));
```

`SecureRng::fill_bytes` takes `&self`, not `&mut self`, so one generator
can be shared as `Arc<dyn SecureRng>`. A generator with state therefore
needs interior mutability: `MockRng` keeps
its seed behind a `Mutex`, which also serialises concurrent use at the
cost of one lock per fill. `SystemRng` holds no state and takes no lock.

`AuthnService<I, F>` holds `Arc<dyn SecureRng>` and
`Arc<dyn Clock>` as construction-time fields. The service is generic
over the identity store (`I`) and factor store (`F`) but type-erased
over clock and RNG, so swapping in `MockRng` or `MockClock` does not
change the service's type signature. Tests do this with
`.with_rng(MockRng::new(seed))` and `.with_clock(MockClock::at_reference())`;
production wires `SystemRng` and `SystemClock`.

Backends follow the same pattern: the production implementation talks
to a database or an external service, and a test implementation does
the same in memory.

| Trait | Production implementation | Test mock |
|---|---|---|
| `IdentityStore` / `FactorStore` | real database | `MockIdentityStore` / `MockFactorStore` |
| `SessionRegistry` | Valkey or memory | `MemorySessionRegistry` |
| `OAuthProvider` | HTTP plus JWKS cache | `MockOAuthProvider` |
| `Fido2Provider` | WebAuthn ceremony | `MockFido2Provider`, which refuses every ceremony ([a login that completes](../factors/fido2.md#testing-a-passkey-login)) |
| `LdapProvider` | LDAP directory | `MockLdapProvider` |
| `DeviceStore` | SQL or Valkey | `MemoryDeviceStore` |
| `DeviceResolver` | header or IP | `RedactedResolver`, `NoopDeviceResolver` |

A complete login, including session-registry interactions, factor
verification, refresh-token rotation and audit emission, can be
exercised in a `#[tokio::test]` with no database, no Valkey and no
network.

One exception: axum's `IntoResponse` for `AuthnError`, behind the
`default-error-response` feature. The trait method takes no arguments, so
it reads the wall clock to compute `Retry-After`. Anything that holds a
clock calls `AuthnError::into_response_at(clock.now())`, which is
deterministic, and the trait impl is only the convenience path.

## Storage backends

The adopter owns identity persistence. Axess prescribes no user, tenant
or factor schema, only the traits you implement, in three tiers.

The narrowest tier is `IdentityLookup`, with eleven read verbs (two of
them with default bodies). It is enough for a read replica or a test
fixture. The middle
tier, `IdentityAuthnLog: IdentityLookup`, adds ten per-attempt verbs: the
audit event, the failed-attempt and throttle counters, and the last-login
time. It is required for production because lockout decisions depend
on those counters. The widest tier, `IdentityAdmin: IdentityAuthnLog`,
adds seven verbs covering privileged provisioning, activation, suspension,
GDPR erasure and the WebAuthn user handle a FIDO2 registration mints. It
is required for any control-plane surface and for passkey registration,
and `AuthnService` is bounded on all three tiers.

`IdentityStore: IdentityAdmin` names all three tiers at once for a
production backend. `NoopAuthnLog` is an
adapter that wraps an `IdentityLookup` and satisfies the
`IdentityAuthnLog` signature with a no-op, suitable for fixtures and
read-replica contexts. Production must still implement `IdentityAuthnLog`
directly: the no-op disables lockout.

Session, refresh-token and device storage have first-party backends:

| Trait | Memory | SQLite | Postgres | MySQL | Valkey |
|---|---|---|---|---|---|
| `SessionStore` | `memory` | `sqlite` | `postgres` | `mysql` | `valkey` |
| `SessionRegistry` | `memory` | adopter | adopter | adopter | `valkey` |
| `RefreshTokenStore` | `testing` | adopter | adopter | adopter | adopter |
| `DeviceStore` | `device` | `device, sqlite` | `device, postgres` | `device, mysql` | `device, valkey` |
| `DelegatedCredentialStore` | `delegated-stored` | adopter | adopter | adopter | adopter |

A cell in code font names the features that turn the implementation on.
The word "adopter" means axess defines the trait and provides a memory
implementation; the SQL or Valkey-backed implementation is yours. The
chapter *Identity store implementation* walks through the pattern, and
`examples/sqlite/` ships a complete one.

The facade groups the backends under
`axess::backends::{sqlite, postgres, mysql, valkey, memory}`. Application
code writes `use axess::backends::sqlite::{SessionStore, DeviceStore}`;
the backend module paths inside `axess-core` are internal.

### The generic `Store<K, V>` surface

The SQLite, Postgres, MySQL and Valkey session stores also implement the
generic `axess::store::Store<SessionKey, SessionData>` trait (a
session is stored under its key, a digest of the id its cookie carries),
and `MemoryStore<K, V>` (feature `memory`) is its in-memory implementation. Code that wants a
backend-agnostic key/value store with TTL holds a generic `S: Store<…>`.
The trait returns `impl Future` and has `Clone` as a supertrait, so it
cannot be a `dyn Store`. Session operations such as `cycle` and
`find_sessions_for_user` stay on `SessionStore`; `Store` has no
equivalent.

## Naming conventions

A type's prefix and suffix say what it is responsible for.

### Type prefixes

| Prefix | Scope | Examples |
|---|---|---|
| `Auth*` | Shared across authentication and authorisation | `AuthSession`, `AuthState`, `AuthEvent`, `AuthMethod`, `AuthPrincipal` |
| `Authn*` | Authentication only | `AuthnService`, `AuthnError`, `AuthnScope`, `AuthnBackend` |
| `Authz*` | Authorisation only | `AuthzStore`, `AuthzSession`, `AuthzDecision`, `AuthzError` |

`Auth*` is shared infrastructure. `Authn*` is what you reach for when
handling a login attempt. `Authz*` is what you reach for when deciding
whether a request may proceed. If you see a function that takes
`AuthSession` and returns `AuthzDecision`, you know without opening it
that it is bridging authentication state into authorisation evaluation.

### Type suffixes

| Suffix | Meaning |
|---|---|
| `*Outcome` | Multi-variant result from an authentication operation (`LoginOutcome`, `FactorOutcome`, `SignupOutcome`) |
| `*Decision` | Binary allow/deny verdict (`AuthzDecision`) |
| `*Config` | Configuration or parameters (`SessionConfig`, `TotpConfig`, `RateLimitConfig`) |
| `*Store` | Persistence trait or implementation (`SessionStore`, `IdentityStore`, `DeviceStore`) |
| `*Registry` | Session validity tracking (`SessionRegistry`, `MemorySessionRegistry`) |
| `*Provider` | External integration trait (`OAuthProvider`, `Fido2Provider`, `LdapProvider`) |
| `*Resolver` | Extract typed value from a request (`DeviceResolver`, `PrincipalResolver`) |
| `*Error` | Error type (`AuthnError`, `OAuthError`, `CryptoError`) |
| `*Builder` | Builder pattern (`SessionConfigBuilder`, `AuthEventBuilder`) |

The public surface follows these conventions, and new types adopt them.

### Method verb conventions

| Verb | Semantics | Examples |
|---|---|---|
| `get_*` | Lookup by primary key, deterministic, O(1) | `get_user(id)` |
| `find_*` | Search by business criteria, may scan | `find_user(identifier, tenant)` |
| `load_*` / `save_*` | Deserialise / serialise persisted state | `load_factor(scope, kind)` |
| `begin_*` / `complete_*` | Multi-step ceremony start / finish | `begin_login()`, `complete_oauth_login()` |
| `verify_*` | Check a credential or assertion | `verify_factor()` |

If you read `find_user_by_email`, you know it may be O(n) and may miss.
If you read `get_user`, you know the id was already validated and the
call should succeed unless the user was deleted.

### Visibility

Internal types for cross-module use within `axess-core`
(`SessionHandle`, `SessionInner`, `LoadOutcome`, `FinalizeOutcome`)
are `pub(crate)`. The public API surface is defined by the re-exports
in `axess-core`'s `lib.rs` and the facade in `axess`'s `lib.rs`. The
default for new types is `pub(crate)`; promotion to `pub` requires
concrete demand.

## Security invariants

Three invariants hold in every crate of the workspace.

**`#![forbid(unsafe_code)]`**, declared at the root of all ten
published crates. There is no unsafe code in axess.

**Constant-time comparison** for any byte-level secret
check. HMAC cookie verification, TOTP code verification, OAuth CSRF
state, refresh-token device binding, session fingerprint: all of these
compare bytes through `subtle::ConstantTimeEq`; `==` on bytes would leak
timing.

**Zeroization on drop.** Password hashes are wrapped
in `ZeroizedString`. TOTP and HOTP shared secrets use `Zeroizing`, and
so do the session signing keys and the encryption keys. Zeroization
narrows the exposure but does not close it: an attacker with enough
memory access can still read secrets.

The full production posture, including integration requirements and
compliance touch-points, is in *Security posture*.

## Further reading

- *The stack* covers the layer order, the levels a router stands at,
  the slots and where each gate attaches.
- *The session state machine* covers the five-state machine in full,
  including `PendingWorkflow`.
- *Factors and methods* covers verifier composition, method authoring,
  and the scope hierarchy.
- *Cedar policy fundamentals* covers policy loading, the evaluator,
  and the entity provider contract.
- *Session lifecycle and crypto envelope* covers the cookie shape, the
  AES-256-GCM envelope, and fingerprint binding.
- *Contributing* covers how to propose a change, the DST rule and the
  naming conventions.
