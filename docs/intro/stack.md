# The stack

An axess application is a handful of axum routers, each standing at a
*level*: under the edge alone, inside the session, inside the session and
CSRF, or under the check of a machine caller. The stack (`AuthStack`) wraps
each router in the layers its level needs and records the level in the
router's state type, `Stacked<L, A, E>`: the level `L`, your application's
state `A` and the edge `E` it is served through.

Every axess extractor and gate is bounded on that state. A handler that
reads a value one of the stack's layers provides compiles only on a router
the layer stands outside of: `AuthSession` on a sessionless router, a CSRF
token outside CSRF or a certificate chain under an edge with no
certificate source is a compile error, never a 500 at run time. This
chapter puts the order of the layers, the levels and the slots in one
place.

## A stack, built

```rust
use axess::client_address::TrustedProxies;
use axess::csrf::CsrfConfig;
use axess::prelude::*;
use axess::{AuthGate, AuthStack, Edge, Guarded, SessionPrincipals, Sessionless, Stacked};
use axum::Router;
use axum::routing::{get, post};
# use axess::{InMemoryBackend, MemorySessionStore, testing::test_signing_key};
# use axess_check_book::setup::{production::Curl, sessions::{AppState, application}};
# async fn account() {}
# async fn update_account() {}
# async fn payment_hook() {}
# async fn health() {}
# async fn run(listener: tokio::net::TcpListener) -> Result<(), Box<dyn std::error::Error>> {
# let (app_state, csrf_key) = (application(InMemoryBackend::new()), axess::testing::test_key(2));
# let sessions = app_state.authn.sessions(MemorySessionStore::new(), test_signing_key(1))?;

let stack = AuthStack::new(app_state, Edge::new(TrustedProxies::loopback_only()));

// Inside the session and CSRF: the pages of a signed-in user.
let pages: Router<Stacked<Guarded, AppState>> = Router::new()
    .route("/account", get(account).post(update_account))
    .gate(AuthGate::authenticated());
let pages = stack
    .guarded(pages)
    .csrf(CsrfConfig::new(csrf_key))
    .sessions(sessions, SessionPrincipals::session())?;

// Outside the session: a webhook and a health check.
let open: Router<Stacked<Sessionless, AppState>> = Router::new()
    .route("/hooks/payments", post(payment_hook))
    .route("/health", get(health));

let served = stack.edge(pages.merge(open)).serve();
axum::serve(listener, served.into_make_service()).await?;
# Ok(())
# }
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
# let mut guest = Curl::new(listener.local_addr()?);
# let calls = async {
#     assert_eq!(guest.get("/account").await?.status, 401, "the gate");
#     assert_eq!(guest.post("/account", "").await?.status, 403, "CSRF, outside the gate");
#     assert_eq!(guest.post("/hooks/payments", "").await?.status, 200);
#     assert_eq!(guest.get("/health").await?.status, 200);
#     Ok(())
# };
# tokio::select! { ended = run(listener) => ended, called = calls => called }
# }
```

Three steps, always in this order:

1. **Routes, typed by their level.** A router's state names the level its
   routes stand at. Handlers read your state with `App<T>`, where plain axum
   reads `State<T>`.
2. **Assemblies.** A router inside the session reaches the edge through a
   session assembly (`guarded(..)` or `session_without_csrf(..)`), whose
   `sessions(..)` applies the `Sessions` and gives back a sessionless
   router. A router of machine callers reaches it through its check
   (`service_secrets(..)`, `bearer_tokens(..)`, `workloads(..)`), which gives
   back a sessionless router too. Sessionless routers merge freely.
3. **The edge.** `AuthStack::edge` takes the sessionless router, and
   `EdgeAssembly::serve` returns the only thing a server can run.
   `Served::into_make_service` hands the edge each connection's peer, so
   every request has a client address.

`sessions(..)` refuses a session or CSRF setting no browser honours (a
`__Host-` cookie without `Secure`, `SameSite=None` without `Secure`) with
`StackError`, naming the setting, once, at start-up.

## The order, outer to inner

A request to a route of the guarded assembly meets, in order:

| # | Layer | Put something here with | A gate here reads |
|---|---|---|---|
| 1 | Your outermost layers | `Served::layer` | nothing of the stack's |
| 2 | The address layer: resolves the client address | `Edge::new`, `Edge::with_peer`, `Edge::unix` or `Edge::supplied` | (none: no gate stands here) |
| 3 | The edge slot | `EdgeAssembly::gate`, `EdgeAssembly::layer` | the address; the certificate chain on an edge with a certificate source |
| 4 | The request id | `Edge::request_ids` | |
| 5 | The trace context | `Edge::trace_context` | |
| 6 | Layers on the sessionless router | `Router::layer` before `AuthStack::edge` | (axum's layers; they see the request id and the trace context) |
| 7 | The session layer | `sessions(..)` | |
| 8 | The guarded slot, typed at `BeforeCsrf` | `GuardedAssembly::gate`, `GuardedAssembly::layer` | the session, read only, and everything outside it |
| 9 | CSRF | `GuardedAssembly::csrf` | |
| 10 | Gates on the routes | `.gate(..)`, `.gate_routes(..)` | everything outside them |
| 11 | The handler | | everything outside it |

A route of `session_without_csrf(..)` meets the same layers without 9, with
its slot (`SessionOnlyAssembly::gate`) at its own level. A sessionless route
meets 1 to 6 and its own gates. A machine caller's route meets 1 to 6, its
check, then its own gates.

The address is outside everything else because the audit record, the rate
limiter, the device fingerprint and the login throttle all read it. A
request on a listener whose connections carry no peer address (a Unix
socket) that the proxy did not label is refused with 400 at 2, before
anything else runs, with a body naming the missing header.

A tower layer that should see the request id and the trace context
(tower-http's `TraceLayer`, a correlation layer) goes at 6. One that should
run before the address is resolved goes at 1, and reads none of the
stack's values.

## The levels

Each level is a type of `axess::level`, with no value outside axess. The
extractors read at a level are those its layers guarantee:

| Level | Routes made by | Read there, beside the sessionless reads |
|---|---|---|
| `Sessionless` | any router outside an assembly; `AuthStack::edge` takes it | `ClientAddress`, `RequestAudit`, `App<T>`; `AssignedRequestId`, `Traceparent` and `PeerCertificates` on an edge that carries them |
| `BeforeCsrf` | none: the guarded assembly's slot alone | `ReadOnlySession`, `AuthPrincipal`, `AuthHumanPrincipal`, `AuthWorkloadPrincipal` |
| `SessionOnly` | `AuthStack::session_without_csrf` | as `BeforeCsrf`, and `AuthSession` |
| `Guarded` | `AuthStack::guarded` | as `SessionOnly`, and `CsrfFormToken`, `CsrfTokenIssuer` |
| `level::ServiceSecret` | `AuthStack::service_secrets` (feature `service-secret`) | `ServiceSecretCaller` |
| `level::Bearer` | `AuthStack::bearer_tokens` (feature `bearer`) | `BearerWorkload` |
| `level::Workload` | `AuthStack::workloads` | `AuthWorkloadPrincipal`, `AuthPrincipal` |

The bounds have names, so an extractor of your own can say what it needs:
`InSession` (the three levels inside the session), `SessionWritable`
(`SessionOnly` and `Guarded`; `SessionState` is the state bound of an
extractor that takes `AuthSession`), `InCsrf` (`Guarded`), `HasPrincipals`
(the session levels and `level::Workload`) and `OutsideSession`. A gate on
the wrong router fails with a message that names the level and where the
value is read. A handler fails as axum refuses any handler whose extractor
its router's state cannot give, and `#[axum::debug_handler]` names the
extractor.

## The edge

`Edge` fixes where a request's client address comes from and which
request-scoped values the stack carries.

- **The address.** `Edge::new(proxies)` serves TCP connections
  (`SocketAddr` connect info): the forwarded chain the trusted proxies
  vouch for, else the peer. `Edge::with_peer` does the same over a
  connect-info type of yours, such as one a TLS acceptor fills.
  `Edge::unix` serves a Unix socket and needs
  `TrustedProxies::private_transport()`. `Edge::supplied` takes the address
  from a function of yours, for a front end whose header axess does not
  parse; what it answers is trusted as written. *Cookies, fingerprinting,
  hijack detection* covers the trusted-proxy walk.
- **The IPv6 grouping.** `Edge::ipv6_grouping` sets how many leading bits
  of an IPv6 address name one client, 32 to 64 (`Ipv6Grouping::new`), a
  /64 by default. It travels with the resolved address, and the rate
  limiter, the login throttle and the default device fingerprint all key an
  IPv6 client on that prefix (*Rate limiting*).
- **Request ids and the trace context.** `Edge::request_ids` (feature
  `request-id`) and `Edge::trace_context` (feature `trace-context`) add
  their layers; a handler reads them as `AssignedRequestId` and
  `Traceparent`, which compile only under an edge that carries them. The
  example below the list reads both.
- **Certificates.** Under the `mtls` feature, `Edge::peer_certificates`
  reads the chain a TLS acceptor in this process recorded, and
  `Edge::supplied_certificates` parses the header of a terminator in front.
  `PeerCertificates` compiles only under such an edge. *Behind an mTLS
  terminator* covers both.

An edge that numbers its requests and starts a trace for each, and a
handler that reads both:

```rust
use axess::client_address::TrustedProxies;
use axess::request_id::{AssignedRequestId, RequestIdConfig};
use axess::trace_context::{TraceContextConfig, Traceparent};
use axess::{AuthStack, Edge};
use axum::{Router, routing::get};
# use axum::{body::Body, http::Request};
# use tower::ServiceExt;

async fn which(id: AssignedRequestId, trace: Traceparent) -> String {
    format!("{id} {}", trace.trace_id())
}

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
let edge = Edge::new(TrustedProxies::loopback_only())
    .request_ids(RequestIdConfig::default())
    .trace_context(TraceContextConfig::new());
let served = AuthStack::new((), edge)
    .edge(Router::new().route("/which", get(which)))
    .serve();
# let app = served.into_test_router(([127, 0, 0, 1], 40_000).into());
# let theirs = "4bf92f3577b34da6a3ce929d0e0e4736";
# let asked = Request::get("/which").header("traceparent", format!("00-{theirs}-00f067aa0ba902b7-01"));
# let answer = app.oneshot(asked.body(Body::empty())?).await?;
# let id = answer.headers()["x-request-id"].to_str()?.to_owned();
# let traceparent = answer.headers()["traceparent"].to_str()?.to_owned();
# let body = axum::body::to_bytes(answer.into_body(), 1024).await?;
# let (read_id, trace) = std::str::from_utf8(&body)?.split_once(' ').ok_or("two values")?;
# assert_eq!((read_id, id.len()), (id.as_str(), 36));
# assert_eq!(traceparent.split('-').nth(1), Some(trace));
# assert_ne!(trace, theirs, "the caller's trace is not joined");
# Ok(())
# }
```

The response carries the id as `x-request-id` and the trace as
`traceparent`. The edge starts a trace of its own even for a request that
names one, since an inbound header is the caller's claim;
`TraceContextConfig::trust_inbound(true)` joins the caller's trace, for a
service behind an edge that vetted the header.

## Session assemblies

`AuthStack::guarded` takes the routes of `Guarded`, and its type holds
the steps in order: device keys, if the assembly mounts them (below); then
CSRF (`GuardedAssembly::csrf`), which the type requires before the slot and
the sessions; then gates and layers in its slot, between the session and
CSRF; then `GuardedAssembly::sessions`, with the `Sessions` and the
`SessionPrincipals` the principal extractors resolve through.

`AuthStack::session_without_csrf` takes the routes of `SessionOnly`, inside
the session with CSRF opted out by name. No default leads there. It suits
routes whose writes come from somewhere a CSRF token cannot ride: a JSON
API called by `curl`, a provider's cross-site callback, a page's own script
whose writes a same-origin check holds instead.

Either assembly mounts device keys (feature `device-keys`) with
`device_keys(keys, f)`, the two key routes among its routes behind the rate
limiter `f` puts in front of them, or with no limit by name
(`device_keys_without_rate_limit`). Another assembly over the same session
store holds its sessions to the same keys with
`device_keys_without_routes(keys)`. The guarded assembly takes each of the
three before `csrf`: `.device_keys(keys, f).csrf(config)` compiles, and
`.csrf(config).device_keys(keys, f)` does not. An assembly held to keys
takes only sessions given a device resolver. *Design: device-bound
sessions* covers the routes and the policies.

A sessionless router merged with the router `sessions(..)` returns stands
outside the session and CSRF, as a webhook or a static asset should.

## Gates

A gate is what a router runs before its handlers, typed by the level it
stands at:

- a function of yours, as axum's `from_fn` middleware is: `gate_fn(f)`, or
  `gate_fn_with_state(state, f)` when the gate needs dependencies of its
  own, which `f` reads as `GateState<T>`;
- a decision on the session: `AuthGate::authenticated`, `AuthGate::live`
  (which also asks the session registry), `AuthGate::partial` and
  `AuthGate::predicate`;
- an authorization decision: the gate `require_authz!` builds (*Entity
  providers and request context*);
- a rate limiter (*Rate limiting*).

`AuthGate`, `gate_fn`, `require_authz!` and `route_gate!` are at the root of
the facade (`use axess::{AuthGate, require_authz};`).

`.gate(..)` attaches one around every route of a router and its fallback;
`.gate_routes(..)` around its routes only. `use axess::prelude::*;` brings
both in for routers and method routers, and `.gate(..)` for a single
handler: `post(create.gate(g))` wraps that handler alone. Gates attached
one after another nest as axum's layers do: the one attached last is the
outermost and runs first. So `.gate(limiter).gate(auth)` counts only the
requests `auth` admits.

A gate wraps the routes, methods and fallback the router holds when it is
attached, as axum's `layer` and `route_layer` do. A route added, merged or
nested after the call is served without it, and so is a method added to a
method router after the call. Attach a gate after the last route it is
meant to cover:

```rust
# use axess::prelude::*;
# use axess::{AuthGate, InMemoryBackend, MemorySessionStore, testing::test_signing_key};
# use axess_check_book::setup::{production::Client, sessions::{application, serve}};
# use axum::{Router, http::Method, routing::get};
# async fn list_users() {}
# async fn read_audit() {}
# async fn list() {}
# async fn create() {}
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
// Both routes are gated.
let admin = Router::new()
    .route("/users", get(list_users))
    .route("/audit", get(read_audit))
    .gate(AuthGate::authenticated());

// `/audit` is NOT gated: it was added after the gate.
let leaky = Router::new()
    .route("/users", get(list_users))
    .gate(AuthGate::authenticated())
    .route("/audit", get(read_audit));

// On a method router: `post(create)` is gated here, and would not be in
// `get(list).gate(g).post(create)`.
let g = AuthGate::authenticated();
let orders = get(list).post(create).gate(g);
# let late = get(list).gate(AuthGate::authenticated()).post(create);
# let routes = Router::new().route("/orders", orders).route("/late", late);
# let state = application(InMemoryBackend::new());
# let sessions = state.authn.sessions(MemorySessionStore::new(), test_signing_key(1))?;
# let app = serve(routes.nest("/admin", admin).nest("/leaky", leaky), state, sessions)?;
# let mut guest = Client::at(&app, "203.0.113.7");
# for (method, path, status) in [
#     (Method::GET, "/admin/users", 401),
#     (Method::GET, "/admin/audit", 401),
#     (Method::GET, "/leaky/users", 401),
#     (Method::GET, "/leaky/audit", 200),
#     (Method::POST, "/orders", 401),
#     (Method::POST, "/late", 200),
# ] {
#     assert_eq!(guest.status(method, path, "").await?, status, "{path}");
# }
# Ok(())
# }
```

A gate is not a tower layer, so it cannot be handed to `Router::layer`,
or attached anywhere else its level is unknown. An authorization gate whose
resource id is a path placeholder (`Document:{id}`) attaches through
`route_gate!`, which checks the placeholder against the route's path where
the route is written. Where the placeholder comes from a `nest` prefix
(`{tid}` in `nest("/tenants/{tid}", routes)`), the path inside the nest
lacks it, so `route_gate!` refuses it; attach that gate to the method
router with `MethodGates::gate_unchecked_path`, which wraps every method
and the 405 fallback as `.gate(..)` does but checks nothing at compile
time. A request whose matched route lacks the parameter is refused with
403 and an audited denial (`invalid_resource`), and an error line names
the route template and the parameter.

`.gate(..)` on a method router wraps its 405 answer as well: a request with
a method the route does not serve meets the gate first. A gate function of
yours that extracts a request value (a `Path`, a header) answers what your
function answers when the value is missing, as in plain axum; attach such
a gate per method or with `.gate_routes(..)`, where every request it sees
matched a route.

## Machine callers

Routes that a machine calls stand under a check that proves the caller, at
a level of their own: `AuthStack::service_secrets` (a shared secret),
`AuthStack::bearer_tokens` (a bearer token) and `AuthStack::workloads` (a
workload principal its `WorkloadSteps` resolve). Each reads the caller its
check proves, and only there, and a rate limiter keyed on that caller
(`by_service_caller`, `by_bearer_workload`, `by_workload`) attaches there
alone. With bearer tokens:

```rust
use axess::AuthStack;
use axess::bearer::{BearerTokenCheck, BearerWorkload};
use axum::{Router, routing::{get, post}};
# use axess::testing::test_edge;
# use axess_check_book::setup::production::{Client, bearer_issuer};
# use axum::http::Method;
# async fn health() {}

async fn submit(workload: BearerWorkload) -> String {
    format!("queued for {}", workload.subject())
}

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let stack = AuthStack::new((), test_edge());
# let (config, token) = bearer_issuer("example-api");
// `config` is a `BearerConfig`: the issuers trusted, with their keys.
let jobs = Router::new().route("/jobs", post(submit));
let jobs = stack.bearer_tokens(BearerTokenCheck::new(config), jobs);
let served = stack
    .edge(jobs.merge(Router::new().route("/health", get(health))))
    .serve();
# let app = served.into_test_router(([203, 0, 113, 7], 40_000).into());
# let (_, forged) = bearer_issuer("example-api"); // by another key
# for (token, status) in [(token, 200), (forged, 401), (String::new(), 401)] {
#     let bearer = format!("Bearer {token}");
#     let mut caller = Client::at(&app, "203.0.113.7").with_header("authorization", &bearer);
#     assert_eq!(caller.status(Method::POST, "/jobs", "").await?, status, "{token}");
# }
# let mut nobody = Client::at(&app, "203.0.113.7");
# assert_eq!(nobody.status(Method::POST, "/jobs", "").await?, 401);
# assert_eq!(nobody.status(Method::GET, "/health", "").await?, 200);
# Ok(())
# }
```

A token the check refuses, and a request with none, are answered 401;
`Option<BearerWorkload>` admits the second.

Each check covers the fallback of its routes too, and where neither router
of a `merge` sets a fallback, axum keeps the fallback of the router merged
in. So in `public.merge(machine)` a path no route matches meets the
machine routes' check, and may be answered 401 where the application would
answer 404. Merge the application's other routes into the sealed router
(`machine.merge(public)`), or give them a fallback of their own.

## Application state

`AuthStack::new` takes your state. A handler reads it, or any part of it
that implements `FromRef`, with `App<T>`; axum's `State<T>` reads only what
implements `FromRef<Stacked<..>>`. A gate sees no application state: what a
gate needs, it holds through `gate_fn_with_state`, and the authorization
gates hold their policy store and providers in the `AuthzGates` they were
built from.

## What no type can say

The stack makes a missing layer a compile error where a type can say what
is missing. A few branches stay decided at run time:

- **A layer of yours that rebuilds the request.** A tower layer between two
  of the stack's that builds a new request in place of the one it was
  given, without carrying over what the stack attached, leaves the readers
  inside it nothing: they answer 500 (CSRF refuses with 403) and log an
  error naming the cause.
  Layers that pass the request on, as tower-http's do, are safe anywhere.
- **A gate function's own extractions**, as above.
- **A per-user limiter attached directly.** `by_user` and `by_tenant`
  attached with no authenticating gate outside them count an anonymous
  caller per client address, with one error line per route.
  `AuthGate::authenticated().then(limiter)` makes the key certain.
- **A key of your own** read with `by_key` outside the session (*Rate
  limiting*, "Keys of your own").
- **The named opt-outs:** `session_without_csrf`, `Edge::supplied`,
  `Edge::supplied_certificates`, `device_keys_without_rate_limit` and
  `AuthnService::without_client` do what their names say.

## In tests

Under the `testing` feature, `Served::into_test_router(peer)` gives back a
router a test can call with `tower::ServiceExt::oneshot`, with `peer` as
the connect info of every request that carries none of its own, and
`axess::testing::test_edge()` is an edge for it. A guarded assembly built
with `csrf_with_test_presenter` presents a CSRF token on each unsafe request
as a browser would, so a test can post without fetching one first.

## Further reading

*Getting started* builds the smallest stack that logs someone in.
*Session lifecycle and crypto envelope* covers what the session layer does
per request. *Rate limiting* covers each limiter key and where it may
attach. *Inbound: JWT-SVID* and *Inbound: mTLS-SVID* cover the workload
routes, and *Behind an mTLS terminator* the certificate sources. The
migration page *0.20.0 to 0.21.0* maps each 0.20 layer to its place here.
