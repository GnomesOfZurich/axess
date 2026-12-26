# Rate limiting

A rate limiter caps how many requests a caller may make per unit of time.
The lockout policy catches failed credentials against one account; the
rate limiter catches volume spread across many accounts. This chapter
covers `RateLimiter`, whose constructor fixes what it counts against and
so where it may attach, the per-account login limit, tuning per endpoint,
and the metrics it reports.

## What it stops

- **Credential stuffing.** Each attempt fails on its own credentials, so
  no single account locks, but the aggregate rate is far above normal. A
  limit on the login route keyed on the client address cuts it to a
  trickle.
- **Account enumeration.** Probing signup for taken names. The limit caps
  the rate; answering both cases with the same shape makes it
  impractical.
- **Forwarded stolen cookies.** A captured session cookie sent through
  many connections to evade fingerprint checks. A limiter keyed on the
  user (`by_user`) sees the volume.
- **Runaway workloads.** A workload in a tight loop is stopped before it
  overwhelms the service.

## Configuring the limiter

### The limiter

A limiter is built from a `RateLimitConfig` by the constructor that names its
key, and attached as a gate:

```rust
use axess::prelude::*;
use axess::{RateLimitConfig, RateLimiter};
use axum::{Router, routing::post};
use std::time::Duration;
# use axess_check_book::setup::production::{Client, behind_proxy};
# use axum::http::Method;
# async fn signup() {}
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {

let per_client = RateLimiter::by_client_address(
    RateLimitConfig::builder()
        .max_requests(10)
        .window(Duration::from_secs(60))
        .build(),
);
let routes = Router::new()
    .route("/signup", post(signup))
    .gate_routes(per_client);
# let app = behind_proxy(routes);
# for address in ["203.0.113.7", "203.0.113.8"] {
#     let admitted = Client::at(&app, address).admitted(Method::POST, "/signup").await?;
#     assert_eq!(admitted, 10, "each address has a budget of its own");
# }
# Ok(())
# }
```

The configuration says "ten requests per minute"; the constructor says
per what, here the client address the edge resolved. Past the limit,
requests get 429 (`Too Many Requests`) with `Retry-After`. The
configuration holds the limit, the window, `Retry-After`, the clock, the
random source of the log fingerprints and, through `with_metrics`, the
metric sinks; `max_requests()` and `window()` read the two numbers back.
The examples below write `per_minute(10)` for the configuration above.

**Window.** A sliding-window counter. Each key keeps its admitted count
for the current fixed window and the one before. A request is admitted
when the previous count, weighted by how much of it still overlaps the
trailing window, plus the current count is under `max_requests`. A burst
across a window boundary gets no second allowance at once: at five per
minute, five requests at the end of one minute are followed by a refusal,
not five more. The allowance comes back evenly over the next minute, so the
sixty seconds that begin with such a burst can hold ten requests: twice the
limit, and never more. Where no sixty seconds may hold more than five, set
`max_requests` to two. `Retry-After` is the whole seconds until a request
would be admitted.

**Keys.** Keys are bounded so no caller controls how many buckets exist.
Every key starts with its kind (`ip:`, `user:`, `login:`), so a value a caller chooses,
such as a login name, can never equal a sentinel or another kind's key. A key
longer than 187 bytes is cut to a fixed 256 bytes ending in a digest of the
whole, so long identifiers that share a prefix keep separate buckets and no
uncut key can be crafted to equal a cut one. An IPv6 client is keyed by its
prefix under the stack's IPv6 grouping: a /64 unless the edge sets another. An
address that carries an IPv4 client (NAT64 `64:ff9b::/96`, IPv4-translated,
IPv4-compatible, 6to4 or Teredo) is keyed and grouped as that IPv4 client, as
the login throttle keys it, so each client behind one translator or relay has
its own bucket. An address under the locally used NAT64 prefix
(`64:ff9b:1::/48`) is keyed whole. `by_header` maps a user's header values
onto 16 sub-buckets, so one authenticated user cannot fill the table by
sending distinct values. An authenticated user who sends no header, or one
that is not text, holds one further fixed slot of their own. Each of the 17
has the whole limit, so a user who varies the header gets up to 17 times
`max_requests`: add `by_user` where the user as a whole needs a limit. A
request with no
authenticated user is keyed on its client address, as `by_user` keys one.

**IPv6 grouping.** One value, set on the edge with `Edge::ipv6_grouping`
and built with `Ipv6Grouping::new`, which refuses a prefix outside 32 to
64 bits. The login throttle and the default device fingerprint read the
same value, so the limiter, the throttle and the fingerprint agree on
who one client is. Where clients get shorter prefixes (a /56 on home
broadband, a /48 for a site), a grouping of that length stops one client
spreading over every /64 it holds; everyone behind the prefix then
shares one budget.

**Unreadable keys.** A served request always carries the resolved client
address and its connection's peer, so no limiter answers 500 for a
missing address. A key the limiter cannot read
from the request (a user- or header-keyed limiter attached where a guest may
reach it, a login whose body names no identifier) falls into a per-address
bucket, keyed on the resolved client address under an `anon:` prefix: behind
a proxy, one bucket per client, never one per proxy.

**Prefix budget.** A /64 per client still lets one IPv6 allocation mint
65,536 buckets in a /48. Each IPv4 /24, and each IPv6 prefix 16 bits
shorter than the grouping (a /48 under the default), therefore holds at most
1,024 live buckets; a further client of that prefix shares the prefix's
overflow bucket and is limited together with the other overflow clients. The
prefix budget is a fixed constant. A very large site (a university behind one
/48) can be squeezed into the overflow bucket by its own scale; where that
matters, key on something the site controls (`by_user`) instead of its
address. The budget does not stop an attacker who holds many separate groups
(under the default grouping, an IPv6 /40 holds 256 /48s, and 256 full budgets
of 1,024 buckets are exactly the hard cap of 262,144 buckets), so once the
table is three quarters full a new address folds into its prefix's overflow
bucket instead of taking a slot, and a client in an unrelated prefix is still
admitted. The hard cap stays as the last bound, and a caller who holds a whole
IPv6 /32 can reach it, since the overflow bucket of each of its 65,536 /48s
takes a slot too: every client without a bucket then gets 429 until buckets
expire, so limit such a flood in front of the application.

**Login identifiers** are chosen by unauthenticated callers, so once the table is
three quarters full a new identifier folds into one of 1,024 overflow
buckets, picked by a digest of the identifier, instead of taking a slot.
The bucket depends on the identifier alone, never on where the request came
from, so every origin that names one account draws on the same budget and
the limiter works the same whatever address the edge resolved. Identifiers
that already have a bucket keep it.
The overflow buckets are shared by every origin, so an attacker who fills the
table and then drains them limits new identifiers for everyone: that is the
cap's own alarm, and the signal to raise the cap or find the source.

**Logs.** The debug log for a refused request carries a short fingerprint of the key,
not the key. It is an HMAC under a random key drawn when the limiter is built
(from the `SecureRng` given to the builder, the system generator by default),
so a log line cannot be matched against a dictionary of email addresses, and
two limiters fingerprint the same key differently.

**`x-ratelimit-remaining`** is sent only when the
bucket belongs to the caller (an address, a user, a header slot). A
login-identifier, tenant or shared bucket is drawn on by other people, and its
remaining count would tell the caller how many attempts other people made, so it is
left out; so is the count of a group's overflow bucket, which an address draws
on once its /24 or IPv6 group holds its budget of buckets.

**Clock steps.** A clock that steps backwards does not strand buckets: a bucket whose window
starts in the future is re-anchored at the next sweep and ages out two windows
later.

**Storage.** The buckets live in this process, in a table split into 16 to 64 shards by
a keyed hash of the bucket key, each behind its own lock: requests for
different keys rarely wait for each other, and an expiry sweep holds one shard
at a time. A key is written into a fixed buffer, so writing the key of a
request whose bucket exists and finding the bucket allocate nothing; the
login-identifier limiter still normalises the identifier it reads into a new
string first.

The buckets cannot live anywhere else. With N instances, each enforces
the limit on its own, so a caller spread across them gets N times the
budget. Put the distributed limit at the gateway, on a shared store
(Valkey, Redis or the ingress's own). Use this limiter for the
per-process defence: the burst that would exhaust a connection pool, the
per-username budget that stops a lockout attack.

### What a limiter keys on

The key is what the rate limiter counts against, and the constructor names
it. There is no `new`: each key is its own constructor, and its type says
where it may attach, so a limiter that could not read its key at a level does
not compile there.

| Constructor | Keys on | Attaches |
|---|---|---|
| `RateLimiter::by_client_address(cfg)` | the client address the edge resolved | at any level, under any edge |
| `RateLimiter::by_peer(cfg)` | the IP address of the connection's peer | at any level, under an edge whose peer has one |
| `RateLimiter::by_user(cfg)`, `by_tenant(cfg)` | the signed-in user, or its tenant | inside an authenticating gate with `.then(..)`, or directly at a level inside the session |
| `RateLimiter::by_header(cfg, name)` | the signed-in user and a slot the header selects | as `by_user` |
| `RateLimiter::by_key(cfg, f)` | what `f` answers for the request | at the level `f` names |
| `RateLimiter::by_login_identifier(cfg, body_limit)` | the identifier the login handler's own value names | a login handler, with `limit_logins` |
| `RateLimiter::by_service_caller(cfg)` | the name the caller's secret was configured under | the routes of `stack.service_secrets(..)` |
| `RateLimiter::by_bearer_workload(cfg)` | the bearer token's issuer and subject | the routes of `stack.bearer_tokens(..)` |
| `RateLimiter::by_workload(cfg)` | the resolved workload's tenant and id | the routes of `stack.workloads(..)` |

`by_client_address` is the one to use behind a proxy: it reads the address
the stack's edge resolved and consults no header, so a caller cannot pick its
own bucket. `by_peer` keys on the connection's peer, which behind a proxy is
the proxy: one bucket for all its clients.

The edge needs the trusted proxies named. Managed front ends publish
their ranges and a sidecar is loopback, but a rotating range must be kept
in sync, and a stale one resolves every request to the proxy. The
alternative, `TrustedProxies::private_transport()`, asserts that nothing
reaches the process except through the deployment's own infrastructure.
It does not go stale but is weaker: a direct caller has its headers
believed in full, so check the listener is unreachable. No limiter
believes `X-Real-IP` or the leftmost `X-Forwarded-For` entry on its own;
rotating either would mint a fresh bucket per request.

`by_user` catches a per-user runaway loop, `by_tenant` a per-tenant one,
which is as often a noisy neighbour as an attack. Both key on the principal,
so each attaches where one is known:

```rust
# use axess::prelude::*;
# use axess::{AuthGate, RateLimiter};
# use axess_check_book::setup::production::{Client, per_minute, two_tenants};
# use axum::{Router, http::Method, routing::{get, post}};
# async fn get_data() {}
# async fn update_profile() {}
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
// Strict: inside the gate that admitted a signed-in session, keyed on the
// session it admitted. A guest never reaches the limiter.
let api = Router::new()
    .route("/data", get(get_data))
    .gate_routes(AuthGate::authenticated().then(RateLimiter::by_user(per_minute(60))));

// Direct: where the type cannot say every caller is signed in. A guest is
// limited per client address, and an error is logged once per route.
let page = post(update_profile.gate(RateLimiter::by_user(per_minute(10))));
# let app = two_tenants(api.route("/profile", page))?;
# for person in ["acme/alice", "acme/bob"] {
#     let mut client = Client::signed_in(&app, person).await?;
#     assert_eq!(client.admitted(Method::GET, "/data").await?, 60, "{person}");
#     assert_eq!(client.admitted(Method::POST, "/profile").await?, 10, "{person}");
# }
# let mut guest = Client::at(&app, "203.0.113.7");
# assert_eq!(guest.status(Method::GET, "/data", "").await?, 401);
# assert_eq!(guest.admitted(Method::POST, "/profile").await?, 10);
# Ok(())
# }
```

The other keys attach the same way. They differ in who shares a budget:

```rust
# use axess::prelude::*;
# use axess::{AuthGate, RateLimiter};
# use axess_check_book::setup::production::{Client, per_minute, two_tenants};
# use axum::{Router, http::{HeaderName, Method}, routing::get};
# async fn page() {}
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
// Everybody of one tenant shares 100 requests a minute.
let per_tenant = AuthGate::authenticated().then(RateLimiter::by_tenant(per_minute(100)));
// Each of a user's devices has 30, as far as the header tells them apart.
let device = HeaderName::from_static("x-device");
let per_device = AuthGate::authenticated().then(RateLimiter::by_header(per_minute(30), device));
// Everybody behind one proxy shares 300, whatever address each calls from.
let per_peer = RateLimiter::by_peer(per_minute(300));

let routes = Router::new()
    .route("/export", get(page).gate(per_tenant))
    .route("/sync", get(page).gate(per_device))
    .route("/status", get(page).gate(per_peer));
# let app = two_tenants(routes)?;
# let mut alice = Client::signed_in(&app, "acme/alice").await?;
# let mut bob = Client::signed_in(&app, "acme/bob").await?;
# let mut carol = Client::signed_in(&app, "other/carol").await?;
# assert_eq!(alice.admitted(Method::GET, "/export").await?, 100);
# assert_eq!(bob.admitted(Method::GET, "/export").await?, 0, "alice used the tenant's");
# assert_eq!(carol.admitted(Method::GET, "/export").await?, 100, "another tenant");
# for device in ["web", "mobile"] {
#     let mut client = Client::signed_in(&app, "acme/alice").await?.with_header("x-device", device);
#     assert_eq!(client.admitted(Method::GET, "/sync").await?, 30, "{device}");
# }
# let (mut one, mut two) = (Client::at(&app, "203.0.113.7"), Client::at(&app, "203.0.113.8"));
# assert_eq!(one.admitted(Method::GET, "/status").await?, 300);
# assert_eq!(two.admitted(Method::GET, "/status").await?, 0, "behind the same proxy");
# Ok(())
# }
```

`then` exists only on a gate that proves a signed-in principal:
`authenticated()`, `live(v)` and the authorization gate. One limit sits on
one key; layering two concerns means two limiters, which keeps each budget
legible on its own.

#### The login limit

Per-address limits alone do not defend a login route: an attacker spread
across many addresses stays under each budget while hammering one
username, which under a lockout policy locks that account out. Keying on
the submitted identifier bounds attempts per account, wherever they come
from.

The identifier is the one the login handler's own body value names. The
handler takes its body as `LimitedLogin<Json<T>>` or `LimitedLogin<Form<T>>`,
`T` naming its identifier through `LoginIdentified`, and is routed with
`limit_logins`. The body is read once, by the handler's own extractor, so the
limit counts exactly the name the handler logs in:

```rust
use axess::prelude::*;
use axess::authn::{FactorOutcome, RequestAudit};
use axess::{App, AuthSession, LimitedLogin, LoginIdentified, RateLimiter};
use axum::{Json, http::StatusCode, routing::post};
use std::borrow::Cow;
# use axess::{MemorySessionStore, testing::test_signing_key};
# use axess_check_book::setup::production::{Client, per_minute};
# use axess_check_book::setup::sessions::{AppState, LoginError, application, backend, serve};
# use axum::{Router, http::Method};

#[derive(serde::Deserialize)]
struct LoginForm {
    username: String,
    password: String,
}

impl LoginIdentified for LoginForm {
    // What the handler logs in, as it passes it to its login call.
    fn login_identifier(&self) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed(&self.username))
    }
    // The store folds nothing beyond axess's own normalisation.
    fn fold(normalised: String) -> String {
        normalised
    }
}

async fn login_handler(
    session: AuthSession,
    audit: RequestAudit,
    App(state): App<AppState>,
    LimitedLogin(Json(form)): LimitedLogin<Json<LoginForm>>,
) -> Result<StatusCode, LoginError> {
    let service = state.authn.with_audit_context(audit);
    let login = service
        .login_with_password(&form.username, "acme", &form.password, &session)
        .await?;
    Ok(match login {
        FactorOutcome::Authenticated => StatusCode::NO_CONTENT,
        // The page asks for the next factor.
        FactorOutcome::FactorRequired(_) => StatusCode::ACCEPTED,
        // The same for an unknown name and a wrong password.
        _ => StatusCode::UNAUTHORIZED,
    })
}

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
// Three attempts a minute per account, from every address together. The
// body is held to 16 KiB.
let per_login = RateLimiter::by_login_identifier(per_minute(3), 16 * 1024);
let login = post(login_handler.limit_logins(per_login))
    .gate_routes(RateLimiter::by_client_address(per_minute(10)));
# let state = application(backend());
# let sessions = state.authn.sessions(MemorySessionStore::new(), test_signing_key(1))?;
# let app = serve(Router::new().route("/login", login), state, sessions)?;
# for (address, username, password, status) in [
#     ("203.0.113.1", "alice", "Sample2+", 204),
#     ("203.0.113.2", "ALICE", "wrong", 401),
#     ("203.0.113.3", " al\u{200b}ice", "wrong", 401),
#     ("203.0.113.4", "alice", "Sample2+", 429),
#     ("203.0.113.4", "nobody", "wrong", 401),
# ] {
#     let mut client = Client::at(&app, address).with_header("content-type", "application/json");
#     let form = serde_json::json!({ "username": username, "password": password });
#     let answer = client.status(Method::POST, "/login", form.to_string()).await?;
#     assert_eq!(answer, status, "{username} from {address}");
# }
# Ok(())
# }
```

Past the account's limit the request is answered 429 and the handler does
not run. Call `limit_logins` before any `.gate(..)` on the handler, so every
gate stands outside the limit.

The identifier is normalised first (Unicode NFKC, lower case, zero-width and
other invisible format characters removed), so `Alice`, `alice` and a
spelling with a hidden character share a bucket. A store that folds more
than that (the dots of an address's local part, say) folds in `fold`, which
receives the normalised identifier and never the raw text. A compatibility
dot or at sign is a plain one by then, so every spelling the store folds is
one bucket:

```rust
# use axess::LoginIdentified;
# use std::borrow::Cow;
#[derive(serde::Deserialize)]
struct EmailLogin {
    email: String,
    password: String,
}

impl LoginIdentified for EmailLogin {
    fn login_identifier(&self) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed(&self.email))
    }
    fn fold(normalised: String) -> String {
        match normalised.rsplit_once('@') {
            Some((local, domain)) if local.contains('.') => {
                let mut folded = String::with_capacity(normalised.len());
                folded.extend(local.split('.'));
                folded.push('@');
                folded.push_str(domain);
                folded
            }
            _ => normalised,
        }
    }
}

assert_eq!(EmailLogin::fold("a.li.ce@example.org".into()), "alice@example.org");
assert_eq!(EmailLogin::fold("alice@example.org".into()), "alice@example.org");
```

Both items are required, so leaving the fold out does not compile. A body
extractor of your own that wraps one of these (a newtype that maps a
rejection) forwards both: `self.0.login_identifier()` and
`T::fold(normalised)`.

The password reset cooldown keys the normalised identifier as well, and
folds it only when told which login form folds it. Name the form with
`AuthnServiceBuilder::with_identifier_fold::<EmailLogin>()` and the cooldown
applies the same `fold`, so two spellings the store folds together earn no
second reset token inside the cooldown.

A form that is a serde map has no impl: axess cannot know which key is the
identifier. Wrap the map in a type of your own with `#[serde(transparent)]`,
which deserialises as the map does, and read the field from it:

```rust
# use axess::LoginIdentified;
# use std::{borrow::Cow, collections::HashMap};
#[derive(serde::Deserialize)]
#[serde(transparent)]
struct LoginFields(HashMap<String, String>);

impl LoginIdentified for LoginFields {
    fn login_identifier(&self) -> Option<Cow<'_, str>> {
        self.0.get("username").map(|name| Cow::Borrowed(name.as_str()))
    }
    fn fold(normalised: String) -> String {
        normalised
    }
}
# fn main() -> Result<(), serde_json::Error> {
# let named: LoginFields = serde_json::from_str(r#"{ "username": "alice", "password": "-" }"#)?;
# assert_eq!(named.login_identifier().as_deref(), Some("alice"));
# let unnamed: LoginFields = serde_json::from_str(r#"{ "password": "-" }"#)?;
# assert_eq!(unnamed.login_identifier(), None);
# Ok(())
# }
```

A request the limit cannot count on an account is limited per client
address, with one warning per route for each cause:

- the handler's extractor refuses the body (a media type it does not take, a
  body it cannot read, a field named twice in a derived form): the request
  then gets that extractor's own answer;
- a length limit trips while the body is read: the body is held to the
  constructor's `body_limit`, beneath any smaller `DefaultBodyLimit` the
  route sets, and a body over any length limit beneath the wrapper, its own
  or an outer one, is answered 413 with axum's text, whatever wraps the body;
- the value names no identifier: the handler then refuses it on its own
  terms.

A body whose `Content-Length` states more than `body_limit` is answered 413
before the extractor runs, as a length limit layer answers it, and draws on
no bucket: refusing it reads nothing.

The extractor reads in `from_request` all of the body it reads, as `Form` and
`Json` do. A chunked body the extractor refuses on its head alone gets the
extractor's answer as well: 415 for a media type `Json` or `Form` does not
take, 400 for a multipart body without a boundary, and a `Form` on a `GET`
reads the query alone.

The 429 and the 413 are the wrapper's own answers, given whatever your
extractor's rejection would have been, so a newtype that maps its rejection to
a page of its own does not see them. Shape them outside the handler with
axum's `map_response` on the route, which sees them though the handler did
not run.

In a multi-tenant application scope the identifier to the login's tenant, so
the same address in two tenants is two buckets, and repeated logins naming
one account against another tenant cannot exhaust that account's budget in
its own. The tenant comes from the route or the host, never the body: the
function receives the request head and the route's parameters, the values the
handler's `Path` gets, and no body.

```rust
# use axess::prelude::*;
use arc_swap::ArcSwap;
use axess::{LoginKeyRequest, RateLimiter, authn::TenantId};
use std::{collections::HashMap, sync::Arc};
# use axess_check_book::setup::production::{Client, behind_proxy, login, per_minute};
# use axum::{Router, http::Method, routing::post};
# async fn load_tenants() -> Result<HashMap<Box<str>, TenantId>, std::io::Error> {
#     let host = |tenant: &str| format!("{tenant}.example.org").into_boxed_str();
#     Ok(["acme", "other"].map(|name| (host(name), axess::testing::tenant(name))).into())
# }

// One tenant per host, from a map the application holds and refreshes.
type Tenants = Arc<ArcSwap<HashMap<Box<str>, TenantId>>>;

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
let tenants: Tenants = Arc::new(ArcSwap::from_pointee(load_tenants().await?));
let per_login = RateLimiter::by_login_identifier_in_tenant(per_minute(5), 16 * 1024, {
    let tenants = Arc::clone(&tenants);
    move |req: &LoginKeyRequest<'_>| {
        req.host().and_then(|host| tenants.load().get(host.name()).copied())
    }
});
// A slug in the path, `/t/{tenant}/login` or `/org-{tenant}/login`:
//     move |req| req.path_param("tenant").and_then(|slug| tenants.load().get(slug).copied())
# let app = behind_proxy(Router::new().route("/login", post(login.limit_logins(per_login))));
# for host in ["acme.example.org", "other.example.org"] {
#     let mut client = Client::at(&app, "203.0.113.7").with_header("host", host);
#     assert_eq!(client.logins_admitted("/login", "alice").await?, 5, "{host}");
# }
# Ok(())
# }
```

A login whose tenant the function cannot name keys on the identifier alone,
one bucket across tenants, never per address: rotating addresses or hosts
does not buy a fresh budget. An application that refuses an unknown host
does it in a gate on the login handler after `limit_logins`, reading the host
through `Option<RequestHost>`, the same normalisation the function reads.
`path_param` answers `None` outside a matched route, and in a nested router's
own fallback it answers the prefix's parameters, as `Path` reads them. It
answers `None` for a name the route holds twice, as `/t/{tenant}` nested over
`/u/{tenant}` does, since your handler may read either value.

A function that reads the path itself, not a parameter, reads it as the
nested router sees it: `nest` strips a prefix of whole segments (`/acme`,
`/t/{tenant}`) from the URI its routes and layers see, and leaves the URI
whole under a prefix such as `/org-{tenant}`. Such a function reads the full
path from axum's `OriginalUri`, which the outermost router keeps on the
request before any nest strips it, or the login is routed at its full
template outside the nest:

```rust
# use axess::prelude::*;
# use axess::{LoginKeyRequest, RateLimiter, authn::TenantId};
# use axess_check_book::setup::production::{Client, behind_proxy, login, per_minute};
# use axum::{Router, extract::OriginalUri, routing::post};
# fn tenant_of_path(path: &str) -> Option<TenantId> {
#     path.split('/').nth(1).filter(|slug| *slug != "login").map(axess::testing::tenant)
# }
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
// Under `nest("/acme", ..)` the head's URI is `/login`; the path asked for
// is `/acme/login`. `tenant_of_path` is your lookup of its first segment.
let tenant = move |req: &LoginKeyRequest<'_>| {
    let head = req.head();
    let path = head.extensions.get::<OriginalUri>().map_or(head.uri.path(), |o| o.path());
    tenant_of_path(path)
};
let per_login = RateLimiter::by_login_identifier_in_tenant(per_minute(5), 16 * 1024, tenant);
# let login = Router::new().route("/login", post(login.limit_logins(per_login)));
# let app = behind_proxy(Router::new().nest("/acme", login.clone()).nest("/other", login));
# for path in ["/acme/login", "/other/login"] {
#     let mut client = Client::at(&app, "203.0.113.7");
#     assert_eq!(client.logins_admitted(path, "alice").await?, 5, "{path}");
# }
# Ok(())
# }
```

`ArcSwap` is the `arc-swap` crate's: a task of yours stores a fresh map when
the tenant table changes, and the function reads it with one lock-free load.

#### Callers that are not a session

A route that a service, a bearer token or a workload credential calls stands
under a check of its own, which the stack applies to its routes and which
proves the caller: `stack.service_secrets(check, routes)`,
`stack.bearer_tokens(check, routes)` and `stack.workloads(steps, routes)`.
Each of those levels has the limiter keyed on the caller its check proves,
and it attaches there and nowhere else. Where an authentication layer of your
own named a service or a workload as the user a limiter keyed on, run that
authentication as the level's check and key on its caller:

```rust
# use axess::prelude::*;
use axess::bearer::{BearerTokenCheck, BearerWorkload};
use axess::principal::AuthWorkloadPrincipal;
use axess::service_secret::{ServiceSecretCaller, ServiceSecretCheck};
use axess::{Presented, RateLimiter, WorkloadSteps};
# use axess::{AuthStack, testing::test_edge};
# use axess_check_book::setup::production::{Client, Mailer, bearer_issuer, behind_proxy};
# use axess_check_book::setup::production::{per_minute, svid_steps};
# use axum::{Router, http::Method, routing::{get, post}};

async fn bounce(caller: ServiceSecretCaller) -> String {
    caller.name()
}
async fn submit(workload: BearerWorkload) -> String {
    workload.subject()
}
async fn reports(workload: AuthWorkloadPrincipal) -> String {
    workload.service_name.to_string()
}
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let stack = AuthStack::new((), test_edge());
# let Mailer { secrets, signed, .. } = Mailer::new()?;
# let (bearer_config, token) = bearer_issuer("example-api");
# let (jwt_svid, svid) = svid_steps()?;

let machine = Router::new()
    .route("/webhooks/bounce", post(bounce))
    .gate(RateLimiter::by_service_caller(per_minute(60)));
let machine = stack.service_secrets(ServiceSecretCheck::signed(secrets, signed)?, machine);

let api = Router::new()
    .route("/jobs", post(submit))
    .gate(RateLimiter::by_bearer_workload(per_minute(60)));
let api = stack.bearer_tokens(BearerTokenCheck::new(bearer_config), api);

let services = Router::new()
    .route("/reports", get(reports))
    .gate(RateLimiter::by_workload(per_minute(60)));
let services = stack
    .workloads(WorkloadSteps::new(move |p: &Presented<'_>| jwt_svid(p.headers())), services)
    .gate(RateLimiter::by_client_address(per_minute(600)));
# let app = behind_proxy(services.merge(api).merge(machine));
# assert_eq!(Mailer::new()?.admitted(&app, "/webhooks/bounce").await?, 60);
# for (method, path, token) in [(Method::POST, "/jobs", token), (Method::GET, "/reports", svid)] {
#     let bearer = format!("Bearer {token}");
#     let mut workload = Client::at(&app, "203.0.113.7").with_header("authorization", &bearer);
#     assert_eq!(workload.admitted(method.clone(), path).await?, 60, "{path}");
#     let nobody = Client::at(&app, "203.0.113.7").status(method, path, "").await?;
#     assert_eq!(nobody, 401, "{path}");
# }
# Ok(())
# }
```

- **Service callers.** The check refuses every request without a valid
  secret before any route runs, so the limiter always has its key; the
  buckets are bounded by the configured secrets.
- **Bearer workloads.** Each token issuer and subject is a budget of its own,
  so one subject named by two issuers is two budgets. A token the check
  refuses is answered 401 before the limiter counts it. A request with no
  token passes the check, for routes that take `Option<BearerWorkload>`; the
  limiter counts it per client address and logs one warning per route, and a
  handler taking `BearerWorkload` answers it 401.
- **Workloads.** The limiter resolves the workload before it counts, so the
  steps run for every request it covers, a refused one included: a signature
  check, a key-set fetch, a replay-store write. Put a `by_client_address`
  limiter on the router `stack.workloads(..)` returns, as above: it stands
  outside the check, so a flood from one address is cut before any step
  runs. The steps run only when a reader asks, and once per request: the
  limiter, a gate and the handler take one answer, so a credential the steps
  record (a JWT-SVID's `jti` in a replay store) is presented once. A request
  that resolves no workload is counted per client address, with one warning
  per route, and the handler's extractor then answers it 401.
- **Paths no route matches.** A router-wide `.gate(..)` wraps the router's
  fallback as well as its routes, and where neither router of a merge sets a
  fallback of its own, axum keeps the fallback of the router merged in. So in
  `public.merge(services)` a request for a path no route matches meets the
  workload routes' gates before its `404`: the address limiter above charges
  it, and a router-wide `by_workload` runs the steps for it, recording a
  JWT-SVID's `jti`. Merge the application's other routes into the sealed
  router (`services.merge(public)`), give them a fallback of their own,
  which a merge keeps whichever side it is on, or attach such a gate with
  `.gate_routes(..)`, which leaves the fallback out.

#### Keys of your own

`by_key` keys on what its function answers for a `KeyRequest` at its level:
the method, the URI, the headers, the client address, the host and the
route's parameters; inside the session the session, read only; outside it the
request's extensions. The function is synchronous and every read of the session
is not, so it cannot key on what the session holds: use `by_user` or
`by_tenant` for that. A request the function answers `None` for is limited
per client address. An authentication scheme of your own (an API key looked
up in your store) keys on the caller its gate validated, with the limiter
inside that gate:

```rust
# use axess::prelude::*;
use axess::stack::level;
use axess::{KeyRequest, RateLimiter};
# use axess_check_book::setup::production::{ApiKeyUser, api_key_gate, api_keys};
# use axess_check_book::setup::production::{Client, behind_proxy, per_minute};
# use axum::{Router, http::Method, routing::post};
# async fn create_order() {}
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let keys = api_keys([("alice-1", "alice"), ("alice-2", "alice"), ("bob-1", "bob")]);

let per_user = RateLimiter::by_key(per_minute(60), |req: &KeyRequest<'_, level::Sessionless>| {
    req.extensions().get::<ApiKeyUser>().map(|user| user.id().to_string())
});
// `api_key_gate` finds the key in `keys`, leaves its user on the request, and
// answers 401 for a key it does not find.
let orders = post(create_order)
    .gate(per_user)
    .gate(axess::gate_fn_with_state(keys, api_key_gate));
# let app = behind_proxy(Router::new().route("/orders", orders));
# for (key, admitted) in [("alice-1", 60), ("alice-2", 0), ("bob-1", 60)] {
#     let mut client = Client::at(&app, "203.0.113.7").with_header("x-api-key", key);
#     assert_eq!(client.admitted(Method::POST, "/orders").await?, admitted, "{key}");
# }
# let mut nobody = Client::at(&app, "203.0.113.7").with_header("x-api-key", "alice-3");
# assert_eq!(nobody.status(Method::POST, "/orders", "").await?, 401);
# Ok(())
# }
```

That read is dynamic: a gate left out, or placed inside the limiter,
compiles, the function answers `None`, and the request is limited per client
address. `extensions()` is offered only outside the session: at the
sessionless level and at the three levels above, where no session names the
caller. Inside the session the constructors above name the caller.

One budget per user across several credentials of a scheme of your own is
the limit no type holds: the scheme is none of the levels' checks, so no
constructor keys on its user. The form above, with the limiter inside the
gate that validated the credential, is the way to write it.

### Per-endpoint rate limits

A login route needs only a few requests per minute per address; a search
route takes hundreds per second. Set limits per endpoint:

```rust
# use axess::prelude::*;
# use axess::{AuthGate, RateLimitConfig, RateLimiter};
# use axess_check_book::setup::production::{Client, two_tenants};
# use axum::{Router, http::Method, routing::{get, post}};
# use std::time::Duration;
# async fn signup() {}
# async fn reset_password() {}
# async fn get_data() {}
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
let auth_routes = Router::new()
    .route("/signup", post(signup))
    .route("/reset-password", post(reset_password))
    .gate_routes(RateLimiter::by_client_address(
        RateLimitConfig::builder()
            .max_requests(10)
            .window(Duration::from_secs(60))
            .build(),
    ));

let api_routes = Router::new()
    .route("/data", get(get_data))
    .gate_routes(AuthGate::authenticated().then(RateLimiter::by_user(
        RateLimitConfig::builder()
            .max_requests(300)
            .window(Duration::from_secs(60))
            .build(),
    )));
# let app = two_tenants(auth_routes.merge(api_routes))?;
# let mut alice = Client::signed_in(&app, "acme/alice").await?;
# assert_eq!(alice.admitted(Method::POST, "/signup").await?, 10);
# assert_eq!(alice.admitted(Method::POST, "/reset-password").await?, 0, "one budget for both");
# assert_eq!(alice.admitted(Method::GET, "/data").await?, 300);
# Ok(())
# }
```

The tightest limits go on the most sensitive routes: a tight per-address
limit on login, a per-user limit on token refresh. The edge reads the
address from the forwarded header only when the immediate peer is a
trusted proxy ([Cookies, fingerprinting, hijack
detection](../sessions/security.md)).

#### The IdP logout routes

The back-channel logout route is unauthenticated: it reads the issuer
from the token before any signature check, and with tenant providers
each request naming a configured issuer reads the tenant source and may
rebuild or revalidate its providers. Put a low `by_client_address` limit
in front of it and of the front-channel route; an IdP sends a few tokens
a minute from a few addresses. The handler remembers an issuer with no
provider for 30 seconds by default
(`BackChannelLogoutHandler::with_unknown_issuer_memory`), which bounds a
loop of made-up issuers; only the limit bounds a loop naming a real one.

### Per-tenant rate limits

There is no composite key. To cap each tenant, put a `by_tenant` limiter
inside the authenticating gate beside the per-address limiter. One
limiter has one `RateLimitConfig`, so each tenant tier needs its own
`by_tenant` limiter, on routes that serve only that tier. Most
deployments use one shared limit.

### Tuning the windows

Starting points:

| Route | Limit | Why |
|---|---|---|
| Login | 10 per minute per address | Real users log in a few times a day; stuffing needs hundreds per minute. Raise only for many users behind one NAT. |
| Signup | 5 per minute per address | Rarer than login; enumeration needs a tight limit. |
| Password reset | 3 per hour per address | Rare; the limit stops inbox flooding. |
| Token refresh | a few per session TTL per user (`by_user`) | A stolen session gains nothing from rapid refresh. |
| Data | by use: a few per minute per user for dashboards, hundreds per second per workload for programmatic clients | |

Measure first: `RequestGuardMetrics::rate_limit_rejected` gives the real
reject rate. Set the limit just above legitimate traffic.

## Behaviour at the limit

### What happens at the limit

A refused request gets 429, a `Retry-After` header in seconds, an empty
body and no `x-ratelimit-remaining` header (that goes only on admitted
responses from a bucket the caller owns). The refusal is counted through
`RequestGuardMetrics::rate_limit_rejected`.

### Distinguishing attack from misconfiguration

- 429s concentrated on few source addresses that do not look like users
  (data centres, VPN exits, regions the application does not serve)
  suggest an attack.
- 429s spread across many addresses that look like users (residential
  and mobile networks in served regions) suggest a limit set too low.

The limiter writes no audit event. To tell the two apart, log refusals
with the source address and route from a layer outside the limiter.

### Composing with the lockout policy

The limiter catches volume; the lockout catches repeated failures against
one account. Without lockout, a slow attack under the limit succeeds;
without the limiter, a fast attack spread across many accounts does.

## Operating it

### Metrics

Through `RequestGuardMetrics`, attached with
`RateLimitConfig::with_metrics(MetricSinks)`:

- `rate_limit_rejected`, on each 429: the main signal for tuning and
  attack detection;
- `rate_limit_allowed`, on each admitted request.

Rejected over the sum of both is the reject rate. Below 0.1% usually
means the limit is right; above 1% suggests an attack or a limit too
low. See [Observability and metrics](observability.md);
[`examples/sqlite/`](https://github.com/GnomesOfZurich/axess/tree/main/examples/sqlite)
has an `AtomicU64` implementation.

### Where the limiter sits in the stack

A limiter is a gate: it stands where `.gate(..)` attaches it, and its key
says at which levels it may (*What a limiter keys on*). In the edge slot
(`stack.edge(app).gate(limiter)`) it stands outside the sessions and every
route, after the client address is resolved, so a flood is cut before any
session is read. On the routes or in a session assembly's slot it runs after
the session is loaded and before the handler. A gate attached after it is
outside it: in `.gate(limiter).gate(auth)` the limiter counts only the
callers `auth` admitted, and `AuthGate::authenticated().then(limiter)` says
the same in one value.

Wherever it stands, it runs before the handler's authentication logic.
[The stack](../intro/stack.md) has the whole order.

## Further reading

- [Multi-tenancy](../identity/tenancy.md): the lockout policy.
- [Cookies, fingerprinting, hijack detection](../sessions/security.md):
  the trusted proxies that decide the resolved address.
- [Operations runbook](operations.md): dashboards and alerts.
