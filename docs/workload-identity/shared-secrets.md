# Shared secrets: the last resort

Some machine callers can use none of the mechanisms the rest of this
part describes. A mail relay posting a bounce, an intake worker handing over
a document, a cron job calling an endpoint: often the only credential
such a caller can be given is a string both ends know. The
`service-secret` feature checks that string properly, so routes need not
compare it by hand. It is off by default.

**A shared secret is the weakest machine credential axess offers.** Use
it only for a caller that cannot hold a key or fetch a token, and only
over TLS.

## How it compares

| | Presented secret | Signed request | JWT or mTLS |
|---|---|---|---|
| Check | `ServiceSecretCheck::bearer`, `ServiceSecretCheck::header` | `ServiceSecretCheck::signed` | `jwt-svid`, `jwt`, `mtls` resolvers |
| What travels | The secret, on every request | A signature over time, method, path and body | A short-lived token, or a TLS handshake |
| A captured request lets an attacker | Call any route that accepts the secret, for as long as it is valid | Nothing once it is too old; a replay inside the window is refused only by the instance that accepted the request | Nothing beyond the token's short lifetime |
| The server holds | A digest that cannot be presented | A key that can sign as the caller | Only public keys; it cannot impersonate the caller |
| Expiry | Only when someone rotates it | Only when someone rotates it | Built in |
| Identity | A configured name (`ServiceSecretCaller`) | A configured name (`ServiceSecretCaller`) | A `Principal::Workload` that Cedar policies see |

Read the table from right to left. When you control the caller, sign the
requests. When the caller can hold a key or reach an identity provider,
use the other chapters of this part instead.

`ServiceSecretCaller` is not a principal: it tells the handler which
configured secret matched, and Cedar policies do not see it. A route
that needs per-caller authorization beyond "is one of these" needs a
workload identity.

The check is applied by the stack to the routes it guards:
`stack.service_secrets(check, routes)` takes a router of the
`level::ServiceSecret` level and gives back a sessionless one, which you
merge beside your other routes before the edge. The routes meet no session
and no CSRF check, and they are the only routes where a handler can take
`ServiceSecretCaller`: under any other level the handler does not compile,
so a route the check does not cover cannot ask which caller it was.

## Signed requests

The caller and the route share a secret of at least `MIN_SECRET_LEN`
(32) bytes; `openssl rand -hex 32` makes a good one. Both sides load it
the same way. `ServiceSecret::from_env` reads the file named by
`{VAR}_FILE` when it is set, as container secret stores mount them, and
`{VAR}` otherwise. A variable that is unset leaves the route unconfigured
(it answers `404`); one that is set but empty, too short or not valid UTF-8
is refused at start-up (`ServiceSecretError::TooShort`,
`ServiceSecretError::NotUnicode`), never read as unset.

The route:

```rust
use axess::service_secret::{
    ServiceSecret, ServiceSecretCaller, ServiceSecretCheck, ServiceSecrets, SignedRequests,
};
use axess::{Stacked, level};
use axum::{Router, http::StatusCode, routing::post};

async fn bounce(caller: ServiceSecretCaller, body: String) -> StatusCode {
    tracing::info!(caller = %caller.name(), "bounce accepted");
    StatusCode::ACCEPTED
}

# use axess::AuthStack;
# use axess_check_book::setup::workload::answer;
# use axum::{body::Body, http::Request};
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let stack = AuthStack::new((), axess::testing::test_edge());
# let public_routes = Router::new();
let secrets: ServiceSecrets = ServiceSecret::from_env("intake", "INTAKE_WEBHOOK_SECRET")?
    .into_iter()
    .collect();
let intake: Router<Stacked<level::ServiceSecret>> =
    Router::new().route("/public/intake/bounce", post(bounce));
let intake = stack.service_secrets(
    ServiceSecretCheck::signed(secrets, SignedRequests::default().audience("intake"))?,
    intake,
);
let served = stack.edge(intake.merge(public_routes)).serve();
# // The variable is unset here, and the route is absent.
# let app = served.into_test_router(([127, 0, 0, 1], 40_000).into());
# let request = Request::post("/public/intake/bounce").body(Body::empty())?;
# assert_eq!(answer(&app, request).await?.0, 404);
# Ok(())
# }
```

The check covers the fallback of the routes it is given as well, and so
does every router-wide `.gate(..)` on those routes or on the router the check
returns, since a router-wide gate wraps the fallback too. Where neither
router of a merge sets a fallback of its own, axum keeps the one of the
router merged in: `intake.merge(public_routes)` answers a path no route
matches `404`, while `public_routes.merge(intake)` would send it through the
check, which answers `401` once a secret is configured, and through each of
those gates, so a router-wide limiter would count it. A fallback the
application sets on its own routes is kept whichever way the merge goes, and
a gate attached with `.gate_routes(..)` leaves the fallback out.

The caller:

```rust
use axess::service_secret::{SIGNATURE_HEADER, ServiceSecret};
use axess::{Clock, SystemClock};
use axum::http::{HeaderMap, HeaderValue, Method, header::CONTENT_TYPE};

/// Posts `body` to the route at `base`, signed with `secret`.
async fn report_bounce(
    client: &reqwest::Client,
    base: &str,
    secret: &ServiceSecret,
    body: String,
) -> Result<reqwest::Response, reqwest::Error> {
    // The signature covers Content-Type and Content-Encoding: pass the headers
    // that go out (an empty map when the request sends neither).
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    let path = "/public/intake/bounce";
    let signature = secret.signer().sign_for(
        "intake",
        SystemClock.now().unix_seconds(),
        &Method::POST,
        path,
        &headers,
        body.as_bytes(),
    );
    client
        .post(format!("{base}{path}"))
        .headers(headers)
        .header(SIGNATURE_HEADER, signature)
        .body(body)
        .send()
        .await
}

# use axess::service_secret::{ServiceSecretCheck, ServiceSecrets, SignedRequests};
# use axess::{AuthStack, Stacked, level};
# use axum::{Router, routing::post};
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# axess::tls::install_default_provider()?;
# let client = reqwest::Client::new();
# let ours = ServiceSecret::new("intake", "0123456789abcdef0123456789abcdef")?;
# let other = ServiceSecret::new("intake", "fedcba9876543210fedcba9876543210")?;
# let check = ServiceSecretCheck::signed(
#     ServiceSecrets::new().with(ours.clone()),
#     SignedRequests::default().audience("intake"),
# )?;
# let intake: Router<Stacked<level::ServiceSecret>> =
#     Router::new().route("/public/intake/bounce", post(async |body: String| body));
# let stack = AuthStack::new((), axess::testing::test_edge());
# let intake = stack.edge(stack.service_secrets(check, intake)).serve();
# let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
# let base = format!("http://{}", listener.local_addr()?);
# tokio::spawn(async move { axum::serve(listener, intake.into_make_service()).await });
let accepted = report_bounce(&client, &base, &ours, r#"{"to":"alice"}"#.into()).await?;
assert_eq!(accepted.status(), 200);

// Signed with a secret the route does not hold.
let refused = report_bounce(&client, &base, &other, r#"{"to":"alice"}"#.into()).await?;
assert_eq!(refused.status(), 401);
# Ok(())
# }
```

The route reads the body in full to check the signature (up to
`SignedRequests::max_body_bytes`, 256 KiB by default, `413` beyond it),
then hands it on unchanged. The body is held in memory before any
secret is checked, so each concurrent request, signed or not, can hold up
to that many bytes: set the limit to the largest body the route takes and
cap the concurrency of every signed route (a `tower` `ConcurrencyLimitLayer`
outside the check), since N concurrent requests can hold N times the limit.

The route refuses a signature whose timestamp is
more than `SignedRequests::tolerance` (five minutes by default) from
its clock in either direction, and one it has already accepted within
that window. The clock is read when the headers arrive and again when the body
has, so a sender cannot hold a body back until its stamp is forgotten. What is
remembered is the request (the caller, the stamp, the method, the target and
the body), not the signature it arrived with, so a request accepted under one
scheme is refused when it comes again under another (`v3` stripped to `v2`,
`v1` sent as `v2`).

The replay memory is per process. Behind several instances, a request
replayed to a different instance inside the window is caught only through a
replay store every instance shares, `SignedRequests::with_replay_store` (the
`jwt` feature):

```rust,no_run
use axess::backends::valkey::JtiReplayStore;
use axess::service_secret::SignedRequests;

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# use fred::interfaces::ClientLike as _;
# let client = fred::clients::Client::default();
# client.init().await?;
let replay = JtiReplayStore::new(client)
    .await?
    .with_prefix("axess:service-signature:intake");
let signed = SignedRequests::default()
    .audience("intake")
    .with_replay_store(replay);
# drop(signed);
# Ok(())
# }
```

Each instance still remembers what it accepted, and asks the store only about
a request it has not seen. The store keeps a digest of the request (the
caller, the stamp, the method, the target and the body), under a sender that
names the recipient and the caller. It keeps the record until the stamp leaves
the tolerance, through the last second in which the clock reads within it, and
for the tolerance again, so an instance whose clock runs behind by up to the
tolerance still finds it: at most three times the tolerance and one second.
Keep the clocks of the instances and of the store closer together than the
tolerance. Give these records a store, or a key prefix, of their own, so they
never meet the `jti` records of another verifier, and keep the store on a
server that does not evict (`ValkeyJtiReplayStore` explains why). A store that
cannot answer refuses the request with `503`, and `ServiceSecretCheck::signed`
refuses a store that records nothing (`NoReplay`) with
`ServiceSecretError::ReplayStoreRecordsNothing`. The guard against a clock
that steps back stays per instance: each refuses a stamp at or below the
newest one it forgot for age. Handlers that change state should still be
idempotent.

A signature names its recipient. The route is configured with
`SignedRequests::audience("intake")`, the caller signs with
`ServiceSigner::sign_for("intake", ...)`, and the signature covers that name
(`v3`), so what one recipient receives does not verify at another service
that shares the secret. A `SignedRequests` whose audience is empty, or that has
none and no `accept_unaddressed_until`, is refused by
`ServiceSecretCheck::signed` with `ServiceSecretError::MissingAudience`.
Even so, give every recipient its own secret: a secret shared by two
recipients is exposed at both when either is compromised.

A `v1` signature names no recipient and can be replayed against any
other service sharing the secret.
A route refuses `v1` unless it opts in for a migration window with
`SignedRequests::accept_unaddressed_until(instant)`, checked against the
route's clock. Move the callers to `sign_for` first, set the window to the
date by which they will have moved, and delete the setting afterwards; the route stops reading `v1` when
the window ends, whether or not the setting is deleted.

The `v3` signature also covers the request's `Content-Type` and
`Content-Encoding` (each hashed with SHA-256, an absent header hashing as the
empty string), so a request cannot be re-typed or re-encoded on its way. No
other header is signed. `sign_for` sends `v3=` and, beside it, `v2=` for a
route that has not moved yet; a route reads the highest scheme it enables, and
refuses `v2` unless it opts in for a migration window with
`SignedRequests::accept_v2_until(instant)` (a header that carries `v3` is
always judged by it). Move the callers to the new `sign_for` first, set the
window to the date by which they will have moved, and delete the setting
afterwards.

A caller not written in Rust can sign by following the recipe on
`SIGNATURE_HEADER`: an HMAC-SHA256 key derived from the secret, then an
HMAC-SHA256 over the version, timestamp, method, request target, audience,
the two header hashes and the body, sent as `t=<seconds>,v3=<hex>`.

## Presented secrets

`ServiceSecretCheck::bearer` reads `Authorization: Bearer <secret>`;
`ServiceSecretCheck::header` reads a header you name. Use these only
for a caller you cannot change, one that can only be told to send a
fixed header. Rotate the secret on a schedule, keep the route's access
logs free of request headers, and do not accept the same secret on any
route that does more than the caller needs.

Two callers of one route, each with a secret of its own:

```rust
use axess::service_secret::{
    ServiceSecret, ServiceSecretCaller, ServiceSecretCheck, ServiceSecrets,
};
use axess::{Stacked, level};
use axum::{Router, routing::post};

async fn nightly(caller: ServiceSecretCaller) -> String {
    format!("started for {}", caller.name())
}

# use axess::AuthStack;
# use axess_check_book::setup::workload::answer;
# use axum::{body::Body, http::Request};
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let stack = AuthStack::new((), axess::testing::test_edge());
# let (cron_secret, relay_secret) = ("0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210");
let secrets = ServiceSecrets::new()
    .with(ServiceSecret::new("cron", cron_secret)?)
    .with(ServiceSecret::new("relay", relay_secret)?);
let routes: Router<Stacked<level::ServiceSecret>> =
    Router::new().route("/jobs/nightly", post(nightly));
let routes = stack.service_secrets(ServiceSecretCheck::bearer(secrets), routes);

# let app = stack.edge(routes).serve().into_test_router(([127, 0, 0, 1], 40_000).into());
let presenting = |secret: &str| {
    Request::post("/jobs/nightly")
        .header("authorization", format!("Bearer {secret}"))
        .body(Body::empty())
};
let (status, body) = answer(&app, presenting(cron_secret)?).await?;
assert_eq!((status, body.as_str()), (200, "started for cron"));
let (status, body) = answer(&app, presenting(relay_secret)?).await?;
assert_eq!((status, body.as_str()), (200, "started for relay"));

// A wrong secret, and none.
assert_eq!(answer(&app, presenting("not a secret")?).await?.0, 401);
let bare = Request::post("/jobs/nightly").body(Body::empty())?;
assert_eq!(answer(&app, bare).await?.0, 401);
# Ok(())
# }
```

`app` is the served router and `answer` sends a request to it. For a caller
that can set only a header of its own, the check is
`ServiceSecretCheck::header`, and the secret is the header's whole value:

```rust
use axess::service_secret::{ServiceSecret, ServiceSecretCheck, ServiceSecrets};
use axum::http::HeaderName;

# use axess::{AuthStack, Stacked, level};
# use axess_check_book::setup::workload::answer;
# use axum::{Router, body::Body, http::Request, routing::post};
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let stack = AuthStack::new((), axess::testing::test_edge());
# let relay_secret = "fedcba9876543210fedcba9876543210";
# let routes: Router<Stacked<level::ServiceSecret>> =
#     Router::new().route("/jobs/nightly", post(async || "started"));
let check = ServiceSecretCheck::header(
    ServiceSecrets::new().with(ServiceSecret::new("relay", relay_secret)?),
    HeaderName::from_static("x-relay-secret"),
);
let routes = stack.service_secrets(check, routes);

# let app = stack.edge(routes).serve().into_test_router(([127, 0, 0, 1], 40_000).into());
let presenting = |name: &str, value: &str| {
    Request::post("/jobs/nightly").header(name, value).body(Body::empty())
};
assert_eq!(answer(&app, presenting("x-relay-secret", relay_secret)?).await?.0, 200);
assert_eq!(answer(&app, presenting("x-relay-secret", "not a secret")?).await?.0, 401);

// The same secret in another header is not read.
let bearer = format!("Bearer {relay_secret}");
assert_eq!(answer(&app, presenting("authorization", &bearer)?).await?.0, 401);
# Ok(())
# }
```

Load the secrets with `ServiceSecret::from_env`, as above, rather than from
the source.

## In every mode

- **Rotation.** Secrets are named. Configure the new one beside the old
  (`ServiceSecrets::with`), move the caller over, then remove the old
  one. The name of the one that matched reaches the handler as
  `ServiceSecretCaller`, so logs show which callers have not moved yet.
- **A limit per caller.** `RateLimiter::by_service_caller(cfg)`, on the
  routes of `stack.service_secrets(..)`, gives each configured caller a
  budget of its own. A request the check refuses never reaches it.
- **Timing.** Every configured secret is compared in constant time on
  every request, so neither a secret's length nor which caller matched
  shows in how long a refusal takes.
- **No plaintext kept.** Only values derived from the secret are
  held: a SHA-256 digest, which cannot be presented,
  and an HMAC key, which can sign as the caller and is wiped on drop.
  `{:?}` prints the caller's name alone.
- **Unconfigured routes are absent.** With no secret configured the
  route answers `404`, as if it did not exist. A wrong or missing
  credential answers `401`.
