# Inbound: SPIFFE JWT-SVID

A JWT-SVID is a JWT carrying a SPIFFE identity. It suits
service-to-service authentication where mTLS does not: a load balancer
that drops client certificates, a protocol without TLS client auth, or a
deployment that prefers bearer tokens. `JwtSvidResolver`
validates these tokens and produces a
`Principal::Workload`.

The feature flag is `jwt-svid` (off by default).

## The credential shape

A SPIFFE JWT-SVID is an ordinary JWT with two specific claim
requirements. The subject (`sub`) claim is the SPIFFE ID, formatted
as `spiffe://<trust_domain>/<path>`. The audience (`aud`) claim
names the intended recipient: when your application validates the
token, the audience must match a configured value.

```json
{
  "iss": "https://spire.prod.example.com",
  "sub": "spiffe://prod.example.com/billing/acme",
  "aud": ["https://api.example.com"],
  "exp": 1735689600,
  "iat": 1735686000,
  "jti": "f47ac10b-58cc-4372-a567-0e02b2c3d479",
  "tid": "3b9d2c1e-7f4a-4c8e-9a2b-5d6e7f8a9b0c"
}
```

The signature covers the JWT header and payload, under keys the
trust domain's issuing authority publishes through a JWKS endpoint.
A SPIRE server signs with ES384, or before 1.17 with ES256, unless its
`jwt_key_type`, or failing that its `ca_key_type`, names another key
type. The JWT-SVID standard
(section 2.1) admits the RSA PKCS#1 v1.5, ECDSA and RSA-PSS families
(RS256 to PS512) and ML-DSA-44, ML-DSA-65 and ML-DSA-87, and has a
validator reject any other. The resolver accepts only the algorithms
that both the standard and its verifier's JWS policy name; no policy
names ML-DSA, so an ML-DSA JWT SVID is refused.

## Wiring it up

The resolver takes a verifier, a trust domain and a token, and then a
tenant lookup or a named waiver of the tenant cross-check.

### Configuration

For example:

```rust
use std::sync::{Arc, RwLock};
use std::time::Duration;

use axess::jwt::{svid::JwtSvidResolver, verifier::JwtVerifier};
use axess::workload::{PrincipalResolver, TrustDomain};

# use axess_check_book::setup::workload::{billing_svid, tenants};
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let (issuer, token) = billing_svid();
# let jwks: jsonwebtoken::jwk::JwkSet = serde_json::from_str(&issuer.jwks_json())?;
# let tenants = tenants("acme");
let verifier = Arc::new(
    JwtVerifier::new(Arc::new(RwLock::new(jwks)))
        .with_issuer("https://spire.prod.example.com")
        .with_audience("https://api.example.com")
        .with_clock_skew(Duration::from_secs(30)),
);
let resolver = JwtSvidResolver::new(
    verifier,
    TrustDomain::new("prod.example.com")?,
    token,
)
// Maps the SPIFFE tenant slug to the `TenantId` you registered for it.
.with_tenant_lookup(move |slug| tenants.get(slug).copied());
let principal = resolver.resolve().await?;
# assert_eq!(principal.tenant_id(), &axess::testing::tenant("acme"));
# Ok(())
# }
```

`jwks` is a `jsonwebtoken::jwk::JwkSet`, and `tenants` stands for your
registry of tenants, here a map from the slug to the `TenantId`.

Everything about *how* a token is validated (issuer, audience,
clock skew, which algorithms, whether a `jti` may be replayed)
belongs to the [`JwtVerifier`](../../axess-factors/src/jwt/verifier.rs)
you hand it, and is configured there. The resolver adds the SPIFFE
rules on top: the trust domain, and the shape of the identity.

Where the key set comes from is likewise yours: a `JwkSet` read from
a file the deployment mirrors, or `JwksCache` (feature `oidc`) if you
want axess to fetch it. The resolver never fetches.

`trust_domain` is the trust domain the resolver accepts SVIDs
from. A token whose `sub` SPIFFE ID names a different trust domain
is rejected.

`expected_audiences` and the clock skew are configured on the verifier
with `with_audience` and `with_clock_skew`, not here. The skew is at most
`axess::jwt::validation::MAX_LEEWAY`, 300 s, in whole seconds; above
that, or with a fraction of a second, the verifier refuses every token by
name. The verifier rejects a token whose
`aud` does not match before the resolver sees it.

**No bound on age since issuance.** A token is accepted until its `exp`;
`with_max_lifetime` (below) bounds its lifetime, not its age. Bound the age
with a short lifetime at the issuer, or check `VerifiedClaims::iat`
yourself after `verify`.

### Wiring the resolver

Axess ships no Tower middleware for SVIDs: the resolver is a plain call,
so a daemon with no Axum router can use it too. It is built for one token;
the verifier, the trust domain and the registry are kept between calls:

```rust
use std::{collections::HashMap, sync::Arc};

use axess::authn::TenantId;
use axess::jwt::{svid::JwtSvidResolver, verifier::JwtVerifier};
use axess::principal::Principal;
use axess::workload::{IdentityError, PrincipalResolver, TrustDomain};

struct Callers {
    verifier: Arc<JwtVerifier>,
    trust_domain: TrustDomain,
    tenants: Arc<HashMap<String, TenantId>>,
}

impl Callers {
    /// The workload that `token` names.
    async fn authenticate(&self, token: &str) -> Result<Principal, IdentityError> {
        let tenants = self.tenants.clone();
        JwtSvidResolver::new(self.verifier.clone(), self.trust_domain.clone(), token)
            .with_tenant_lookup(move |slug| tenants.get(slug).copied())
            .resolve()
            .await
    }
}
# use axess_check_book::setup::workload::{billing_svid, tenants};
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let (issuer, token) = billing_svid();
# let verifier = JwtVerifier::new(issuer.jwks_handle())
#     .with_issuer("https://spire.prod.example.com")
#     .with_audience("https://api.example.com");
# let callers = Callers {
#     verifier: Arc::new(verifier),
#     trust_domain: TrustDomain::new("prod.example.com")?,
#     tenants: Arc::new(tenants("acme")),
# };

let caller = callers.authenticate(&token).await?;
assert!(matches!(caller, Principal::Workload(billing) if billing.service_name == "billing"));

// Any other token is refused, and the error does not say why.
let refused = callers.authenticate("not a token").await;
assert!(matches!(refused, Err(IdentityError::NotAuthenticated)));
# Ok(())
# }
```

In an Axum application the resolver is a workload step, and the routes
that only workloads call stand under the stack's workload check, which runs
the steps and gives back a sessionless router:

```rust
use std::sync::Arc;

use axess::jwt::{svid::JwtSvidResolver, verifier::JwtVerifier};
use axess::workload::{AuthWorkloadPrincipal, TrustDomain};
use axess::{AuthStack, Presented, Stacked, WorkloadSteps, level};
use axum::{Router, http::HeaderMap, routing::get};

async fn report(workload: AuthWorkloadPrincipal) -> String {
    format!("hello, {}", workload.workload_id)
}

/// The token of an `Authorization: Bearer` header.
fn bearer_from(headers: &HeaderMap) -> Option<&str> {
    headers.get("authorization")?.to_str().ok()?.strip_prefix("Bearer ")
}

# use axess_check_book::setup::workload::{answer, billing_svid, tenants};
# use axum::{body::Body, http::Request};
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let (issuer, token) = billing_svid();
# let tenants = Arc::new(tenants("acme"));
# let stack = AuthStack::new((), axess::testing::test_edge());
# let issuer_keys = issuer.jwks_handle();
// `issuer_keys` is the SPIRE server's key set, as in the example above.
let verifier = Arc::new(
    JwtVerifier::new(issuer_keys)
        .with_issuer("https://spire.prod.example.com")
        .with_audience("https://api.example.com"),
);
let trust_domain = TrustDomain::new("prod.example.com")?;

let svid = WorkloadSteps::new(move |presented: &Presented<'_>| {
    let token = bearer_from(presented.headers())?;
    let tenants = tenants.clone();
    Some(
        JwtSvidResolver::new(verifier.clone(), trust_domain.clone(), token)
            .with_tenant_lookup(move |slug| tenants.get(slug).copied()),
    )
});
let services: Router<Stacked<level::Workload>> = Router::new().route("/report", get(report));
let services = stack.workloads(svid, services);

# let app = stack.edge(services).serve().into_test_router(([127, 0, 0, 1], 40_000).into());
let presenting = |token: &str| {
    Request::get("/report")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
};
let (status, body) = answer(&app, presenting(&token)?).await?;
assert_eq!((status, body.as_str()), (200, "hello, spiffe://prod.example.com/billing/acme"));

// A token of another issuer, and no token at all.
let (_, forged) = billing_svid();
assert_eq!(answer(&app, presenting(&forged)?).await?.0, 401);
assert_eq!(answer(&app, Request::get("/report").body(Body::empty())?).await?.0, 401);
# Ok(())
# }
```

`stack` is the application's `AuthStack`, `app` the router it serves, and
`answer` sends a request to it.

A handler reads the workload with `AuthWorkloadPrincipal`, or with
`AuthPrincipal`; under any other level neither compiles without steps to
read. A step answers `None` for a request that presents nothing it reads, and
the reader then answers 401. The steps run when a reader first asks, once per
request: a gate, a limiter and the handler all take that one answer, so a
token whose `jti` the verifier records in a replay store is presented once.
Routes that people and workloads both call add the steps to their sessions
instead, with `SessionPrincipals::session_and(svid)`.

## What it checks, and what you get

Almost every rejection returns the same error. The exception is a `sub`
that is not a SPIFFE ID of the expected shape, or one under another
trust domain.

### Validation details

The verifier runs six checks in order, and the resolver then checks the
identity in `sub`. Cheaper checks come first: a token over the size bound
is refused before its header is read, and a token that is not three
segments or whose header does not parse is refused before any key is
looked up. The time claims are checked only once the
signature verifies.

`resolve` reports every one of these failures as `IdentityError`, because
that is what `PrincipalResolver` returns. A `sub` that is not a valid SPIFFE
ID, one whose path is not `<service>/<tenant_slug>`, and a trust-domain
mismatch surface as `IdentityError::InvalidSpiffeId` with a message naming
the problem. A replay store that did not answer, or has no room for the
issuer, is `IdentityError::Unavailable` (503: the caller tries again).
Everything else collapses to
`IdentityError::NotAuthenticated`, with the underlying JWT error logged at
`debug` for operators, so a caller presenting a bad token learns only that
it was refused.

The first check is parsing. The token must be a well-formed JWT
with header, payload, and signature segments. Malformed input is
rejected without further work.

The second check is the header, read once the token is known to be
no longer than the size bound. The `alg` field must be one the
verifier's JWS policy admits (`JwsPolicy::default()`: RS256, RS384,
RS512, PS256, PS384, PS512, ES256 and ES384, with RSA keys of at least
2048 bits; deployments that need others configure them explicitly) and
one the JWT-SVID standard lists. The `kid` field is optional, as the standard
(section 2.2) leaves it: a token with one is verified with that key
alone, and a token without one against each key of the trust
domain's set. Every other JWT path of axess still requires a `kid`.

The third check is the signature. With a `kid`, the verifier looks up
the key matching it in the key set, and a `kid` the set does not hold
is refused without trying the other keys, and so is an RSA key under
the policy's floor. Without one, the verifier tries in turn each key
that could have made the signature. It passes over a key marked for
another use, one whose `alg` member names another algorithm, one whose
type or curve does not sign under the header's `alg`, and an RSA key
under the policy's floor. The first key under which the signature
verifies wins. A set of more than 32 keys is refused before any is
tried. A signature failure is final: the verifier does not refresh the
key set and retry. With the signature verified, a pinned `iss` must be
present and match, and the `aud` claim must contain the configured
audience.

The fourth check is `exp`. It must be present (unless the verifier is
built with `require_exp(false)`), and a token is refused once `exp` plus
the clock skew has passed. `iat` is not checked, unless the verifier is
built with `with_max_lifetime`: `exp` may then lie no further after `iat`,
or after now, than that lifetime. Which claim failed
appears in the debug log, not in the returned error.

The fifth check is the `nbf` (not-before) claim when present. A
token whose `nbf` is later than now plus the clock skew is refused,
the same tolerance `exp` gets.

The sixth check is the duplicate-`jti` check, when configured.
SPIFFE recommends a `jti` on each token so a receiver can detect
replay; a deployment that wants it hands a `JtiReplayStore` to the
verifier with `with_replay_store`. Two ship:
`MemoryJtiReplayStore` (`axess::backends::memory::JtiReplayStore`) for one
process, and `ValkeyJtiReplayStore` (`axess::backends::valkey::JtiReplayStore`,
with `valkey`) for a fleet, where a `jti` recorded by one node is
refused by every other; `NoReplay`, the default, records nothing.
`MemoryJtiCache`, the DPoP verifier's cache (with the `oauth` feature),
implements the trait too. The in-process stores are bounded: a full
one refuses, as a store that cannot answer does, and never forgets a live
record. The verifier records each `jti` with the token's issuer as its
sender, and `MemoryJtiReplayStore` holds at most half its capacity for one
sender: 262,144 live records by default, or what `with_sender_capacity`
sets. A JWT-SVID verifier sees one issuer, or tokens that carry none, so
every token it records is one sender's and that share is all its room:
size it above the tokens its workloads present within one token lifetime.
The Valkey server must run `maxmemory-policy
noeviction`, since under any other policy it may drop a live record;
`ValkeyJtiReplayStore::new` asks the server when the store is built and
refuses any other policy, and `ValkeyJtiReplayStore::assuming_noeviction`
is for a managed server that does not answer `CONFIG GET`. With a store
configured, a token carrying no `jti` is rejected rather than admitted
unchecked, and entries expire with the token's own `exp`, which
`JwtVerifier::with_max_lifetime` bounds: a token valid for longer is
refused, so no record outlives the lifetime. Give each verifier a key
prefix of its own (`ValkeyJtiReplayStore::with_prefix`), so two kinds of
token never refuse each other's `jti` values.

Once the verifier accepts the token, the resolver checks the identity.
The `sub` claim must be present (`NotAuthenticated` otherwise), must be a
valid SPIFFE ID whose path is exactly `<service>/<tenant_slug>`, and must
name the configured trust domain (`InvalidSpiffeId` otherwise). Last, the
tenant slug and the `tid` claim must name the same tenant, as *Cross-checking
the tenant claim* below describes.

### What the principal looks like

A successful validation produces a `Principal::Workload`:

```rust
use std::collections::BTreeMap;

use axess::principal::Principal;
use axess::workload::{Issuer, TrustDomain, WorkloadId, WorkloadPrincipal};

# use axess::jwt::{svid::JwtSvidResolver, verifier::JwtVerifier};
# use axess::workload::PrincipalResolver;
# use axess_check_book::setup::workload::{billing_svid, tenants};
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let (issuer, token) = billing_svid();
# let verifier = JwtVerifier::new(issuer.jwks_handle())
#     .with_issuer("https://spire.prod.example.com")
#     .with_audience("https://api.example.com");
# let (trust_domain, tenants) = (TrustDomain::new("prod.example.com")?, tenants("acme"));
# let tid = axess::testing::tenant("acme");
# let principal = JwtSvidResolver::new(verifier.into(), trust_domain, token)
#     .with_tenant_lookup(move |slug| tenants.get(slug).copied())
#     .resolve()
#     .await?;
assert_eq!(
    principal,
    Principal::Workload(WorkloadPrincipal {
        workload_id: WorkloadId::parse("spiffe://prod.example.com/billing/acme")?,
        trust_domain: TrustDomain::new("prod.example.com")?,
        issuer: Issuer::JwtSvid,
        tenant_id: tid,                  // the token's `tid` claim
        tenant_slug: "acme".to_string(),
        service_name: "billing".to_string(),
        attributes: BTreeMap::new(),
    })
);
# Ok(())
# }
```

The `workload_id` is the parsed SPIFFE URI. The `trust_domain`
mirrors the configured trust domain. The `issuer` records that
the principal came through the JWT-SVID path. The service name and
the tenant slug are the two segments of the SPIFFE path, which must
be exactly `<service>/<tenant_slug>`; the path shape is fixed, and a
SPIFFE ID of any other shape is refused. The tenant id is the token's
`tid` claim, cross-checked against the slug through your tenant lookup
unless you waive the check.

The `attributes` map is empty: the resolver copies no other claims
onto the principal, so a Cedar policy cannot match on them.

## Threat model

Against token forgery: the signature check defeats it. An attacker
without the issuing authority's signing key cannot mint a valid
SVID.

Against token theft: the audience check defeats most of it. A
token stolen from one service cannot be used against another
service whose audience does not match.

Against token replay: the token's own lifetime is the window, and a short
`exp` at the issuer is the control; a verifier built with
`JwtVerifier::with_max_lifetime` refuses a token valid for longer than it
allows. With a `JtiReplayStore` configured,
replay is detected explicitly rather than merely bounded.

Against trust-domain confusion: the trust-domain match defeats
cross-domain attacks. A token from a different trust domain is
rejected without further consideration.

The remaining attack surface is the issuing authority itself. A
compromised SPIRE control plane can mint compromised SVIDs, and no
client-side check catches that. The defence is operational:
secure the SPIRE control plane, monitor its audit log, rotate keys
on a schedule.

## Troubleshooting

**Almost every rejection looks the same to the caller.** `resolve` returns
`IdentityError::NotAuthenticated` for a bad signature, an unknown key, a
wrong audience, an expired token, a replayed `jti`, a missing `sub` and a
`tid` that does not match the slug alike, as the login surface does for
users: a caller learns that it was refused, not what to change. Do not
branch on the variant. There are two exceptions. `IdentityError::Unavailable`
(503) says that the replay store did not record the `jti`, and nothing against
the token. And the SPIFFE ID itself: a `sub` that is not a valid SPIFFE ID,
whose path is not `<service>/<tenant_slug>`, or that names another trust domain
returns `IdentityError::InvalidSpiffeId` with a message naming the problem.

The cause goes to the log instead, at `debug` on the
`axess_factors::jwt` target. Turn that on and the rejected
verification prints the underlying `JwtError`:

```text
RUST_LOG=axess_factors::jwt=debug
```

A key the JWKS does not advertise is the common cause during SPIRE
rotation, where the cache debounce can hide a fresh key briefly;
force a refresh or wait out the TTL. An audience rejection means the
issuer mints a different `aud` than the verifier's `with_audience`
names. The token payload is base64 and readable: decode it and compare.

If `InvalidSpiffeId` names a trust domain mismatch, a
workload from a different domain is calling your service. If that is
intended, configure federation (*Inbound: federation*); otherwise the
workload is misconfigured.

## Fetching SVIDs from a local SPIRE agent

`JwtSvidResolver` is the verifying side: it takes an SVID presented
in a request and validates it against the trust domain's keys. The
other two sides of a SPIRE deployment are the `spire` feature's:
`SpireClient` talks to the local agent's socket, and *SPIRE Workload
API client* is its chapter.

The `spire` feature meets this chapter in three places.

**Where the keys come from.** `JwtBundleSource::key_set` gives the
agent's JWT signing keys for a trust domain as the shared key set a
`JwtVerifier` is built on, rewritten whenever the agent rotates them:

```rust
# use std::{sync::Arc, time::Duration};
# use axess::{jwt::verifier::JwtVerifier, workload::TrustDomain};
# use axess_check_book::setup::workload::{billing_svid, spire::Node};
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let node = Node::start()?;
# let (client, trust_domain) = (&node.client, TrustDomain::new("prod.example.com")?);
let bundles = client.watch_jwt_bundles()?;
bundles.ready_within(Duration::from_secs(30)).await?;

let verifier = Arc::new(
    JwtVerifier::new(bundles.key_set(&trust_domain))
        .with_issuer("https://spire.prod.example.com")
        .with_audience("https://api.example.com"),
);
# assert!(verifier.verify::<serde_json::Value>(&node.token).await.is_ok());
# assert!(verifier.verify::<serde_json::Value>(&billing_svid().1).await.is_err());
# Ok(())
# }
```

The resolver above is then built on that verifier, unchanged. The
resolver takes a verifier that pins the issuer or waives it by name:
the JWT-SVID standard defines no `iss` claim, so on a trust domain's
own keys `allow_any_issuer()` stands in for `with_issuer(..)` where
the issuing server sets none. The key
set is emptied when the agent has not confirmed its keys within the
client's maximum bundle age, so a verifier that has lost its agent
refuses tokens instead of trusting keys that may have been withdrawn.
It is emptied as well once the last clone of `bundles` is dropped, so
keep one beside the verifier.

**Validation by the agent.** `AgentJwtSvidResolver` has the agent
validate the token through the Workload API and resolves the same
`Principal::Workload`, with no key set in the process and no `iss`
needed in the token.

**The calling side.** A service that presents a JWT SVID to another
takes it from a `JwtSvidSource`, which fetches one for an audience and
replaces it before it expires:

```rust
# use std::time::Duration;
# use axess_check_book::setup::workload::spire::Node;
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let node = Node::start()?;
# let client = &node.client;
let partner = client.watch_jwt_svid(["https://api.partner.example"])?;
partner.ready_within(Duration::from_secs(30)).await?;
let token = partner.token()?;          // current, never expired
# assert_eq!(token.as_str(), partner.svid()?.token());
# assert_eq!(partner.svid()?.audience(), ["https://api.partner.example"]);
# Ok(())
# }
```

## Cross-checking the tenant claim

The SPIFFE path carries the tenant slug and the `tid` claim carries the
tenant UUID. Both are written by the issuer, and nothing ties them together
unless you do. Give the resolver a lookup with
`JwtSvidResolver::with_tenant_lookup`: it maps the slug to the tenant you
registered for it, and the token is refused when the slug is unknown or maps
to a different tenant than `tid`. A resolver with no lookup refuses every
token. Where you have no registry and trust the issuer to have kept the two
claims consistent, say so with `JwtSvidResolver::without_tenant_cross_check()`,
a waiver by name in line with the verifier's `allow_any_*` ones.

## Further reading

*Workload identity overview* covers the SPIFFE model and the
unified `Principal` type this resolver produces. *Inbound:
mTLS-SVID* covers the X.509 variant for deployments where mTLS is
practical. *SPIRE Workload API client* covers fetching SVIDs and
bundles from a local agent. *Inbound: federation* covers the cross-trust-domain
patterns. *Cedar policy fundamentals* covers how policies match on
workload principals.
