# Inbound: SPIFFE X.509-SVID via mTLS

A workload authenticates over mTLS by presenting a leaf X.509
certificate that carries its SPIFFE identity in a Subject
Alternative Name URI. The TLS handshake validates the certificate
against the trust-domain CA bundle, the application reads the
SPIFFE URI from the SAN, and the resulting identity becomes a
`Principal::Workload`. It suits service-to-service traffic where mTLS
is already in place: a service mesh, a load balancer that preserves
client certificates, a direct VPC peering.

The feature flag is `mtls` (off by default).

## The credential

### The credential shape

An X.509-SVID is an X.509 leaf certificate whose Subject Alternative
Name extension holds a URI of the form `spiffe://<trust_domain>/<path>`.
The trust domain's CA signs the chain; the SAN URI is the identity the
resolver reads.

The resolver reads exactly one SPIFFE URI. A leaf with more than one URI
SAN, of whatever scheme, is refused (taking "the first" would let whoever orders the SAN pick
the identity), and so is a leaf that may sign certificates: one with
`basicConstraints` CA set, or with `keyCertSign` or `cRLSign` in its key
usage. An X.509-SVID is a leaf, not a CA.

#### Root store requirement

The resolver compares the certificate's trust domain with the one you
pinned; it does not validate the chain. Chain validation is the terminator's,
and it validates against whatever roots it was given. If the client-certificate
root store holds the CA bundles of several trust domains, any of those
authorities can mint a certificate that chains correctly and names a path in
your trust domain's namespace, and the pinned-domain comparison is then the
only thing between them and your workloads. Either give the terminator
only the bundle of the trust domain the resolver pins (one resolver and one
root store per trust domain), or have the terminator verify against a
per-domain bundle. For a rustls terminator on a node with a SPIRE agent, the `spire`
feature's `SpiffeClientCertVerifier` is that per-domain verifier, on the
agent's bundles as they are at each handshake. With
`SpiffeClientCertVerifier::with_peer_ids` it also refuses, in the handshake,
a client of the pinned trust domain whose SPIFFE ID it does not name;
*SPIRE Workload API client* covers it.

### Where the certificate comes from

Axess does not handle the TLS handshake. The handshake happens
where TLS terminates (rustls in the application process, a sidecar
proxy in a service mesh, a load balancer in front of the
application). The terminator validates the certificate chain
against the configured CA bundle, accepts or rejects the
connection, and on acceptance makes the certificate available to
the application.

The mechanism for making the certificate available depends on the
terminator, and reading it is the application's: axess reads no
connection and no header. For rustls in process, the application
reads the chain the handshake recorded
(`ServerConnection::peer_certificates()` under tokio-rustls, or an
equivalent connector callback). For a sidecar proxy (Istio, Linkerd,
Envoy in a service mesh), what reaches the application depends on
the proxy. Envoy, and Istio through it, can be configured to forward
the certificate in the `X-Forwarded-Client-Cert` header, which the
application parses back into a certificate. Linkerd's `l5d-client-id`
header carries the client's identity name, not a certificate, so it
cannot feed this resolver. For a load balancer in passthrough TLS mode,
rustls handles the validation in-process; for a load balancer in
mTLS-terminating mode (AWS ALB with mTLS, Cloudflare with
client-cert auth, nginx with `ssl_verify_client`), the load
balancer forwards the certificate in a header whose name and
format depend on the product. Take only the header of a mode that
verifies: an ALB in its passthrough mode forwards any certificate
unchecked, in `X-Amzn-Mtls-Clientcert`.

The edge of the stack takes the chain from one of two sources. Behind a
terminator, `supplied_certificates(f)` names a function that parses the
terminator's header and receives the request's peer; with TLS in
process, the connect-info type your acceptor fills implements
`CertifiedPeer`, and `peer_certificates()` reads it. *Behind an mTLS
terminator* says which ways of serving can fill one.

```rust
use axess::client_address::TrustedProxies;
use axess::federation::mtls::CertificateDer;
use axess::Edge;
use axum::http::HeaderMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

const TERMINATOR: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));

fn from_terminator(headers: &HeaderMap, peer: &SocketAddr) -> Option<Vec<CertificateDer<'static>>> {
    // The chain is leaf first; read only from the terminator's own address.
    if peer.ip() != TERMINATOR {
        return None;
    }
    extract_cert_from_terminator(headers.get("x-forwarded-client-cert")?)
}

# use axess_check_book::setup::workload::tls::{Authority, extract_cert_from_terminator, forwarded};
# fn main() -> Result<(), Box<dyn std::error::Error>> {
let edge = Edge::new(TrustedProxies::new([TERMINATOR])).supplied_certificates(from_terminator);
# drop(edge);
# let billing = Authority::new()?.svid("spiffe://prod.example.com/billing/acme")?;
# let headers = HeaderMap::from_iter([("x-forwarded-client-cert".parse()?, forwarded(&billing)?)]);
# let read = |peer: [u8; 4]| from_terminator(&headers, &SocketAddr::from((peer, 443)));
# assert_eq!(read([10, 0, 0, 5]), Some(vec![billing.certificate.clone()]));
# assert_eq!(read([203, 0, 113, 9]), None);
# Ok(())
# }
```

`extract_cert_from_terminator` is yours: it decodes your terminator's header
into the chain, leaf first, and answers `None` for one it cannot read.

The extraction must accept a certificate only from a source the
deployment trusts. A request that arrives directly at the
application with a forged `X-Forwarded-Client-Cert` header must
not be accepted: `f` receives the peer for that check. Run the
application on a socket the terminator owns and reject direct
connections at the network layer as well.

## Wiring it up

### The resolver

`MtlsResolver` reads the SPIFFE URI out of the leaf certificate,
checks it against the configured trust domain, looks the tenant up from
the certificate's own slug, and produces a `Principal::Workload`.

```rust
use std::collections::HashMap;

use axess::authn::TenantId;
use axess::federation::mtls::{CertificateDer, MtlsError, MtlsResolver};
use axess::workload::{PrincipalResolver, TrustDomain};

/// The resolver of the workload that presented `chain`.
fn caller(
    chain: &[CertificateDer<'static>],
    trust_domain: TrustDomain,
    // Your registry, a cached map say. The resolver looks up in it the slug
    // of the certificate's SPIFFE ID, after it has parsed the leaf.
    tenants: HashMap<String, TenantId>,
) -> Result<MtlsResolver, MtlsError> {
    MtlsResolver::from_chain(chain, trust_domain, move |slug| tenants.get(slug).copied())
}

# use axess::workload::IdentityError;
# use axess_check_book::setup::workload::{tenants, tls::Authority};
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let authority = Authority::new()?;
# let chain = [authority.svid("spiffe://prod.example.com/billing/acme")?.certificate];
# let other_chain = [authority.svid("spiffe://staging.example.com/billing/acme")?.certificate];
let trust_domain = TrustDomain::new("prod.example.com")?;
let principal = caller(&chain, trust_domain.clone(), tenants("acme"))?.resolve().await?;
assert_eq!(principal.tenant_id(), &tenants("acme")["acme"]);

// A workload of another trust domain is refused.
let refused = caller(&other_chain, trust_domain, tenants("acme"))?.resolve().await;
assert!(matches!(refused, Err(IdentityError::InvalidSpiffeId(_))));
# Ok(())
# }
```

A handler gets the chain from its `PeerCertificates` argument
(`&certificates.chain()`), and a certificate step, below, is handed it.

`from_chain` takes the leaf from the chain and returns
`MtlsError::EmptyChain` if there is none. Where you already hold a leaf, from a terminator that
hands you one certificate rather than a chain, `MtlsResolver::new` takes it
directly and is infallible.

Either way the resolver holds the leaf, the trust domain it accepts,
and the slug-to-tenant lookup; the registry behind the lookup is yours.
The tenant always follows from the certificate being resolved: no
tenant chosen before the certificate was read can be handed in. The
terminator has validated the chain; the resolver parses the SAN URI and
checks the trust domain.

### A route for workloads

In an Axum application the resolver is a certificate step, and the routes
that only workloads call stand under the stack's workload check. With the
`from_terminator` of *Where the certificate comes from*:

```rust
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axess::client_address::TrustedProxies;
use axess::federation::mtls::{CertificateDer, MtlsResolver};
use axess::workload::{AuthWorkloadPrincipal, TrustDomain};
use axess::{AuthStack, Edge, Presented, Stacked, WorkloadSteps, level};
use axum::{Router, http::HeaderMap, routing::get};

async fn report(workload: AuthWorkloadPrincipal) -> String {
    format!("hello, {}", workload.workload_id)
}

# use axess_check_book::setup::workload::tls::{Authority, extract_cert_from_terminator, forwarded};
# use axess_check_book::setup::workload::{answer, tenants};
# use axum::{body::Body, extract::ConnectInfo, http::Request};
# const TERMINATOR: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
# fn from_terminator(headers: &HeaderMap, peer: &SocketAddr) -> Option<Vec<CertificateDer<'static>>> {
#     (peer.ip() == TERMINATOR).then(|| headers.get("x-forwarded-client-cert"))
#         .flatten().and_then(extract_cert_from_terminator)
# }
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let authority = Authority::new()?;
# let billing = authority.svid("spiffe://prod.example.com/billing/acme")?;
# let staging = authority.svid("spiffe://staging.example.com/billing/acme")?;
# let tenants = Arc::new(tenants("acme"));
let edge = Edge::new(TrustedProxies::new([TERMINATOR])).supplied_certificates(from_terminator);
let stack = AuthStack::new((), edge);
let trust_domain = TrustDomain::new("prod.example.com")?;

let svid = WorkloadSteps::with_certificates(
    move |_: &Presented<'_>, chain: &[CertificateDer<'static>]| {
        let tenants = tenants.clone();
        MtlsResolver::from_chain(chain, trust_domain.clone(), move |slug| {
            tenants.get(slug).copied()
        })
        .ok()
    },
);
let services: Router<Stacked<level::Workload, _, _>> = Router::new().route("/report", get(report));
let services = stack.workloads(svid, services);
let served = stack.edge(services).serve();

# let app = served.into_test_router((TERMINATOR, 443).into());
let presenting = |client| Request::get("/report").header("x-forwarded-client-cert", client);

let request = presenting(forwarded(&billing)?).body(Body::empty())?;
let (status, body) = answer(&app, request).await?;
assert_eq!((status, body.as_str()), (200, "hello, spiffe://prod.example.com/billing/acme"));

// A workload of another trust domain, and a request with no certificate.
let request = presenting(forwarded(&staging)?).body(Body::empty())?;
assert_eq!(answer(&app, request).await?.0, 401);
assert_eq!(answer(&app, Request::get("/report").body(Body::empty())?).await?.0, 401);

// The header is worth nothing from an address that is not the terminator's.
let direct = SocketAddr::from(([203, 0, 113, 9], 443));
let request = presenting(forwarded(&billing)?).extension(ConnectInfo(direct));
assert_eq!(answer(&app, request.body(Body::empty())?).await?.0, 401);
# Ok(())
# }
```

`app` is the served router, `forwarded` writes the terminator's header and
`answer` sends a request. The step runs only when the client presented a
certificate.

### The validation flow

Two error types are in play; which one you see depends on the function
you call.

`peek_spiffe` is the parsing step, and it reports `MtlsError`. It
parses the leaf's DER, where a failure is `MtlsError::CertParse`, then
reads the Subject Alternative Name extension. A certificate with no
SAN yields `MtlsError::NoSan`; one whose SAN carries no URI, or whose
one URI is not a `spiffe://` URI, yields `MtlsError::NoSpiffeUri`. A
SAN with more than one URI entry, and a leaf that may sign
certificates, yield `MtlsError::Identity` carrying
`IdentityError::InvalidSpiffeId`. The URI is then parsed as a
SPIFFE ID and decomposed into
`spiffe://<trust_domain>/<service>/<tenant_slug>`; a URI that is
malformed, or whose path does not match that shape, yields
`MtlsError::Identity`, which carries the underlying `IdentityError`.
`MtlsError::EmptyChain` comes from `MtlsResolver::from_chain` rather
than from parsing, and means the chain held no leaf at all.

`resolve` is the `PrincipalResolver` step, and it reports
`IdentityError`, because that is what the trait returns for every
resolver. It runs `peek_spiffe` on the leaf again, so the identity comes
through one path rather than from whatever code peeked at it earlier,
then compares
the presented trust domain against the configured one. A mismatch is
`IdentityError::InvalidSpiffeId`, naming both domains, and is logged at
`warn`. A tenant slug the lookup does not know is
`IdentityError::NotAuthenticated`, logged at `warn`. An
`MtlsError::Identity` from the parse passes through as the
`IdentityError` it carries, so a malformed URI, a path of the wrong
shape, a second URI SAN or a signing leaf is
`IdentityError::InvalidSpiffeId`. The other parse failures
(`CertParse`, `NoSan`, `NoSpiffeUri`) collapse to
`IdentityError::NotAuthenticated`, with the specific `MtlsError`
logged at `debug`.

A caller presenting a bad certificate learns only that it was rejected;
the log says which of `CertParse`, `NoSan` or `NoSpiffeUri` it was. For
the distinction in your own code, call `peek_spiffe` yourself.

The resolver keeps no tenant registry of its own: `resolve` calls the
lookup you gave it on the slug of the certificate it parsed, and puts
the `TenantId` it answers into the principal.

### What the principal looks like

A successful validation produces:

```rust
use std::collections::BTreeMap;

use axess::principal::Principal;
use axess::workload::{Issuer, TrustDomain, WorkloadId, WorkloadPrincipal};

# use axess::{federation::mtls::MtlsResolver, workload::PrincipalResolver};
# use axess_check_book::setup::workload::tls::Authority;
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let leaf = Authority::new()?.svid("spiffe://prod.example.com/billing/acme")?.certificate;
# let acme_tenant_id = axess::testing::tenant("acme");
# let lookup = move |slug: &str| (slug == "acme").then_some(acme_tenant_id);
# let principal = MtlsResolver::new(leaf, TrustDomain::new("prod.example.com")?, lookup)
#     .resolve()
#     .await?;
assert_eq!(
    principal,
    Principal::Workload(WorkloadPrincipal {
        workload_id: WorkloadId::parse("spiffe://prod.example.com/billing/acme")?,
        trust_domain: TrustDomain::new("prod.example.com")?,
        issuer: Issuer::Mtls,
        tenant_id: acme_tenant_id, // what your lookup answered for "acme"
        tenant_slug: "acme".into(),
        service_name: "billing".into(),
        attributes: BTreeMap::new(), // always empty from MtlsResolver
    })
);
# Ok(())
# }
```

`attributes` is always empty here. `MtlsResolver` puts nothing in it,
and the certificate is not carried on the principal. Read X.509 detail
you want downstream (the serial number for audit, the expiry for
short-lived-cert tracking, a custom extension) from the chain itself,
leaf first, where you need it: a handler or gate takes
`PeerCertificates` under an edge with a certificate source
(`Edge::peer_certificates` or `Edge::supplied_certificates`), and a
certificate step (`WorkloadSteps::with_certificates` or
`and_certificates`) is handed the chain beside the request. The field
exists on `WorkloadPrincipal` for resolvers that do populate it from
claims.

## Combining with other resolvers

A common shape is mTLS as the proof of the calling workload plus a
session cookie or a JWT as the proof of the user behind it: the mTLS
resolver establishes the workload, the session or JWT the human. Each
layer resolves to its own
`Principal`, and a Cedar request has one principal, so a policy sees
both only when the application passes the second identity in itself:
for instance the human as the principal and the workload's identity in
the request context, through `for_user_id_with_context`.

*Delegated and OBO access* covers the pattern from the OBO side.

## Threat model

Against token theft: there is no token. The credential is a
private key the workload holds; an attacker without the key cannot
present the certificate.

Against in-flight tampering: the TLS layer protects against it.
The certificate is bound to the TLS session; an attacker on the
wire cannot substitute a different certificate without breaking
the handshake.

Against replay: the certificate is short-lived (SPIRE typically
rotates SVIDs every few hours) and bound to a TLS session. Replay
across sessions requires the private key, which the attacker does
not have.

The remaining attack surface is the issuing CA. A compromised CA
can issue compromised certificates, and the validation cannot
detect it. The defence is operational: secure the issuing CA,
monitor the issuance log, rotate the CA's signing key on a
schedule.

The other remaining surface is the workload's private-key
storage. A workload that stores its key in a file on disk is
vulnerable to file-system compromise; a workload that stores its
key in a hardware enclave (TPM, HSM, KMS) is much harder to
compromise. SPIRE supports both.

## Troubleshooting

If the chain is empty (`EmptyChain`, or a `PeerCertificates` reader
answering 401) for connections that should work, the terminator
is not requesting a client certificate, or your certificate source is
not reading the one it passed. Inspect what the terminator reports
before the resolver runs.

If `resolve` returns `IdentityError::NotAuthenticated`, the debug log
carries the real reason. `NoSan` or `NoSpiffeUri` means the certificate
does not carry a SPIFFE URI in its Subject Alternative Name. Inspect
it with `openssl x509 -in cert.pem -text` to see what SAN entries are
present, and update the issuer's configuration to include the SPIFFE
URI. `CertParse` means the bytes are not a certificate at all, which
usually means the middleware picked up the wrong header or forwarded a
PEM where DER was expected.

If `resolve` returns `IdentityError::InvalidSpiffeId`, read the
message. "trust domain mismatch" means a workload from another trust
domain connected; if that is intentional, see *Inbound: federation*.
`SPIFFE path is not <service>/<tenant_slug>` means the path does not
have the shape axess decomposes. The shape is fixed, so the issuer's
path convention must change.
"more than one URI SAN" and "must not be a signing certificate" mean
the issuer minted a leaf that is not an X.509-SVID; any other message
says what in the URI is malformed (its length, a query, a port, the
trust domain or a path segment).

If `resolve` answers `NotAuthenticated` although the certificate parses, the
`tenant_slug` in the path is not one your lookup knows. That is your
mapping to fix, not axess's.

## Further reading

*Workload identity overview* covers the SPIFFE model and the
unified `Principal` type. *Inbound: JWT-SVID* covers the bearer
token variant for deployments where mTLS is impractical. *Inbound:
federation* covers cross-trust-domain patterns. *Behind an mTLS
terminator* covers the certificate sources of the stack's edge.
