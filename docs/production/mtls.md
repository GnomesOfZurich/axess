# Behind an mTLS terminator

Mutual TLS authenticates the client at the transport layer. The client
presents an X.509 certificate in the TLS handshake, and the server
validates it against a trust anchor. There is no credential to phish, no
token to leak and no replay window after the handshake.

A certificate identifies a machine. Where the caller is a service, that
is the whole answer: [Inbound: mTLS-SVID](../workload-identity/mtls-svid.md)
covers it, with `MtlsResolver` turning a SPIFFE URI in the leaf into a
`Principal::Workload`.

This chapter covers a person at a kiosk or an internal admin host. The
certificate names the machine, not the user. It shows where the
certificate reaches the process from, how to gate on it, and what the
factor flow behind the gate must still establish.

The feature flag is `mtls` (off by default), enabled with
`features = ["mtls"]` on the `axess` facade.

## Where the certificate comes from

axess does not handle the TLS handshake. A TLS terminator validates the
certificate: rustls in process, or nginx, HAProxy, AWS NLB or Cloudflare
in front. The edge of the stack takes the validated chain from one of
two sources:

- **TLS in process**: `Edge::with_peer::<YourPeer>(proxies).peer_certificates()`.
  Your connect-info type is filled from the acceptor, reading the chain
  the handshake recorded (`ServerConnection::peer_certificates()` under
  tokio-rustls), and implements `Peer`, `IpPeer` and `CertifiedPeer`.
- **A terminator in front**: `Edge::new(proxies).supplied_certificates(f)`.
  `f` receives the request's headers and its peer, and parses the header
  the terminator writes: nginx's `X-SSL-Client-Cert` (the exact header is
  the deployment's choice), HAProxy's `X-Client-Cert` or similar, an AWS
  ALB's `X-Amzn-Mtls-Clientcert`. For AWS NLB with TLS passthrough,
  rustls handles the validation in process.

```rust,ignore
use axess::client_address::TrustedProxies;
use axess::federation::mtls::CertificateDer;
use axess::{AuthStack, Edge};
use axum::http::HeaderMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

const TERMINATOR: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));

/// The chain the terminator passed, leaf first, read only from the
/// terminator itself.
fn from_terminator(headers: &HeaderMap, peer: &SocketAddr) -> Option<Vec<CertificateDer<'static>>> {
    if peer.ip() != TERMINATOR {
        return None;
    }
    parse_terminator_header(headers.get("x-ssl-client-cert")?)
}

let proxies = TrustedProxies::new([TERMINATOR]);
let edge = Edge::new(proxies).supplied_certificates(from_terminator);
let stack = AuthStack::new(app_state, edge);
```

**Security:** `f` must accept the header only from the terminator's
peer. An `f` that reads it from any peer lets a caller who reaches the
service directly present any certificate. The terminator must also
overwrite any such header a client sends, as nginx's
`proxy_set_header X-SSL-Client-Cert $ssl_client_escaped_cert;` does.

### Which ways of serving reach `peer_certificates()`

A `CertifiedPeer` can be filled only where the connect-info value is
built from the TLS session:

- `axum::serve` over a `Listener` of yours whose `Io` is the TLS stream,
  with a connect-info type implementing axum's
  `Connected<IncomingStream<'_, YourListener>>` that reads the session
  through `IncomingStream::io()`, the TLS stream's server connection and
  its `peer_certificates()`;
- any accept loop that builds the connect-info value from the session
  and calls the make service with it: `served.into_make_service()` needs
  only that the type implements axum's `Connected` for what the loop
  hands it.

A server that hands the make service only an address, or a plain
`TcpListener` behind a terminator, cannot fill one. Use
`supplied_certificates(f)` there.

### What `f` sees

The edge does not call `f`. The first reader of a request's chain (a gate
or handler taking `PeerCertificates` or `Option<PeerCertificates>`) calls
it and keeps the chain for later readers of the same request. A request
that reads no chain never pays for the parse. `f` sees the request head
as that first reader does: after every layer between the edge and the
reader.

A layer that strips the terminator's header belongs inside the first
reader on each route: on the routes, inside a gate that takes
`PeerCertificates`. Placed in the edge slot, on `Served`, or around
routes whose handlers are the first readers, it leaves every reader
without a chain: `PeerCertificates` answers 401 and
`Option<PeerCertificates>` reads `None`. The strip fails closed.

### The client address behind the same terminator

The terminator is also the proxy the edge's address walk trusts, so it
must label the client. nginx sets `X-Forwarded-For` with:

```nginx
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
```

or overwrites `X-Real-IP`, which the edge reads only when built from
`TrustedProxies::private_transport().proxy_overwrites_real_ip()` (or an
address set with `proxy_overwrites_real_ip()`):

```nginx
proxy_set_header X-Real-IP $remote_addr;
```

On a Unix socket (`Edge::unix(..)`) a request that carries neither is
refused with 400 before any handler runs. The first such refusal logs
one error naming both lines.

## The trust anchor

The terminator accepts a client certificate only if it chains to a CA
in its trust anchor:

- within one organisation, the organisation's internal CA;
- for a partner integration, the partner's CA or a short list of CAs;
- for consumer-facing deployments, mTLS is the wrong factor. Use OAuth
  or another flow that needs no client certificate.

## The gate

The certificate identifies the machine; the factor flow identifies the
person. Run them separately: a gate in front, an ordinary login method
behind.

The gate is a function attached with `.gate(..)`. It takes
`Option<PeerCertificates>`, which reads `None` when no chain was
presented, and decides whether the certificate may reach the login
routes. This one answers the same 403 with no certificate as with a
refused one:

```rust,ignore
use axess::federation::mtls::PeerCertificates;
use axess::gate_fn;
use axess::prelude::*;

async fn require_org_certificate(
    certificates: Option<PeerCertificates>,
    req: Request,
    next: Next,
) -> Response {
    let Some(certificates) = certificates else {
        return StatusCode::FORBIDDEN.into_response();
    };
    let chain = certificates.chain();
    // Your policy: which CA, which CN or SAN, which expiry window.
    if !issued_by_org_ca(&chain[0]) {
        return StatusCode::FORBIDDEN.into_response();
    }
    next.run(req).await
}

let login_routes = login_routes.gate(gate_fn(require_org_certificate));
```

A reader of the chain compiles only under an edge with a certificate
source. On any other edge `PeerCertificates` is no extractor, so a gate
that could never see a chain does not build.

Behind the gate the user signs in with the tenant's method: password and
TOTP, a passkey or an OAuth provider.

The certificate is not part of the authentication:

- no audit row mentions it. Record the gate's decision yourself if you
  need evidence of the machine;
- the session is not bound to it. A session issued behind the gate lasts
  until it expires, whatever happens to the certificate. Pair short
  session lifetimes with short-lived certificates where that matters.

## Threat model

mTLS resists credential reuse, credential stuffing, password phishing
and replay. It is weak against three attacks:

- **Private-key theft from a compromised device.** An attacker with
  filesystem access copies the key. Keep it in hardware that does not
  export it: a TPM, an HSM or a smartcard.
- **CA compromise.** An attacker who can issue from a trusted CA can
  authenticate as anyone. Keep the issuing CA offline, use short-lived
  certificates and monitor the CA's audit log. For service-to-service
  traffic, a SPIFFE control plane rotates short-lived certificates from
  an attested root.
- **Missing revocation.** Without a check, a revoked certificate keeps
  working. Enable revocation checking at the terminator: OCSP (asks the
  issuer about one certificate), a CRL (the issuer's published list), or
  certificates short-lived enough to expire instead.

## Troubleshooting

**Every reader answers 401, or the gate answers 403 to every
request.** The terminator is probably not requiring client certificates;
some accept a handshake without one and pass the request on. Behind a
terminator, check also that `f` reads the header the terminator writes
and the peer it writes from, and that no header-stripping layer runs
before the first reader.

**Certificates arrive but the gate matches none.** The name may be in a
SAN (DNS name or URI) rather than the CN, or the reverse. Inspect the
certificate (`openssl x509 -in cert.pem -text`) and match on the field
it carries.

**The terminator accepts an unexpected certificate.** Its trust store
holds a CA the deployment did not mean to trust. Use a dedicated trust
store for client certificates, not the server's general CA bundle.

## Further reading

- [Workload identity](../workload-identity/README.md): mTLS where the
  certificate identifies a service.
- [Inbound: mTLS-SVID](../workload-identity/mtls-svid.md): the SPIFFE
  X.509-SVID profile.
- [Security posture](security-posture.md): production crypto
  requirements, including FIPS notes.
