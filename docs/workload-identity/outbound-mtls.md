# Outbound: mTLS

Your application presents an X.509 client certificate in the
outbound TLS handshake to a downstream service that requires mTLS. The credential is the
application's workload identity in X.509 form, typically an
X.509-SVID issued by SPIRE or an equivalent. The downstream
validates the certificate against its trust anchor and accepts
or rejects the connection.

The feature flag is `outbound-mtls` (off by default).

## When to use it

Outbound mTLS suits service-to-service traffic where mTLS is the
standard: a SPIFFE-based mesh, an internal network where everything
speaks mTLS, a partner integration that agreed on it. The certificate
identifies the application to the downstream; no bearer token travels
with the request. Authentication happens once per connection, in the
handshake, so there is no per-request authentication state.

## Configuration

`OutboundMtlsClient` holds the certificate and key and provides
them to the outbound TLS handshake. The
configuration:

```rust
use axess::workload::outbound::mtls_client::OutboundMtlsClient;

# fn main() -> Result<(), Box<dyn std::error::Error>> {
# let authority = axess_check_book::setup::workload::tls::Authority::new()?;
# let svid = authority.svid("spiffe://prod.example.com/billing/acme")?;
# let (cert_chain_pem, private_key_pem) = (svid.certificate_pem.into_bytes(), svid.key_pem.into_bytes());
# let ca_bundle_pem = authority.pem().into_bytes();
// The client takes the material, not paths to it: reading and reloading
// the files is yours, which is what lets an SVID come from a SPIFFE
// Workload API socket rather than from disk.
let client = OutboundMtlsClient::new_from_pem(&cert_chain_pem, &private_key_pem)?
    .with_server_roots_pem(&ca_bundle_pem)?;
# assert!(client.rustls_client_config(axess::tls::default_provider()).is_ok());
# Ok(())
# }
```

`new_from_pem` takes the certificate chain, leaf first, and the
matching private key, both as PEM bytes; `new_from_der` takes them as
DER. The client parses them at construction and holds the parsed
material, so the buffers they came from can be wiped.

`with_server_roots_pem` pins the trust anchor for the downstream's
server certificate, and `with_server_roots` takes a root store you
built. With neither, `rustls_client_config` refuses to build a
configuration and answers `MtlsClientError::ClientConfig`: rustls
requires explicit roots, and the client does not guess them.

Where the material comes from is the application's: files a sidecar
writes, a secret store, or a SPIRE agent's socket. For the last, the
`spire` feature builds the client from a fetched SVID
(`X509Svid::outbound_mtls_client`, with the server's roots pinned by
the caller); *SPIRE Workload API client* is its chapter.

## The TLS handshake

The client integrates with your HTTP client (typically
`reqwest`, but the pattern generalises) through the rustls
`ClientConfig` it builds:

```rust
use std::sync::Arc;

use axess::workload::outbound::mtls_client::OutboundMtlsClient;
use reqwest::Client;

# use axess_check_book::setup::workload::tls::{Authority, serve};
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let authority = Authority::new()?;
# let svid = authority.svid("spiffe://prod.example.com/billing/acme")?;
# let (cert_chain_pem, private_key_pem) = (svid.certificate_pem.into_bytes(), svid.key_pem.into_bytes());
# let ca_bundle_pem = authority.pem().into_bytes();
# let downstream = serve(authority.server_config()?).await?;
let mtls = OutboundMtlsClient::new_from_pem(&cert_chain_pem, &private_key_pem)?
    .with_server_roots_pem(&ca_bundle_pem)?;
// Arc<rustls::ClientConfig>, built with the provider passed
let config = mtls.rustls_client_config(axess::tls::default_provider())?;

let http_client = Client::builder()
    .tls_backend_preconfigured(Arc::unwrap_or_clone(config))
    .build()?;

let response = http_client
    .get(format!("{downstream}/data"))
    .send()
    .await?;
assert_eq!(response.text().await?, "spiffe://prod.example.com/billing/acme");

// A client that presents no certificate does not get through the handshake.
# let root = reqwest::Certificate::from_pem(&ca_bundle_pem)?;
# axess::tls::install_default_provider()?;
let no_certificate = Client::builder().tls_certs_only([root]).build()?;
assert!(no_certificate.get(format!("{downstream}/data")).send().await.is_err());
# Ok(())
# }
```

`downstream` is the base URL of a service that answers each caller with the
identity in its certificate.

`rustls_client_config` returns an `Arc<ClientConfig>` with the
certificate, key, and trust anchor configured, built with the rustls
`CryptoProvider` it is passed. `axess::tls::default_provider()` is
aws-lc-rs, the provider axess is built and tested with, offering the
post-quantum hybrid key exchange groups X25519MLKEM768 and
SecP256r1MLKEM768, then SECP384R1 (see
[Security posture](../production/security-posture.md#key-exchange));
a process that runs on another passes that one, and a deployment held
to CNSA 2.0 passes `axess::tls::cnsa_transition_provider()`. The
configuration offers the groups and cipher suites of the provider it is
passed, over TLS 1.2 or 1.3 as its cipher suites allow: the downstream
server need not be a SPIFFE
workload. The provider the process installed is
not read, so building the configuration neither panics when none is
installed (as rustls does when its crate features name both aws-lc-rs
and ring) nor installs one. A provider that serves no TLS version is
refused with `MtlsClientError::ClientConfig`. `tls_backend_preconfigured`
on `reqwest` 0.13 takes the `ClientConfig` itself, not the `Arc` (with an
`Arc`, `build` fails), so the example unwraps it; other HTTP clients
have similar integration points.

The handshake validates the downstream's server certificate against
the trust anchor you pinned (there is no fallback to the system
store), then presents
the client certificate. If the downstream requires the client
certificate and yours is missing or
invalid, the handshake fails. If the downstream does not require
the certificate, the handshake succeeds and the certificate is
ignored.

## Certificate rotation

SPIRE rotates X.509-SVIDs on a schedule the operator configures
(typically every few hours). An `OutboundMtlsClient` holds the
certificate it was constructed with and does not reload: a rotation
means a new client, and a new `ClientConfig` from it, handed to the
HTTP client that makes the next connection. How the application
learns of a rotation depends on where its certificate comes from.

With certificates on disk, the writer replaces the files atomically
(a temporary file plus a rename, so a read sees the old pair or the
new, never a truncated file), and the application watches the files
or re-reads them on a schedule well inside the certificate's
lifetime. A re-read that finds a malformed certificate should keep
the previous client: it works until the previous certificate expires,
so a botched rotation does not bring the service down at once.

With a SPIRE agent, the `spire` feature's `X509Source` follows the
agent's rotation, and `X509Source::rustls_client_config` builds one
configuration that presents whatever SVID the source holds at each
handshake, so nothing is rebuilt. It verifies the server by its
SPIFFE ID rather than by a DNS name; *SPIRE Workload API client*
covers both that and the snapshot form for a downstream verified by
name.

## When the downstream is also axess

The calling side presents its X.509-SVID through `outbound-mtls`; the
receiving side validates it with the `mtls` resolver of *Inbound:
mTLS-SVID*, and its principal is the calling service's identity; the
downstream of the example above is one. No
further integration and no sidecar proxy is needed, and the audit
trail records the same identity at every hop.

## Threat model

Outbound mTLS shares the threat model of the X.509-SVID inbound
case from *Inbound: mTLS-SVID*. Key storage is the
biggest concern: a workload whose private key is on disk is
vulnerable to filesystem compromise; a workload whose key lives
in a TPM, HSM, or KMS is much harder to compromise.

The additional concern for outbound is the downstream's trust
configuration. A misconfigured downstream that accepts any
client certificate from any CA (or that does not require client
certificates at all) defeats the authentication. That configuration is
the downstream's to keep correct.

## Troubleshooting

If the handshake fails with a certificate-validation error, first
see which side refused. An error your client raises (rustls reports
`Error::InvalidCertificate`, for instance `UnknownIssuer`) means the
downstream's server certificate does not chain to the roots you
pinned; fix the roots given to `with_server_roots_pem` or
`with_server_roots`. An alert from the downstream (rustls reports
`Error::AlertReceived`, for instance `UnknownCA` or `BadCertificate`)
means the downstream does not trust your CA. Its trust bundle must
include your CA; that is the downstream's configuration, not the
client's.

If the handshake succeeds but the downstream returns 401 on every
request, the downstream authorises the certificate's identity as well as
authenticating it, and the authorisation fails. Check
the downstream's authorisation policy: it may require a particular
SPIFFE path, issuer or X.509 extension that your certificate does
not have.

If handshakes start failing some hours after a deployment, the
certificate has expired and nothing replaced it: the client holds
the certificate it was built with. Check what rebuilds the client on
rotation. With the `spire` feature, a read of the source answers
`SpireError::Expired` in that state. The
`workload_credential_refresh_failed` counter counts the failed
refreshes by credential kind; its history in your metrics backend
shows when the agent stopped answering.

## Further reading

*Inbound: mTLS-SVID* covers the receiving side of the same
machinery. *Workload identity overview* covers the SPIFFE model
both sides use. *Cloud STS exchange* covers the alternative
pattern for downstreams that require bearer tokens rather than
mTLS. *SPIRE Workload API client* covers taking the certificate
from a local SPIRE agent. *Operations runbook* covers the certificate
rotation and the key-storage choices for production deployments.
