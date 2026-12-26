# axess-testing

Test fixtures for applications built on [axess](https://crates.io/crates/axess):

- `cookie_fields`: the `Cookie` fields a browser may send beside the cookie
  a server set, as one table for every reader of them.
- `durations`: durations at the edges of the time types' range, for
  table-driven tests of TTLs and intervals.
- `ipv6_forms`: IPv6 address forms that carry an IPv4 address or share a
  `/64`, for address screens and throttles.
- `jwk_uses`: what a published key may be used for, by its `use` and
  `key_ops`, for every path that verifies a signature with one.
- `mock_tracing`: capture `tracing` events, or the lines a formatter prints,
  and assert on them.
- `oauth_wiremock`: an OIDC discovery document, a JWKS endpoint and an RSA key
  pair for a `wiremock` identity provider.
- `readiness`: an inner `tower` service that is pending or fails when asked
  whether it is ready, for a test that a middleware passes that on.
- `signing_leaf_forms`: the forms in which a certificate says that it may sign
  others, in DER and not, for tests of a reader that refuses such a leaf.
- `stall`: a gate and a never-completing future, for tests that cancel a
  request at a chosen await point.
- `stopwatch`: the real duration of real work, the one read of the machine's
  clock a test makes.
- `uri_name_forms`: the forms a certificate's URI name can be written in, of
  which DER has one, for tests of a reader of certificates.

Take it as a **dev-dependency** only:

```toml
[dev-dependencies]
axess-testing = "0.22"
```

It carries `wiremock` and `rsa`, which must not reach a release build; the
workspace's `cargo deny` policy admits `wiremock` only as a dev-dependency.

Licensed under either of MIT or Apache-2.0 at your option.
