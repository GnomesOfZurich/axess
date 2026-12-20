# axess-testing

Test fixtures for applications built on [axess](https://crates.io/crates/axess):

- `durations`: durations at the edges of the time types' range, for
  table-driven tests of TTLs and intervals.
- `ipv6_forms`: IPv6 address forms that carry an IPv4 address or share a
  `/64`, for address screens and throttles.
- `mock_tracing`: capture `tracing` events, or the lines a formatter prints,
  and assert on them.
- `oauth_wiremock`: an OIDC discovery document, a JWKS endpoint and an RSA key
  pair for a `wiremock` identity provider.
- `readiness`: an inner `tower` service that is pending or fails when asked
  whether it is ready, for a test that a middleware passes that on.
- `stall`: a gate and a never-completing future, for tests that cancel a
  request at a chosen await point.
- `stopwatch`: the real duration of real work, the one read of the machine's
  clock a test makes.

Take it as a **dev-dependency** only:

```toml
[dev-dependencies]
axess-testing = "0.21"
```

It carries `wiremock` and `rsa`, which must not reach a release build; the
workspace's `cargo deny` policy admits `wiremock` only as a dev-dependency.

Licensed under either of MIT or Apache-2.0 at your option.
