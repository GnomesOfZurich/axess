# axess-identity

[![Version](https://raw.githubusercontent.com/GnomesOfZurich/axess/main/.github/badges/version.svg)](https://crates.io/crates/axess-identity)
[![Status](https://raw.githubusercontent.com/GnomesOfZurich/axess/main/.github/badges/status.svg)](https://github.com/GnomesOfZurich/axess)
[![License](https://raw.githubusercontent.com/GnomesOfZurich/axess/main/.github/badges/license.svg)](https://github.com/GnomesOfZurich/axess#licence)

[crates.io](https://crates.io/crates/axess-identity) · [docs.rs](https://docs.rs/axess-identity) · [Book](https://gnomesofzurich.github.io/axess/) · [GitHub](https://github.com/GnomesOfZurich/axess)

Identity primitives for the [Axess](https://github.com/GnomesOfZurich/axess) workspace.

A small foundation crate. It depends on [`axess-rng`](https://crates.io/crates/axess-rng) (the injected `SecureRng`), `uuid`, `thiserror`, `sha2` (a session's key is a SHA-256 of its id) and `serde_json` (principal attributes), with `serde`, `rkyv` and `sqlx` optional. No tokio, no axum, no Cedar: axess-core adds the session integration and the Cedar entities.

## What's in here

- **Typed identifiers**: `TenantId`, `UserId`, `DeviceId`, `SessionId`, `EventId`. Each is a `Uuid` newtype made with the `define_id!` macro; the crate's `serde`, `rkyv` and `sqlx` features add those implementations.
- **The session key**: `SessionKey`, the SHA-256 of a fixed tag and a `SessionId`, 64 lowercase hexadecimal characters. Session stores, registries, audit records, log lines and `HumanPrincipal` name a session by it, so none holds a value a cookie carries. `SessionKey::of` is the one way from an id to its key; `SessionKey::from_recorded` also reads a record that holds the id.
- **Text for a log line**: `log_text::escapes` names what outside text may not carry raw into a log line or an error (control characters, line and paragraph separators, bidirectional controls, zero-width characters, the byte order mark, the Hangul fillers); `log_text::log_safe` escapes and bounds such text. Every axess crate uses this predicate.
- **Principals**: `Principal { Human, Workload }`, the SPIFFE-shaped `WorkloadId`, `TrustDomain` and `Issuer`, and the async `PrincipalResolver` trait every inbound authentication path implements. [`docs/workload-identity/README.md`](https://github.com/GnomesOfZurich/axess/blob/main/docs/workload-identity/README.md) has the design.

## Usage

```rust
use axess_identity::{TenantId, UserId, define_id};
use axess_rng::SystemRng;

let tenant = TenantId::new(&SystemRng);    // a fresh v4 UUID from the injected RNG
let user = UserId::new(&SystemRng);
let parsed: TenantId = "0193...".parse()?; // FromStr from the hyphenated form

// An application defines its own id types the same way:
define_id!(pub InvoiceId);
```

## Licence

Dual-licensed under [MIT](https://github.com/GnomesOfZurich/axess/blob/main/LICENSE-MIT) and [Apache-2.0](https://github.com/GnomesOfZurich/axess/blob/main/LICENSE-APACHE).
