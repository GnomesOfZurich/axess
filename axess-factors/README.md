# axess-factors

[![Version](https://raw.githubusercontent.com/GnomesOfZurich/axess/main/.github/badges/version.svg)](https://crates.io/crates/axess-factors)
[![Status](https://raw.githubusercontent.com/GnomesOfZurich/axess/main/.github/badges/status.svg)](https://github.com/GnomesOfZurich/axess)
[![License](https://raw.githubusercontent.com/GnomesOfZurich/axess/main/.github/badges/license.svg)](https://github.com/GnomesOfZurich/axess#licence)

[crates.io](https://crates.io/crates/axess-factors) · [docs.rs](https://docs.rs/axess-factors) · [Book](https://gnomesofzurich.github.io/axess/) · [GitHub](https://github.com/GnomesOfZurich/axess)

Verifiers and protocol primitives for the [Axess](https://github.com/GnomesOfZurich/axess) library: passwords and one-time codes, FIDO2, LDAP, OAuth/OIDC, JWT, mTLS and bearer tokens.

The crate holds no sessions and needs no web framework; only the `bearer` feature pulls in Axum. Most applications use it through the `axess` facade.

## Capabilities

- **Password**: Argon2id hashing and verification on `argon2`, with a cost floor of 19 MiB and an optional breached-password check.
- **TOTP** (RFC 6238) and **HOTP** (RFC 4226): SHA-1, SHA-256 and SHA-512, secret generation, `otpauth://` URIs, constant-time code comparison.
- **Email OTP** and **recovery codes**.
- **FIDO2 / WebAuthn**, **LDAP bind**, **OAuth 2.0 / OIDC** (with DPoP and the FAPI 2.0 client profile), **social login** over plain OAuth 2.0, **JWT** verification, **mTLS** and **bearer** tokens, each behind its feature.
- Decoded secrets are held in `Zeroizing` buffers, wiped on drop.

## Feature flags

The defaults are `password`, `totp`, `hotp`, `email_otp` and `recovery_code`. Every other feature is opt-in; the [crate documentation](https://docs.rs/axess-factors) lists them.

## Usage

```rust
use axess_factors::{
    hash_new_password, verify_password, Argon2Cost, PasswordRules,
    generate_totp_secret, build_totp_uri,
};
use axess_rng::SystemRng;
use std::time::Duration;

// A password a person just chose: refused if over MAX_PASSWORD_BYTES or if it
// fails the rules, then hashed at the cost the deployment verifies under.
// Inside an axess-core service, call `AuthnService::hash_chosen_password`,
// which hashes at the service's own cost.
let cost = Argon2Cost::new(64 * 1024, 3, 1).expect("above the 19 MiB floor");
let hash = hash_new_password("My-secure-password1", &PasswordRules::default(), cost)
    .expect("meets the rules");
verify_password("My-secure-password1", &hash).expect("should match");

// TOTP: a secret from an injected RNG, and the URI for an authenticator app.
let secret = generate_totp_secret(&SystemRng);
let uri = build_totp_uri("alice@example.com", "MyApp", &secret, 6, Duration::from_secs(30))
    .expect("valid digits and period");
// verify_totp(&secret, code, now, TotpVerifyParams { .. }) -> Option<step>
// verify_hotp(&secret, code, counter, length, window, algorithm) -> Option<counter>
```

## Public API

| Function | Purpose |
|---|---|
| `hash_new_password(password, &rules, cost)` | Refuses a password over `MAX_PASSWORD_BYTES` or failing the rules, then Argon2id-hashes it at `cost` (PHC string) |
| `generate_password_hash(password)` | Argon2id hash at the pinned cost with no checks, for a value already accepted |
| `verify_password(password, hash)` | Checks a password against its PHC hash |
| `generate_totp_secret(rng)` | 160-bit random secret, base32-encoded |
| `verify_totp(secret, code, now, params)` | TOTP verification with a configurable window |
| `verify_hotp(secret, code, counter, ...)` | HOTP verification with a look-ahead window |
| `build_totp_uri(label, issuer, secret, ...)` | `otpauth://` URI for QR codes |

## License

[MIT](https://github.com/GnomesOfZurich/axess/blob/main/LICENSE-MIT) OR [Apache-2.0](https://github.com/GnomesOfZurich/axess/blob/main/LICENSE-APACHE)

## Security

[SECURITY.md](https://github.com/GnomesOfZurich/axess/blob/main/SECURITY.md) says how to report a vulnerability.
