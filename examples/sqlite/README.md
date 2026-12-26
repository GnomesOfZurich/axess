# Axess Example: The Reference Application

The whole authentication lifecycle on SQLite: signup, login, TOTP with recovery codes, password reset, sessions, rate limiting, health checks and metrics. Start here to see how the pieces fit together.

| Binary | Run with | Shows |
|---|---|---|
| The application (default) | `cargo run -p axess-example-sqlite` | Everything above |
| The application with device keys | `AXESS_DEV_INSECURE_COOKIES=1 cargo run -p axess-example-sqlite --features device-keys` | Everything above, with sessions bound to a key the browser holds, over plain HTTP ([below](#device-keys---features-device-keys)) |
| Device identity | `cargo run -p axess-example-sqlite --bin device` | Fingerprinting, the device trust ladder and its retention sweep ([below](#device-identity---bin-device)) |

## Flows

| Flow | Routes | What you see |
|------|--------|-------------|
| Signup | `GET/POST /signup`, `GET /verify-email` | Writes nothing until the mailed link is opened (logged by debug builds, target `dev_mail`); the link creates the account with its password factor and auth method |
| Login | `GET/POST /login` | Password verification, lockout on too many failures |
| MFA (TOTP) | `GET/POST /totp` | Second-factor code entry during login |
| Recovery code | `POST /recovery-code` | A one-time recovery code in place of the TOTP code, offered on the `/totp` page |
| TOTP enrollment | `GET/POST /setup-totp` | Generates a secret, verifies a code, issues ten recovery codes (shown once), and sets the login to password then TOTP or recovery code |
| Password reset | `GET/POST /forgot-password`, `GET/POST /reset-password` | Token reset; the link is logged (target `dev_mail`) where production mails it |
| Logout | `POST /logout` | Clears the session. The registry is in memory, so a restart forgets it. Sessions are sealed with no user column, so the backend's `delete_user` erases the user's rows and leaves their sessions to the registry or their lifetime |
| Dashboard | `GET /dashboard` | Protected route behind `AuthGate::authenticated()` |
| Health probe | `GET /healthz` | Auth-component health (SQLite `SELECT 1`, two seconds at most for each store); production adds the application's own checks |
| Metrics | `GET /metrics` | Auth counters (attempts, successes, failures, rate limits); production merges them into its Prometheus or OpenTelemetry endpoint |

## Security features

- **Rate limiting** per client address (`RateLimiter::by_client_address`), on submissions only. Login 10 a minute and forgot-password 5 a minute, each in its own bucket. The TOTP and recovery-code forms share one bucket of 10, so split guesses spend one budget. Signup, reset completion, email verification and TOTP setup have a bucket of 10 each.
- **Password reset cooldown**: one reset token per account a minute (`with_password_reset_cooldown`).
- **Breached-password check** on every chosen password, at signup and reset (`with_breached_password_check`). A known password is refused by name; one the check could not screen is refused too, unless the deployment opts out.
- **Session encryption at rest** with AES-256-GCM and key rotation (`SessionCrypto::new(key).with_previous_key(old_key)`).
- **HMAC-signed session cookies** with constant-time verification.
- **Per-user lockout** after repeated failed attempts.

## Security profile and session limits

The example runs under `SecurityProfile::Strict` (`axess::profile`). The
service is built through `ProfileValues::authn_service_builder`, so its
Argon2id cost, password-reset lifetimes and recency checks are the profile's,
and it refuses to build with a looser setting. The store serves
`ProfileValues::lockout_policy`. Sessions take
`ProfileValues::session_config_builder`: 15 minutes idle and 8 hours from the
login, against the library defaults of 24 hours and 7 days.
`docs/production/strict-profile.md` lists every value.

## Running

```sh
cargo run -p axess-example-sqlite
```

The server listens on [http://127.0.0.1:3000](http://127.0.0.1:3000).

### Test accounts (seeded by a debug build)

A debug build seeds two accounts. A release build seeds nothing unless run with `EXAMPLE_SEED=1`. The password is published, so never seed them anywhere real.

| Username | Password | MFA |
|----------|----------|-----|
| alice | Sample2+Example | Password only |
| bob | Sample2+Example | Password + TOTP (secret printed in the server log at debug level, target `dev_seed`) |

Or sign up at `/signup`, then enroll TOTP from the dashboard.

Signup is open to anyone, limited only by the per-address rate limit. The link must be opened in the browser that signed up: the pending signup, with the password hash, is sealed in the server's session store under that browser's session, and the browser holds only the cookie. A signup that never verifies leaves nothing in the users table and holds no username. An open signup in production also needs abuse controls (a CAPTCHA, an allow-list or an invitation) and a mailer.

### Password reset flow

1. Go to `/forgot-password` and enter a username.
2. Find the reset link in the server log (target `dev_mail`, debug builds only). The token is never logged at info level.
3. Open the link, `/reset-password?user_id=...&tenant_id=...&token=...`, and choose a new password. A password that breaks the tenant's rules is reported, and the link stays valid.

### Cookies and local HTTP

Session and CSRF cookies are `Secure`. Browsers accept them on `http://localhost`. For a browser or host name that does not, set `AXESS_DEV_INSECURE_COOKIES=1` in a debug build (`cargo run`); a warning is printed. A release build ignores the variable and says so. Never set it behind a real host name.

### Device keys: `--features device-keys`

With the feature, `web/device_keys.rs` adds a device store on the same pool, a `LifecycleDeviceResolver` that gives each signed-in browser a device, and a `DeviceKeyService` under the `Prefer` policy with the strict profile's lifetimes. The first signed-in page offers a browser that can hold a key one registration. Once the key is registered, the session is served only with the short-lived proof cookie the key renews. A session cookie copied off the machine, with the device cookie beside it, is served as a guest, and every page behind `AuthGate::authenticated()` sends it to the login (`tests/device_keys.rs`). A browser without a key store signs in as before.

The guarded assembly mounts the key routes (`/axess/device-key` and its `/refresh`) with `device_keys(..)`, inside the session and CSRF, behind a limit of 60 requests a minute per client address. The browser posts to them with no form token: the session layer marks a `POST` to either path, and the CSRF step lets a marked request through.

The session description and each key proof name the application's origin, so the keys are served only where that origin is known:

- `AXESS_ORIGIN`, when it is set, such as `https://app.example`. With `Secure` cookies it must be an `https` origin.
- Otherwise, on plain HTTP (`AXESS_DEV_INSECURE_COOKIES=1`), the address the binary listens on, `http://127.0.0.1:3000`.
- Otherwise the application logs an error at start and serves no device keys: none is offered, and a session that was bound to a key runs as a guest.

An `AXESS_ORIGIN` that is not an origin (a scheme and a host), or is not `https` while the cookies are `Secure`, stops the start: `build_router` returns `StartError::DeviceKeys` with the reason, and the binary prints it and exits. The device rows are sealed under the key in `db/device-store.key`, and the fingerprint is an HMAC under the pepper in `db/device-pepper.key`. Both are read at every start, so a restart keeps the devices and their keys.

Device and key events go to the `auth_events` table the logins write to. `/metrics` exports `axess_device_keys_offered_total`, `axess_device_keys_registered_total`, `axess_device_key_proofs_refused_total` and `axess_bound_sessions_unproven_total`; read the share of offers that end in a registration before requiring keys. `docs/sessions/device-bound-sessions.md` has the design.

## Project structure

```
src/
  main.rs              Startup, migrations, seed data
  models/backend.rs    IdentityStore + FactorStore implementation against SQLite
  web/app.rs           Router, the stack (guarded routes, CSRF, Sessions), rate limiters, health/metrics endpoints
  web/auth.rs          Login, signup, TOTP, password reset handlers
  web/device_keys.rs   Device keys where a person signs in (--features device-keys)
  web/form_token.rs    The CSRF token of the forms a guest may open; none for a bound session's request without its proof
  web/protected.rs     Dashboard (AuthGate::authenticated() gate)
migrations/            SQLx migration scripts
```

## Key patterns

**Backend.** `OurBackend` implements both `IdentityStore` and `FactorStore` on one struct around a `SqlitePool` (`src/models/backend.rs`).

**Factor storage.** Password hashes and TOTP secrets are stored as JSON `FactorConfig` values; `save_factor` upserts with `ON CONFLICT ... DO UPDATE`.

**Keys.** Every signing and sealing key lives in a file under `db/`, created on first start (32 random bytes in hex, readable by the owner only) and read on every later start by `key_at` in `src/web/app.rs`:

- `db/session-signing.key` signs the session cookies; the CSRF key is derived from it.
- `db/session-at-rest.key` seals the stored session rows.
- `db/factor-secret.key` seals the TOTP secrets.

A restart keeps a login in progress, the sealed secrets and the devices (`tests/restart.rs`). A signed-in session still ends at a restart: its registry is in memory, and a registry that forgot a revocation must not bring a session back. The Valkey registry keeps both.

To rotate a session key, rename its file to `db/session-signing.previous.key` or `db/session-at-rest.previous.key`. The next start creates a new key and still reads what the old one signed or sealed. Remove the previous-key file once a full session lifetime has passed; until then every start accepts the old key. For a leaked key, delete both session key files instead: the next start creates new ones and accepts no cookie signed under the old ones.

A key file that cannot be read, or holds no key, stops the start with `StartError::KeyFile` and is left in place. In production, load the keys from a secrets manager.

**TOTP secrets at rest.** The router builds a `FactorSecretCipher` from `db/factor-secret.key` and passes it to the service with `with_factor_secret_cipher`. Enrolment seals the secret with `seal_config` before `save_factor`, so `config_json` holds ciphertext bound to the user's row. The seed seals Bob's secret through the same cipher. The cipher still reads a plain secret (`LegacyBlobs::AcceptUntil`) until 2027-01-31 (`plain_secret_cutoff`), so a row written before the cipher existed is sealed at its owner's next login. A real deployment sets its own date.

**Breached passwords.** The service is built with `with_breached_password_check(BreachedPasswordList::new(..))`, a fixed list of six common passwords that meet the default rules. Sign up with `Password1234` to see the refusal. The signup handler passes the password to `begin_signup`, which screens it (a refusal answers `SignupOutcome::PasswordRefused` and keeps nothing) and hashes it for `complete_signup`; the reset flow screens inside `complete_password_reset`.

A short list is a floor, not a protection. A deployment implements `BreachedPasswordCheck` with a range lookup: `is_breached` calls `axess::range_prefix(password)`, fetches `GET https://<range service>/range/<prefix>`, answers `axess::count_in_range(&body, &suffix).is_some_and(|n| n > 0)`, and maps a transport or status error to `BreachCheckError::new(..)`. Pass it to `with_breached_password_check`. The "Breached passwords" section of `docs/factors/password-totp.md` has the adapter in full.

**Auth method storage.** Each user's `auth_methods` row holds their `FactorStep`s as JSON: `[{"Required":"Password"}]` after signup, and `[{"Required":"Password"},{"AnyOf":["Totp","RecoveryCode"]}]` after TOTP enrollment. `verify_factor` takes either credential for the second step and prompts for TOTP first.

**Recovery codes.** Enrollment generates them with `axess::generate_recovery_codes`, stores only the Argon2id hashes as `FactorConfig::RecoveryCodes`, and shows the plaintext once. Each code is spent through the factor store's compare-and-swap, so it works once. `tests/backend_tests.rs` drives the flow through the router.

**Metrics.** `AppMetrics` implements the metric traits (`AuthFlowMetrics`, `FactorMetrics`, `SessionMetrics`, `RotationMetrics`, `ProviderRegistryMetrics`, `RequestGuardMetrics`, `AuthzCacheMetrics`, `DeviceKeyMetrics`, and `AuditMetrics` with its defaults) and wires itself to every concern with `MetricSinks::all`. Counters are `AtomicU64`, named `axess_<what>_total`, listed at `/metrics`. Production bridges them to Prometheus or OpenTelemetry.

## Device identity: `--bin device`

A second binary: device-identity wiring on its own. It listens on the same
port as the application, so stop one first. It shows:

- One `SqlitePool` shared by `SqliteSessionStore` and `SqliteDeviceStore`.
- `DefaultFingerprintExtractor` with a per-tenant HMAC pepper.
- The `CachedDeviceStore` decorator on the hot path.
- `DeviceLifecycleService::ensure_device`: the upsert that creates an
  `Unknown` device on first sighting, and the `record_sighting` bump.
- `LifecycleDeviceResolver`, driven by the session layer on every request;
  handlers read the resolved device from the session
  (`ReadOnlySession::device_id`).
- The device cookie, whose token the lifecycle records on the row as a
  `DeviceBinding::Cookie`.
- A background `tokio` task running the three-stage retention sweep
  (`Trusted` → `Seen` → `Revoked` → purge).

### Running

```bash
AXESS_DEV_INSECURE_COOKIES=1 cargo run -p axess-example-sqlite --bin device
```

The variable drops `Secure` from the session and device cookies; otherwise
curl sends them back only over HTTPS. In another terminal:

```bash
# First sighting: creates an Unknown device, returns its id, and sets the
# device cookie that proves it.
curl -v -c jar -b jar http://localhost:3000/whoami

# The device cookie in the jar finds the same device again.
curl -v -c jar -b jar http://localhost:3000/whoami

# Without the jar the request sends no device cookie and proves no
# device, so a second one is created. The User-Agent has no part in
# finding a device.
curl -v http://localhost:3000/whoami

# /devices lists the devices of the demo user. The example signs nobody
# in and resolves every request for the demo user, so every device it
# creates is listed.
curl -v http://localhost:3000/devices
```

The retention task logs `device-sweep tick` lines.

### Feature combinations

The crate uses `axess` with `["sqlite"]` and the default `device` feature.
Other combinations:

| Combination | Result |
|---|---|
| `["sqlite"]` (this crate) | `SqliteSessionStore` and `SqliteDeviceStore` on one `SqlitePool` |
| `["postgres"]` | `PostgresSessionStore` and `PostgresDeviceStore` on one `PgPool` |
| `["mysql"]` | `MysqlSessionStore` and `MysqlDeviceStore` on one `MySqlPool` (MySQL 8.x, MariaDB 10.5+) |
| `["valkey"]` | `ValkeySessionStore` and `ValkeyDeviceStore` on one `fred::Client` |
| `["sqlite", "valkey"]` | Sessions in SQLite, devices in Valkey (or any mix) |
| Add `["valkey-cache"]` instead of the in-process cache | A device cache shared across nodes in Valkey |

The device store and the session store are chosen independently.

### Not included

- A login. The example shows device resolution, not factor login. Wire
  `axess::authn::AuthnService` and an `IdentityStore` for a real login, and
  hand `DeviceLifecycleService::promote_on_authn` what
  `ReadOnlySession::user_device` answers to move the device from `Unknown`
  to `Seen`.
- WebAuthn binding (`DeviceBinding::WebAuthn`), which
  `DeviceLifecycleService::bind_webauthn_credential` records after a FIDO2
  registration.
- PII tokenisation. `axess::DevicePiiStore` stores display name, user agent
  and IP under tokens, apart from the PII-free `Device` row, for device
  metadata that must be erasable under GDPR Article 17.

## License

MIT OR Apache-2.0
