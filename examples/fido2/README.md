# axess-example-fido2

FIDO2 and WebAuthn end to end: the page that talks to the authenticator and
the server that begins and finishes each ceremony. The account, its
credentials and the sessions live in memory.

```bash
cargo run -p axess-example-fido2
```

Open <http://localhost:3000> and sign in as `alice` with `Sample2+`. Use
`localhost`, not `127.0.0.1`: a WebAuthn relying party is a domain, and
`localhost` is the only plain-HTTP origin a browser treats as secure.

An authenticator is needed: the platform's (Touch ID, Windows Hello, a
phone's screen lock), a hardware security key, or a browser's virtual
authenticator (Chrome DevTools, *WebAuthn* tab, with resident keys and user
verification on). The virtual one is the quickest way to try every button.

## What each button runs

| Button | Server call | Ceremony |
|---|---|---|
| Add a passkey | `begin_fido2_registration_with` | `Fido2Ceremony::Passkey`: user verification required, no attestation, a credential the authenticator stores |
| Add a security key | `begin_fido2_registration_with` | `Fido2Ceremony::SecurityKey(Preferred)`: user verification preferred |
| Add an attested passkey | `begin_fido2_registration_with` | `Fido2Ceremony::AttestedPasskey`: direct attestation, verified against your roots |
| Sign in with a security key | `begin_login`, `prepare_factor_choice(Fido2)`, `verify_factor` | `Fido2Options::login_ceremony`, the security-key ceremony with user verification preferred |
| Sign in with a passkey | `begin_discoverable_login_with`, `finish_discoverable_login` | the passwordless ceremony: no username, user verification required |
| Use a passkey on another device | the same two calls, with `DiscoverablePrompt::CrossDevice` | the same ceremony, hinted at the hybrid transport |
| Approve payment 42 | `require_authz!`, then `begin_step_up_for`, `prepare_factor`, `verify_factor` | the ceremony the policy's `@step_up` names: `passkey` |

A credential keeps the type of the ceremony that registered it, and a login
offers only the credentials its ceremony accepts. The security-key sign-in
lists security keys, not passkeys; the payment step-up runs the passkey
ceremony, so only a passkey answers it.

A passkey is registered as a credential the authenticator stores
(`Fido2Options::discoverable_credential` set to
`DiscoverableCredential::Required` in `src/app.rs`). `webauthn-rs` defaults
to `residentKey: "discouraged"`, and a passkey the authenticator did not
store cannot sign in without a username. The security-key ceremony stays
non-discoverable.

## The step-up

`policies/payments.cedar` is the whole rule:

```cedar
@step_up("passkey")
permit (principal, action == Bank::Action::"ApprovePayment", resource)
when {
    context.assurance has fido2 &&
    context.assurance.fido2.user_verified &&
    context.assurance.fido2.age_seconds <= 300
};
```

A session signed in with the password that approves the payment gets
`403 {"error": "step_up_required", "step_up": "passkey"}`. The page's
`withStepUp` (in `static/app.js`) handles that answer for every route: it
posts the name to `/api/step-up/begin`, has the authenticator sign the
challenge, posts the assertion to `/api/step-up/finish`, and resends the
first request. Nothing rests on the name the browser carries: the policy
decides the second request again, on what the step-up recorded.

In the page:

- Until its factor is verified the session is not signed in. Dismiss the
  browser's dialog and the page shows the sign-in form with *Continue it*,
  which prepares the open step again.
- `/api/step-up/begin` refuses a step-up that no credential can answer
  (`no_credential_for_step_up`) before the session moves, since the session
  could never leave it. Try approving the payment with only a security key
  registered.

Adding or deleting a credential uses the same answer. The service refuses a
credential change on a session that authenticated more than five minutes ago
(`Fido2Options::max_authn_age`); the route answers `step_up_required` with
`password`, so the same handler covers it.

## Cross-device authentication

*Use a passkey on another device* signs in with a passkey on a phone: the
browser shows a QR code, the phone proves it is nearby over Bluetooth, and
its passkey signs the challenge. That runs between the browser and the
phone. The relying party adds one option to the passwordless ceremony:

```rust,ignore
let login = DiscoverableLogin::default()
    .in_tenant(tenant_id)
    .with_prompt(DiscoverablePrompt::CrossDevice);
let challenge = authn.begin_discoverable_login_with(&session, login).await?;
```

The challenge then carries `"hints": ["hybrid"]` and no `mediation`. A
browser that reads WebAuthn hints opens on the QR code; others show their
usual dialog, where another device is one of the choices. The finish is
`finish_discoverable_login`, unchanged.

After such a sign-in the page offers to create a passkey on this device. It
offers because the browser reports `authenticatorAttachment:
"cross-platform"` beside the assertion. No signature covers that field, so
the server uses it for the offer only.

A sign-in that names its credentials (the security-key sign-in, the step-up)
needs no prompt: its challenge lists each credential with its registered
transports, and the browser offers the QR code for one that registered
`hybrid`.

## Attested registration

*Add an attested passkey* appears when the server is started with an
attestation root:

```bash
FIDO2_ATTESTATION_ROOT=/path/to/vendor-root.pem cargo run -p axess-example-fido2
```

The registration then asks for direct attestation and is refused unless the
attestation chains to that root. An authenticator that syncs its keys is
refused too. Without a root the button is hidden and the route answers
`404`. To name authenticator models one by one, build the
`AttestationCaList` with `webauthn-rs`'s `AttestationCaListBuilder`.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `FIDO2_ORIGIN` | `http://localhost:3000` | the origin the browser shows; every credential is bound to it |
| `FIDO2_RP_ID` | the origin's host | the relying-party id: the host or a registrable suffix of it |
| `FIDO2_ATTESTATION_ROOT` | unset | PEM root certificate for the attested registration |
| `AXESS_DEV_INSECURE_COOKIES` | unset | `1` sends the session cookie without `Secure`, for a browser that refuses `Secure` cookies on `http://localhost`; honoured by a debug build only |

The server always listens on `127.0.0.1:3000`; behind a TLS terminator, set
`FIDO2_ORIGIN` to the public origin.

The server is served through `AuthStack`: its edge resolves each request's
client address, which the rate limits key on and the audit rows record. The
API sits inside the sessions without a CSRF step (`session_without_csrf`):
the page's own script posts JSON, and every write is held to the
application's own origin. The page and its assets read no session and sit
outside. The payment approval is an authorization gate attached with
`route_gate!`, which checks the gate's `{id}` against the route's path.

## Security profile

The example runs under `SecurityProfile::Strict` (`axess::profile`). The
service is built through `ProfileValues::authn_service_builder`, its passkey
options through `ProfileValues::fido2_options`. The store serves
`ProfileValues::lockout_policy`, and sessions take
`ProfileValues::session_config_builder`: 15 minutes idle, 8 hours from the
login. `docs/production/strict-profile.md` lists every value.

## What to copy

Copy the handlers (`src/login.rs`, `src/passkeys.rs`, `src/payments.rs`) and
the six translation functions at the top of `static/app.js`.

Do not copy the storage. `InMemoryBackend` comes from the `testing` feature
and forgets everything at exit, so a release build of this crate is refused.
`examples/sqlite` shows an application store, including the two
credential-id methods of `FactorStore` a passkey registration needs
(`claim_fido2_credential` and `release_fido2_credential`). The index of
which account holds each credential id, where a passwordless sign-in starts,
is the application's own (`AppState::passkey_holders`, written after each
registration and deletion). In a database it is a table keyed by tenant and
credential id, written with the credential.

Five handler rules keep a sign-in from saying too much, running twice or
staying open. Copy them too:

- The password form is one call, `login_with_password`. It answers every
  refusal alike and ends the login it began, so a wrong password for a real
  account leaves the same session and cookie as any password for an unknown
  one.
- A refused sign-in that the handlers began (the security-key login, a
  passwordless ceremony) clears the session on every refusal
  (`refuse_sign_in` in `src/login.rs`): an unregistered credential, a body
  that is no assertion, a store that does not answer. A challenge is
  answered once, and no login stays open.
- The step-up routes act on a step-up only (`ReadOnlySession::step_up_pending`
  in `src/payments.rs`). A security-key login in progress also waits for a
  factor; sent to a step-up route it is ended and refused. The security-key
  finish takes an assertion only, so the password form is the one route
  that takes a password.
- The routes that finish a sign-in or a step-up are rate limited like the
  ones that begin one.
- A sign-in the page abandons is ended on the server. When the dialog is
  dismissed, refused or times out, the page posts to `/api/login/cancel` and
  the session becomes a fresh guest. If the page never says so, the service
  refuses a challenge five minutes after issue
  (`Fido2Options::ceremony_timeout`) and a login ten minutes after it began
  (`AuthnServiceBuilder::with_flow_ttl`).

Three demo choices an application decides for itself:

- The login method is one step: the password **or** a FIDO2 credential. One
  account shows three ways in, and the password alone signs in; the payment
  policy asks for more.
- The username-first security-key sign-in reveals whether a username has a
  security key, because the challenge lists the key ids. The passwordless
  sign-in does not.
- The user is created with its WebAuthn handle (`User::webauthn_id`).
  Without one, `begin_fido2_registration` mints it and stores it through the
  store's `IdentityAdmin::assign_webauthn_id`.

## Tests

```bash
cargo test -p axess-example-fido2
```

`tests/flows.rs` drives every route as the page does. `webauthn-rs` begins
the ceremonies, so the challenges are the ones a browser receives; the
authenticator in `tests/support` replaces only the signature check.
`build_router_on` takes the clock and the FIDO2 provider, so a test can move
time past the five-minute limits and answer a ceremony without a browser.
