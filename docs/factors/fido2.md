# FIDO2 and WebAuthn passkeys

FIDO2 defends against real-time phishing. Every other second factor in this
book (TOTP, HOTP, email OTP, recovery codes) falls to an attacker who relays
the user's input from a fake login page to the real server. WebAuthn, the
browser standard FIDO2 implements, binds each authentication to the origin
where the credential was registered: a credential registered for
`accounts.example.com` cannot be used on
`accounts-example-com.attacker.example`. The browser refuses the wrong origin
whatever the user clicks.

The feature flag is `fido2` (off by default): `features = ["fido2"]` on the
`axess` facade.

## The two ceremonies

WebAuthn has two ceremonies. Registration adds an authenticator for a user who
has already authenticated by other means (a verified signup, a signed-in
session, an OAuth callback). Authentication proves possession of a registered
credential at login.

Each is a begin and a finish on the request-scoped service
(`AuthnService::with_audit_context` gives the `RequestAuthnService`).

### Registration

1. `begin_fido2_registration(user, session)` runs
   `Fido2Provider::start_registration` and answers the
   `CreationChallengeResponse` as JSON. The page passes it to
   `navigator.credentials.create()` and posts back the browser's
   `RegisterPublicKeyCredential`.
2. `finish_fido2_registration(user, response, name, session)` verifies it
   against the ceremony the session holds (`Fido2Provider::finish_registration`),
   claims the credential id for the user
   (`FactorStore::claim_fido2_credential`), adds the credential to the user's
   stored list and writes a `FactorSetup` audit row.

Every credential of a user carries the same WebAuthn user handle,
`User::webauthn_id`. The service reads it from the identity store, not from
the `user` the caller passes, which may be stale. For a user with none,
`begin_fido2_registration` mints one from the service's `SecureRng` and stores
it through `IdentityAdmin::assign_webauthn_id`, which never replaces a stored
handle. The application writes no handle itself. A user the store does not
hold, or a store that keeps no handles, is refused with `NoFlow`. The handle
goes into the session with the ceremony, and the finish refuses a user whose
stored handle has changed, with a failed `FactorSetup` row naming
`user_handle_mismatch`.

### Authentication

Authentication is a factor step. `begin_login` answers
`LoginOutcome::FactorRequired(FactorKind::Fido2)` when the user's method
starts with one. `prepare_factor` runs `Fido2Provider::start_authentication`
over the user's credentials and answers `PrepareOutcome::Fido2Challenge`, a
`RequestChallengeResponse` listing their credential ids. The page passes it to
`navigator.credentials.get()` and posts back the `PublicKeyCredential`.
`verify_factor(&FactorCredential::fido2_assertion(&credential)?, session)`
verifies the signature against the stored public key
(`Fido2Provider::finish_authentication`), records the use on the credential
and completes the step. A step-up runs the same step on an authenticated
session (`begin_step_up_for`); the passwordless login below has its own pair
of calls.

### Ceremony state

The begin stores the ceremony's state in the session's custom data, one key
per ceremony (registration, authentication, passwordless), with its start
time. A challenge is answered at most once:

- A begin first retires the session's ceremony of its kind, whether or not
  the begin succeeds, so an earlier challenge can no longer be finished.
- A login that begins on the session retires the authentication challenge of
  any login before it: a challenge is answered with the keys of the user it
  was issued to, never with another's.
- The finish takes the state in the same step that reads it, so two parallel
  finishes cannot both use it, and a refused finish leaves nothing to retry.
- A state older than `Fido2Options::ceremony_timeout` (five minutes by
  default, on the service's `Clock`) is refused; a missing or unreadable
  start time counts as expired.

Only a successful finish moves the session's authentication state.

The challenge bytes come from `webauthn-rs`'s own random number generator,
which cannot take the service's `SecureRng`. `DefaultFido2Provider` is
therefore an exception to axess's injected randomness; a test that needs a
reproducible ceremony substitutes the provider.

## Relying-party configuration

The relying party is the server that owns the credentials. WebAuthn
identifies it by an origin (scheme, host and port) and a relying-party id (a
domain suffix of the origin's host). Both are set on the `webauthn-rs`
instance the provider wraps:

```rust
// webauthn-rs = "0.6.3" in your own Cargo.toml: the crate axess wraps.
use axess::authn::AuthnService;
use axess::federation::fido2::{DefaultFido2Provider, Fido2Options};
use webauthn_rs::prelude::{Url, WebauthnBuilder};

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let identity = axess::InMemoryBackend::new();
# let factors = identity.clone();
let origin = Url::parse("https://accounts.example.com")?;
let webauthn = WebauthnBuilder::new("example.com", &origin)?
    .rp_name("Example Inc.")
    .build()?;
let authn = AuthnService::builder(identity, factors)
    .with_fido2(DefaultFido2Provider::new(webauthn))
    .with_fido2_options(Fido2Options::default())
    .build();
# let challenge = authn.begin_discoverable_login(&axess::testing::test_session()).await?;
# assert_eq!(challenge["publicKey"]["rpId"], "example.com");
# Ok(())
# }
```

The relying-party id equals the origin's host or is a suffix of it. The apex
domain (`example.com`) lets credentials registered on `accounts.example.com`
work on other subdomains (`app.example.com`, `admin.example.com`). The full
hostname scopes credentials to that host, for when other subdomains belong to
applications you do not trust. Every credential is bound to the id, so do not
change it once users have registered; a provider reload that changes it is
refused unless acknowledged (see below).

`webauthn-rs` refuses a response whose reported origin is not the configured
one. `WebauthnBuilder::append_allowed_origin` adds origins, and
`allow_subdomains` and `allow_any_port` widen the match. Wildcards are not
allowed.

The instance does not set what a ceremony asks of the authenticator; axess
sets that per operation:

- **User verification and attestation** come from the ceremony (next
  section). The passkey ceremony requires user verification and asks for no
  attestation. The security-key ceremony prefers or discourages user
  verification. The attested-passkey ceremony requires user verification and
  a direct attestation chaining to a trust anchor you name. Attestation
  identifies the authenticator's vendor and model: some regulations require
  it for hardware keys; otherwise it costs privacy.
- **A stored (discoverable) credential**, which lets a passkey sign in with
  no username, is `Fido2Options::discoverable_credential` (see the
  passwordless login below). A credential the authenticator does not store
  needs the username first.

## Choosing the ceremony

`webauthn-rs` makes user verification and attestation a typed ceremony, and
`Fido2Ceremony` names the one an operation runs: `Passkey` (verification
required, the default), `SecurityKey` with `SecurityKeyVerification::Preferred`
or `Discouraged`, and `AttestedPasskey` against a trust anchor
`DefaultFido2Provider::with_trust_anchor` holds by name.

- Registration runs `Fido2Options::registration_ceremony`, or one call's
  choice through `begin_fido2_registration_with`.
- A login's FIDO2 step runs `Fido2Options::login_ceremony`.
- A step-up for a named action runs the ceremony its policy's `@step_up`
  annotation names.

A credential is stored as the `Fido2Key` its ceremony registered, and a login
offers only the credentials its ceremony accepts. Each assertion records what
it proved (user verification, synced or device-bound, an attestation trust
anchor) on the session, where Cedar reads it: see
[Authentication assurance and ceremonies](../authorization/assurance.md).

## Passwordless login and its prompt

A passkey can sign a user in with no username: the authenticator holds the
credential and names the user. This login is its own ceremony, apart from the
FIDO2 step of a login method. `begin_discoverable_login_with(session, login)`
returns the challenge for the browser.
`finish_discoverable_login(assertion, user, credentials, session)` verifies
the assertion against the user's stored keys and lets the user's own method
decide how far the passkey goes.

**Some method of the user must accept `Fido2` in its first step.** A user with
none is refused with `AuthnError::NoFlow` and a failed audit row, however good
the passkey. The registration before it is not refused; it logs one warning
with the user's id. A tenant whose only method begins with `Required(Password)`
has no such user. Give the user a method of their own, for example one step,
`FactorStep::Required(FactorKind::Fido2)`. Save that one only after
`finish_fido2_registration` has succeeded, and expect the warning: saved
before, it locks out a user whose registration then fails. Of the methods that
begin with a passkey:

- a first step that takes a passkey, and no step after it, signs in;
- a method that goes on after the passkey answers with the factor it wants
  next.

The assertion's user handle (`response.userHandle`) must be present and equal
to `User::webauthn_id` of the user it is finished for, or the finish refuses
it as a failed assertion. The handle is unsigned and proves nothing alone; it
is the check WebAuthn asks for when the request named no credential, and it
catches a lookup that resolved a credential id to the wrong account. Keep the
handle on the user record: without it no passkey of that user finishes a
passwordless login.

A `DiscoverableLogin` holds two settings:

- `tenant`: the tenant the login may finish in. A passkey names a user, not a
  tenant, so a tenant's login page names it
  (`DiscoverableLogin::default().in_tenant(tenant_id)`), and a user of another
  tenant is refused with `AuthnError::CrossTenant`.
- `prompt`: how the browser presents it, a `DiscoverablePrompt`.

| `DiscoverablePrompt` | The challenge | The browser |
|---|---|---|
| `Autofill` (default) | `mediation: "conditional"` | offers passkeys in a field marked `autocomplete="username webauthn"`, with no dialog |
| `Modal` | no `mediation` | opens its dialog at once, for a "sign in with a passkey" button |
| `CrossDevice` | no `mediation`, `hints: ["hybrid"]`, followed by any hint the provider set | opens its dialog on the QR code for another device |

`begin_discoverable_login(session)` binds no tenant, and
`begin_discoverable_login_in_tenant(tenant_id, session)` binds one. Neither
takes a prompt; both send the challenge as the provider issued it, which for
`DefaultFido2Provider` is conditional mediation.

**The default registration does not promise a passkey that signs in this way.**
Only a credential the authenticator stored can.
`Fido2Options::discoverable_credential` sets what a passkey or
attested-passkey registration asks for, as the challenge's `residentKey`:

- `DiscoverableCredential::Discouraged` (the default, as `webauthn-rs` asks)
  leaves it to the authenticator; such a passkey may then need a username.
- `Preferred` asks for a stored credential where the authenticator can make
  one.
- `Required` makes the browser fail registration on an authenticator that
  cannot store one, so every passkey can sign in with no username. A passkey
  meant for the passwordless login needs it.

The option changes nothing the finish verifies. The security-key ceremony
registers a non-discoverable credential whatever it says.

The prompt changes only the request options the browser reads. The ceremony
state, its timeout and the finish are the same for all three, and each
requires user verification.

### Cross-device authentication

Cross-device authentication signs in on one device with a passkey held on
another. A laptop with no passkey shows a QR code, the phone that scans it
proves over Bluetooth that it is nearby, and its passkey signs the challenge.
FIDO calls the transport *hybrid*.

The QR code and the Bluetooth link run between the browser and the phone. The
relying party sees an ordinary assertion, so `DiscoverablePrompt::CrossDevice`
on the passwordless login is all it does:

```rust
use axess::federation::fido2::{DiscoverableLogin, DiscoverablePrompt};

# use axess_check_book::setup::factors::{Acme, passkey};
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let acme = Acme::new().await?;
# let tenant_id = acme.alice.tenant_id;
# let authn = acme.service().with_fido2(passkey::provider()?).build();
# let session = axess::testing::test_session();
let login = DiscoverableLogin::default()
    .in_tenant(tenant_id)
    .with_prompt(DiscoverablePrompt::CrossDevice);
let challenge = authn.begin_discoverable_login_with(&session, login).await?;
# assert_eq!(challenge["publicKey"]["hints"], serde_json::json!(["hybrid"]));
# Ok(())
# }
```

- **A hint, not a requirement.** `hints` is WebAuthn Level 3. A browser that
  reads it leads with the QR code; one that does not shows its usual dialog,
  where another device is one choice. Either way the user may pick any
  authenticator with a passkey for the site.
- **Nothing signed names the transport.** A policy cannot require or exclude a
  cross-device login. It can require what the assertion proved: user
  verification, and whether the credential is synced or device-bound (see
  [Authentication assurance and ceremonies](../authorization/assurance.md)).
  A passkey on a phone is normally synced.
- **The browser reports the authenticator's attachment, unsigned.** The
  returned credential carries `authenticatorAttachment`: `platform` for this
  device, `cross-platform` for another. Use it for one thing: after a
  `cross-platform` login, offer to register a passkey on this device. Read it
  from the posted JSON before parsing the assertion, and base no decision on
  it.

A login that names its credentials (the FIDO2 step of a login method, a
step-up) needs no prompt to reach a phone: its challenge lists each credential
with its registered transports, and the browser offers the QR code for one
that registered `hybrid`.

The attested-passkey ceremony does not reach other devices: a synced passkey
cannot be attested, so `webauthn-rs` hints that ceremony at this device and
security keys only.

## A worked example

[`examples/fido2/`](https://github.com/GnomesOfZurich/axess/tree/main/examples/fido2)
is a runnable application with the browser side: the JavaScript that turns a
challenge into `navigator.credentials` options and the answer back into JSON,
registration through each ceremony, the username-first and passwordless
logins, a passkey on another device, and a payment whose Cedar policy answers
`step_up_required` until the page runs the passkey step-up it names. It needs
no database and no identity provider.

## Storage

A user's credentials are one row in the factor store: a
`FactorConfig::Fido2(Fido2Config)` under the user's scope (see *Scope
hierarchy*), whose `credentials` list holds one `Fido2Credential` per
authenticator. Every change to the list (a registration, a deletion, the
counter a login updates) is a compare-and-swap on that row, so concurrent
changes never overwrite one another. Each `Fido2Credential` carries:

- `key`, the `Fido2Key` typed by the ceremony that registered it, wrapping the
  `webauthn-rs` credential: credential id, public key, signature counter, the
  transports the browser reported (USB, NFC, internal, hybrid), whether
  registration verified the user, the backup flags, and the attestation when
  the ceremony asked for one;
- `name` (the user's label), `registered_at` and `last_used_at`.

An authentication offers the user's credentials its ceremony accepts, and the
authenticator (or the browser, for a passkey) picks one.

### The signature counter

The counter catches a cloned authenticator. An authenticator that implements
it increments it on each signature. When the assertion's counter or the stored
one is non-zero, `webauthn-rs` refuses an assertion whose counter is not
greater than the one stored when the challenge was issued, and axess asks the
same of the credential as it is stored when the login is recorded, so of two
ceremonies open at once the second cannot repeat the counter of the first. A
discoverable login is held to the stored counter as well, whatever counter the
credentials you pass carry. axess counts that as a failed attempt (the
failure counter and an audit row, as for a wrong code) and leaves the
credential in place; deleting it is the application's decision. An
authenticator without a counter, including most synced passkeys, reports zero
every time and is not checked. The check is not configurable.

### One credential id, one account

Registration refuses a credential id the user already holds, and one another
user of the same tenant holds (WebAuthn: one credential belongs to one
account). `finish_fido2_registration` takes the claim
`FactorStore::claim_fido2_credential(tenant_id, user_id, credential_id)`
before it stores. It answers `Fido2CredentialClaim::Claimed`, or `HeldBy`
naming the holder, read in the step that refused the claim, so the answer does
not depend on which of two racing registrations wrote first. The refusal is
`AuthnError::NoFlow`; nothing is stored, and `HeldBy` leaves a failed
`FactorSetup` audit row whose reason comes from the claim's answer. A failed
claim fails the registration; it never reads as "nobody holds it".

The claim and `release_fido2_credential` are required trait methods: a store
that cannot claim atomically cannot keep two accounts from one id. A
registration whose credential write fails keeps its claim for the user. The
in-tree stores implement both: the mock store from `axess::testing`,
`InMemoryBackend` (which forwards to it), and the SQLite example. The SQLite
example looks through the tenant's stored `fido2` rows for a passkey stored
without a claim, then claims in its `fido2_credential_claims` table with one
insert that returns the existing row on a conflict. A store that deletes a
user releases the user's claims with it.

### The user handle

Every passkey of a user carries one handle, `User::webauthn_id`. A
registration of a user who has none mints it and calls
`IdentityAdmin::assign_webauthn_id`, which stores it once and answers the
handle the user holds; `begin_fido2_registration` refuses a store that answers
`None`. A store that runs passkeys therefore has a nullable column for it,
reads it back in every query that builds a `User`, and writes it with one
conditional update, as the SQLite example does:

```sql
UPDATE users SET webauthn_id = ?2 WHERE id = ?1 AND webauthn_id IS NULL
```

A store of your own that keeps passkeys inside one opaque or sealed row keeps
an index of `(tenant_id, credential_id, user_id)` with a unique key on the
first two, claims with one statement that returns the holder on a conflict,
and can run `axess::testing::store_contract::assert_fido2_claim_contract`
against itself; it fails a store whose refused claim does not name the
holder. Without the claim, a duplicate still cannot log in as another user,
because every login verifies against that user's stored public key; it only
confuses an inventory.

`finish_discoverable_login` matches the assertion on credential id and public
key, never on the id alone. Turning the assertion's user handle or credential
id into a `User` is your step, and it must be tenant-scoped: a credential id is
not unique across tenants, so an unscoped lookup can name another tenant's user
(the tenant rail then refuses the login). `list_fido2_credentials` then loads
the keys the finish compares with, and the names a settings page shows:

```rust
use axess::authn::FactorOutcome;
use webauthn_rs::prelude::Uuid;

# use axess_check_book::setup::factors::{Acme, passkey, request};
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let acme = Acme::new().await?;
# let tenant_id = acme.alice.tenant_id;
# let authn = request(&acme.service().with_fido2(passkey::provider()?).build());
# let (first, session) = (axess::testing::test_session(), axess::testing::test_session());
# let authenticator = passkey::Authenticator::enrolled(&acme, &authn, &first).await?;
# let challenge = authn.begin_discoverable_login_in_tenant(&tenant_id, &session).await?;
# let assertion = authenticator.sign(&challenge)?;
# let store = passkey::Users(&acme.store);
# let refused = || "no such passkey";
// `response.userHandle` is `User::webauthn_id`, a UUID of your own column.
let handle = assertion
    .get_user_unique_id()
    .and_then(|handle| Uuid::from_slice(handle).ok())
    .ok_or_else(refused)?;
let user = store.user_by_webauthn_id(&tenant_id, handle).await?.ok_or_else(refused)?;
let credentials = authn.list_fido2_credentials(&user).await?;
let outcome = authn
    .finish_discoverable_login(&assertion, &user, &credentials, &session)
    .await?;
// `Authenticated`, or `FactorRequired` where the user's method goes on.
let signed_in = matches!(outcome, FactorOutcome::Authenticated);
# assert!(signed_in && session.is_authenticated().await);
# Ok(())
# }
```

## Who may enrol and delete

`begin_fido2_registration`, `finish_fido2_registration` and
`delete_fido2_credential` take the `User` the passkey belongs to. A `User`
value proves nothing about the request, so each also takes the session and
requires it to be `Authenticated` as that user (same id and tenant).
Refusals:

- A session pending a signup can neither enrol nor delete. The signup creates
  the account only once the address is verified, and a taken identifier
  leaves its session pending under a user id that is never stored, so
  allowing enrolment there would tell a free identifier from a taken one. A
  signup enrols its first passkey after `complete_signup`, from the session it
  authenticated.
- An impersonated session is refused with `AuthnError::Impersonated`, the
  administrator as actor, unless the service was built with
  `with_impersonated_credential_changes_allowed`.
- Any other session is refused with `AuthnError::NoFlow`.

Each refusal writes a failed `FactorSetup`, `FactorEnabled` or
`FactorDisabled` audit row naming the reason (`enrolment_context`,
`impersonated` or `authn_too_old`). The finish re-checks, so a session swapped
between begin and finish cannot complete a ceremony it did not start.

`Fido2Options::max_authn_age`, set through
`AuthnServiceBuilder::with_fido2_options`, is the recent-authentication rule:
a session whose authentication is older is refused all three changes and must
step up first (`begin_step_up`). A session left open on a shared machine
cannot enrol an attacker's passkey hours later. The default is five minutes
(`DEFAULT_FIDO2_MAX_AUTHN_AGE`); `max_authn_age: None` removes the limit. A
service built under a security profile is held to the profile's five minutes;
there `None` takes effect only with the waiver
`waive_profile_floor(ProfileSetting::Fido2MaxAuthnAge)`.

## Adding passkeys to an existing flow

A common rollout keeps the password-and-TOTP method and offers passkeys as an
opt-in. A single method cannot say "TOTP only after a password", because
`FactorStep` does not nest:

```rust
use axess::authn::{AuthMethod, AuthnScope, FactorKind, FactorStep};

# use axess::authn::{FactorCredential, FactorOutcome, FactorStore, LoginOutcome};
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let acme = axess_check_book::setup::factors::Acme::new().await?;
# let tenant_id = acme.alice.tenant_id;
let passkey_or_password = AuthMethod {
    name: "passkey-or-password".into(),
    scope: AuthnScope::Tenant(tenant_id),
    steps: vec![
        FactorStep::AnyOf(vec![
            FactorKind::Fido2,
            FactorKind::Password,
        ]),
        // A second factor only after Password cannot be expressed here.
    ],
};
# // In place of the tenant's method, which asks for the password alone.
# acme.store.remove_method(&passkey_or_password.scope, "default").await?;
# acme.store.save_method(&passkey_or_password.scope.clone(), passkey_or_password).await?;
# let authn = axess_check_book::setup::factors::request(&acme.service().build());
# let session = axess::testing::test_session();
# let begun = authn.begin_login("alice", "acme", &session).await?;
# assert!(matches!(begun, LoginOutcome::FactorRequired(FactorKind::Fido2)));
# let password = FactorCredential::Password("Sample2+Sample".into());
# let outcome = authn.verify_factor(&password, &session).await?;
# assert!(matches!(outcome, FactorOutcome::Authenticated));
# Ok(())
# }
```

Use two methods instead: `passkey-only` (one FIDO2 step) and
`password-then-totp`. The scope hierarchy picks the method per user. When a
user enrols a passkey, the application sets their user-scoped method to
`passkey-only`; if the passkey is revoked, it sets `password-then-totp` again.
Each user moves independently, and the audit log records which method ran.

## Changing the provider on a running service

`reload_fido2_as(actor, candidate)`, on `authn.with_audit_context(audit)`,
swaps the FIDO2 provider as the administrator it names. The candidate parses
the relying party (`WebauthnBuilder::build`), so an invalid RP id or origin is
refused before the swap and the previous provider keeps serving.

Every passkey is bound to the RP id, so a candidate whose
`relying_party_id()` differs from the provider in force is refused as
`RpIdChanged`. `reload_fido2_with_as(actor, candidate,
ReloadFido2::allow_rp_id_change())` acknowledges the change; it is counted
(`fido2_rp_id_changed`) and logged with both ids.

`remove_fido2_as(actor)` takes the provider out. Each FIDO2 step then answers
as with no provider and logs an error naming the step on every request, so
remove the passkey routes from the router while the provider is out (a passkey
login's first step takes no credential).

A ceremony in flight across a reload:

- finished against a different RP id, it fails: the new provider refuses the
  origin if it no longer allows it, and otherwise the authenticator data,
  which carries the old RP id's hash (`InvalidRPOrigin` and `InvalidRPIDHash`
  in `webauthn-rs`);
- an attested-passkey ceremony is finished against the new provider's trust
  anchors: if the reload dropped its anchor, the finish is refused
  (`MissingAttestationCaList`). A new key must verify against the anchor's
  list as it stands after the reload: its chain must end at a root the anchor
  still holds, and a root limited to named device models must still name the
  key's model (`AttestationUntrustedAaguid` otherwise);
- an authentication against an anchor the reload kept passes, and records the
  anchor as proved only while the key still verifies against it.

See [live provider reload](../authentication/live-provider-reload.md).

## Testing a passkey login

`axess::testing::MockFido2Provider` refuses every ceremony. It tests what the
application answers then, and no registration or login completes with it:
`webauthn-rs` gives out the result of a ceremony only for an authenticator's
answer that it has checked itself. For a passkey
that works, use `DefaultFido2Provider` with the relying-party id and origin of
the test, and an authenticator that signs:

- in process, one written in software. The examples of this book run on
  [`checks/book/src/setup/factors/passkey.rs`](https://github.com/GnomesOfZurich/axess/blob/main/checks/book/src/setup/factors/passkey.rs),
  which answers a registration with a P-256 key and signs a login challenge
  with it. Take its `Authenticator` as the model for your tests; the rest of
  the file belongs to the book's fixtures.
- through the page, the browser's virtual authenticator: WebDriver has one,
  and the Chrome DevTools protocol has it as
  `WebAuthn.addVirtualAuthenticator`.

## Threat model

A passkey resists what password-and-TOTP does not. Real-time phishing fails
because the credential is bound to its origin. Credential stuffing fails
because the credential is unique to the relying party. A server breach yields
public keys, not secrets.

What remains:

**A compromised endpoint.** An attacker in control of the device can ask the
authenticator for any authentication the device permits. The defence is user
verification (biometric or PIN), not only presence: run a ceremony that
requires it (passkey or attested passkey) and have the sensitive action's
policy read `context.assurance.fido2.user_verified`.

**Account recovery.** A user who loses their passkey needs another way in, and
that path becomes the weakest link. Enrol at least two passkeys (a phone and a
hardware key, say), and offer an administrative recovery with strong identity
verification rather than a password-reset email.

**Synced credentials.** A passkey synced through Apple iCloud Keychain, Google
Password Manager or 1Password is on every device signed in to that service,
so a breach of the service exposes it. Deployments that must defend against
that pair the passkey with a device-bound credential (a hardware key, an
attested device passkey) and require it for the most sensitive actions through
Cedar policy.

## Troubleshooting

| Symptom | Usually | What to do |
|---|---|---|
| "The relying party ID is not a registrable suffix of the page origin" | `rp_id` does not match the page origin. `example.com` works from a page on `accounts.example.com`; `attacker.com` does not | Check the host of the URL the browser is on |
| Authentication works on one device, fails on another | The credential is bound to the first device and never synced; some authenticators register credentials that do not sync | Sign in on the second device with the passkey on the first (cross-device authentication, above), then register a passkey there |
| A legitimate user's assertion is refused although the key is theirs | The signature counter did not increase (the authenticator was restored, or another copy of the credential signed meanwhile), which `webauthn-rs` refuses as a possible clone | Treat it as a possible clone: have the user delete the credential and register the authenticator again |

## Further reading

*Factors and methods* covers the composition this chapter uses. *Device
identity* covers the device-bound trust ladder that complements passkeys.
[Authentication assurance and ceremonies](../authorization/assurance.md)
covers how a policy demands a FIDO2 assertion for an action
(`context.assurance has fido2`, with its user verification, binding and age)
and names the step-up that satisfies it.
