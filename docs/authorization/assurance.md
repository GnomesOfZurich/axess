# Authentication assurance and ceremonies

A Cedar policy can ask how the user proved who they are, factor by factor:
whether the authenticator verified the user, whether the passkey is synced
or bound to one device, whether the authenticator was attested, and how
long ago. The WebAuthn ceremony that runs is chosen per operation.

- At login and every step-up, the session records one `FactorAssurance` per
  factor: what it proved, and when, from the injected `Clock`.
- `AssuranceContext` turns that record into one Cedar context attribute,
  `assurance`, whose schema ships as `ASSURANCE_SCHEMA_FRAGMENT`.
- A gate that denies only because the assurance is short answers
  `step_up_required`, naming the step-up that would satisfy it and nothing
  of the policy.
- `Fido2Options` chooses the ceremony for registration and login; a
  step-up's comes from the `@step_up` annotation on the rule that needs
  it.

## What a factor proved

| Field | Type | Meaning |
|---|---|---|
| `kind` | `FactorKind` | the factor that was verified |
| `at` | `Timestamp` | when, from the service's `Clock` (never a read of the system clock) |
| `user_verified` | `bool` | the factor proved the person, not only a device or a channel |
| `trust_anchor` | `Option<Arc<str>>` | the trust anchor an attested ceremony verified the authenticator against; `None` unless one ran |
| `credential` | `CredentialBinding` | `DeviceBound`, `Synced` or `NotApplicable` |

| Factor | `user_verified` | `credential` | Why |
|---|---|---|---|
| FIDO2 | the assertion's UV flag (`AuthenticationResult::user_verified`) | `DeviceBound` when the authenticator reports neither backup eligibility nor backup state, else `Synced` | the authenticator says both; a credential that may sync is not bound to a device, even before it has synced |
| Password | `true` | `NotApplicable` | a memorized secret is the person's knowledge |
| LDAP bind | `true` | `NotApplicable` | a password verified against the directory |
| TOTP, HOTP | `false` | `NotApplicable` | the code proves possession of the seed, not who holds it |
| Email OTP | `false` | `NotApplicable` | the code proves access to the inbox |
| Recovery code | `false` | `NotApplicable` | a look-up secret is something you have |
| Federated (OIDC) | `false` | `NotApplicable` | axess does not read how the identity provider verified the user (`acr`, `amr`) |

`trust_anchor` is set only by the attested-passkey ceremony, and only when
the stored credential's attestation still verifies, at the assertion,
against the provider's current trust anchor of that name: the certificate
chain ends at a root the anchor holds, and a root limited to named device
models names the credential's model (its AAGUID). Otherwise it is `None`:
the login succeeds and a policy that asks for attestation denies.

### Where it is kept

The record is part of the authenticated state: `AuthState::Authenticating`
and `AuthState::Authenticated` carry `assurance: Vec<FactorAssurance>`.

- A handler cannot write it, the custom-data cap cannot drop it, and it
  ends with the state (logout, a new login, `set_authenticated`). A
  step-up carries it through.
- `AuthState::assurance()` and `ReadOnlySession::assurance()` read it.
- It holds the latest proof of each factor kind; a step-up that verifies a
  kind again replaces that entry. A later, weaker proof hides an earlier,
  stronger one, so the effect is a denial and a step-up, never an allow.
- Encrypted backends store the session as MessagePack with field names
  (`rmp_serde::to_vec_named`). The field is skipped when empty.

**An empty record** satisfies no assurance policy: `context.assurance` has
no factor in it, so `context.assurance has fido2` is false. A session
stored without the field reads as empty. Impersonation, signup completion
and a session rebuilt from a refresh token record nothing, since no factor
is verified on those paths. A federated login records its one `Federated`
proof.

## What Cedar sees

`AssuranceContext::from_session(&assurance, now)` builds the record and
`to_expression()` the Cedar value. `context.assurance` is a record with one
optional attribute per factor kind:

| Attribute | Factor |
|---|---|
| `password` | `FactorKind::Password` |
| `totp` | `FactorKind::Totp` |
| `hotp` | `FactorKind::Hotp` |
| `email_otp` | `FactorKind::EmailOtp` |
| `fido2` | `FactorKind::Fido2` |
| `ldap_bind` | `FactorKind::LdapBind` |
| `recovery_code` | `FactorKind::RecoveryCode` |
| `federated` | any `FactorKind::Federated` provider |

Each present attribute is a record:

| Attribute | Cedar type | Meaning |
|---|---|---|
| `user_verified` | `Bool` | as above |
| `credential` | `String` | `"device_bound"`, `"synced"` or `"not_applicable"` |
| `attested` | `Bool` | `trust_anchor` is present |
| `trust_anchor` | `String`, optional | the trust anchor's name |
| `age_seconds` | `Long` | whole seconds from the proof to `now` |

`now` is the caller's clock reading. A proof dated after `now` is left out.

### The schema fragment

`ASSURANCE_SCHEMA_FRAGMENT` is the JSON of two Cedar common types,
`AxessFactorAssurance` and `AxessAssurance`, for a namespace's
`commonTypes`. `merge_assurance_schema(&mut schema_json, namespace)` adds
them to a parsed schema. Declare the attribute as required in each action
whose policies read it, so a provider that omits it is denied rather than
allowed by an `assurance`-guarded rule:

```json
"context": {
  "type": "Record",
  "attributes": { "assurance": { "type": "AxessAssurance" } }
}
```

### Getting it into the context

- `AssuranceContextProvider::new(clock)` is a `RequestContextProvider` for
  `require_authz!` that emits `assurance` alone. Pass it to
  `AuthzGates::new`.
- `StandardRequestContext::with_assurance(AssuranceContext)` adds it beside
  `mfa_verified`, `ip_address` and `timestamp`.

### A rule

```cedar
@step_up("passkey")
permit (
    principal in App::Role::"approver",
    action == App::Action::"ApprovePayment",
    resource
) when {
    context.assurance has fido2 &&
    context.assurance.fido2.user_verified &&
    context.assurance.fido2.credential == "device_bound" &&
    context.assurance.fido2.age_seconds <= 300
};
```

This permits a session whose latest passkey was user-verified,
device-bound and verified within five minutes. It denies a password-only
session, a six-minute-old passkey and a synced passkey. To require an
attested authenticator, add `context.assurance.fido2 has trust_anchor &&
context.assurance.fido2.trust_anchor == "vendor-roots"`.

## Asking for a step-up

On a deny, the gate asks Cedar a second question: would this request be
permitted had the session just completed a given step-up?

- A policy names its step-up with `@step_up("<name>")`. `PolicyStore`
  parses annotations at build and reload, and refuses a name not in the
  table below with `AuthzError::PolicyValidation`, naming the policy and
  the value.
- On a deny, when the set has annotations and the context has `assurance`,
  the store evaluates again once per annotated step-up, weakest first,
  with `assurance` replaced by the session's own plus the best proof that
  step-up can yield, aged zero. The first that permits is the answer.
  Nothing else changes, so a role, a resource or a `forbid` that denied
  still denies, and the answer stays a plain deny.
- These evaluations emit no decision event; the real request's deny does.

| Step-up name | Factor | Best proof assumed |
|---|---|---|
| `password` | password | verified, not applicable |
| `ldap_bind` | LDAP bind | verified, not applicable |
| `totp`, `hotp`, `email_otp`, `recovery_code` | that factor | not verified, not applicable |
| `security_key:discouraged` | FIDO2, security-key ceremony, UV discouraged | not verified, device-bound |
| `security_key:preferred` | FIDO2, security-key ceremony, UV preferred | verified, device-bound |
| `passkey` | FIDO2, passkey ceremony | verified, device-bound |
| `attested_passkey:<anchor>` | FIDO2, attested-passkey ceremony against `<anchor>` | verified, device-bound, attested by `<anchor>` |

The best proof is what the ceremony can yield, not what it will: a passkey
step-up may come back synced, and the gate then names it again. A rule
whose annotation cannot satisfy its own condition (`security_key:discouraged`
on a rule that needs `user_verified`) gets a plain deny, never a prompt
that cannot succeed.

### How it surfaces

- `require_authz!` answers 403 with
  `{"error": "step_up_required", "step_up": "passkey"}` (the
  `AuthzRefusal::StepUpRequired` response) instead of
  `{"error": "Access denied"}`.
- `AuthzSession::require_with_step_up(action, resource)` returns
  `Err(AuthzRefusal::StepUpRequired(StepUp))` or
  `Err(AuthzRefusal::Denied)`, and `Err(AuthzRefusal::Undecided(_))` for a
  check that could not be made. `require` and `is_permitted` answer as
  without annotations.
- `PolicyEvaluator::step_up_for` asks the question itself; it defaults to
  `None` for evaluators other than `PolicyStore`.

The answer names the step-up and nothing else: no policy id, condition or
attribute.

The application parses the name (`StepUp::from_str`) and calls
`RequestAuthnService::begin_step_up_for`. A client that sends back a weaker
name gains nothing: Cedar decides the action again on the assurance the
step-up recorded.

**A route that finishes a step-up must check `ReadOnlySession::step_up_pending`
first** and refuse when it is false. A step-up and a login in progress both
wait for a factor and both finish through `verify_factor`, which does not
tell them apart; without the check, such a route could verify a factor for
a login another route began. `step_up_pending` reads the pending state's
`AuthFlow` (`Login` or `StepUp`), set by the call that opened the step.

## Choosing the ceremony

WebAuthn fixes user verification and attestation in the challenge.
`webauthn-rs` makes each choice a typed ceremony, and `Fido2Ceremony` names
the ones axess runs:

| `Fido2Ceremony` | `webauthn-rs` | User verification | Credentials it offers at login |
|---|---|---|---|
| `Passkey` | `start_passkey_*` | required | passkeys and attested passkeys |
| `SecurityKey(SecurityKeyVerification::Preferred)` | `start_securitykey_*` | preferred | security keys |
| `SecurityKey(SecurityKeyVerification::Discouraged)` | `start_securitykey_*` on a presence-only instance | discouraged | security keys |
| `AttestedPasskey { trust_anchor }` | `start_attested_passkey_*` with the named `AttestationCaList` | required | attested passkeys registered against that anchor |

- A credential keeps the type of the ceremony that registered it
  (`Fido2Key::Passkey`, `Fido2Key::SecurityKey`,
  `Fido2Key::AttestedPasskey { key, trust_anchor }`), since `webauthn-rs`
  authenticates each type with its own ceremony.
- A login ceremony offers the user's credentials it can authenticate
  (`Fido2Ceremony::accepts`), and is refused with `AuthnError::NoFlow` when
  there are none.
- axess uses no `webauthn-rs-core` expert constructor and enables no
  danger feature of `webauthn-rs` beyond state serialisation.
- `DefaultFido2Provider` holds trust anchors by name
  (`with_trust_anchor(name, AttestationCaList)`). A ceremony naming an
  anchor it does not hold is refused at its start and at its finish, so a
  reload that dropped the anchor stops a ceremony in flight.
- UV-discouraged security keys need a `Webauthn` built with
  `webauthn-rs`'s `danger_set_user_presence_only_security_keys`, which you
  enable in your own build and pass with `with_presence_only_security_keys`.
  The provider refuses an instance that does not discourage verification,
  serves another relying party or allows other origins than the main
  instance, and refuses a discouraged ceremony when it has none. Build the
  instance with the main instance's `allow_subdomains` and
  `allow_any_port`, which cannot be read back.

### Per operation

- **Registration:** `Fido2Options::registration_ceremony`, or per call
  `begin_fido2_registration_with(user, session, ceremony)`.
- **Login:** `Fido2Options::login_ceremony`, for the FIDO2 step of a login
  method. The discoverable (passwordless) login keeps its own ceremony; how
  the browser presents it is a `DiscoverablePrompt` (see
  [FIDO2 and WebAuthn passkeys](../factors/fido2.md)).
- **Step-up for an action:** the rule's `@step_up` annotation.
  `begin_step_up_for(session, &step_up)` begins that factor with that
  ceremony. The ceremony is kept with the step-up's state; a plain
  `begin_step_up` or a new login uses `login_ceremony`.

Both options default to `Fido2Ceremony::Passkey`. Only the step-up's
ceremony comes from the policy, because only the step-up guards a Cedar
action; registration and login are not Cedar actions.

## Invariants

- A proof is recorded only by the code that verified the factor, from the
  verifier's result; nothing a client sends sets a field.
- Every time comes from the injected `Clock`.
- An empty record satisfies no assurance policy.
- A step-up is named only when the policy set, evaluated again with that
  step-up's best proof and nothing else changed, permits.
- The refusal names a step-up and nothing of the policy.
- A ceremony's state records which ceremony began it, so a finish cannot
  complete it as another.

## Failure modes

| What happens | Result |
|---|---|
| a session stored without an `assurance` field | empty record; assurance policies deny and name their step-up |
| the context provider omits `assurance` where the schema requires it | the request is invalid and denied |
| an unknown `@step_up` value | the policy set is refused at build and reload, naming policy and value |
| an attested ceremony names a trust anchor the provider lacks | refused at its start (`NoFlow`) |
| the attestation no longer verifies at login | the login succeeds, `trust_anchor` is `None`, attested policies deny |
| a reload drops the anchor, its root or the key's model during an attested registration | the finish is refused (`NoFlow`); nothing is stored |
| a discouraged security-key ceremony without a presence-only instance | refused at its start |
| a login ceremony that fits none of the user's credentials | `NoFlow` |
| an attested registration whose CA list does not fit the session's custom data | `NoFlow`; keep CA lists to the roots you trust |
| a ceremony state in the untyped form | refused; begin again |
