# Live provider reload

A running `AuthnService` can replace, add and remove its OAuth/OIDC, FIDO2
and LDAP providers without a restart: a rotated client secret, a moved IdP
or a new tenant IdP needs no rebuild.

It uses the machinery of [live policy reload](../authorization/live-policy-reload.md):
a lock-free swap slot, validation before the swap, a named refusal that
leaves the previous value in force, and a coordinator whose notice is a hint,
never a payload.

## The API

Changes go through the request-scoped service
(`authn.with_audit_context(audit)`), with the administrator's id first, and
are audited (see [Who changed it](#who-changed-it)). A change a
`ProviderSource` drives has no administrator (see
[Across instances](#across-instances)).

- `reload_oauth_provider_as(actor, name, kind, candidate)` installs a
  validated provider for `begin_oauth_login(name, ..)` from the next call;
  `remove_oauth_provider_as(actor, name)` removes it.
- `reload_tenant_oauth_provider_as(actor, tenant, name, kind, candidate)` and
  `remove_tenant_oauth_provider_as(actor, tenant, name)` do the same in the
  tenant registry, keyed by `(tenant, name)`.
- `kind` is the `FederatedProvider` every login through the provider
  records, as `AuthnServiceBuilder::with_oauth_provider_of_kind` names it:
  `FederatedProvider::Google`, or `FederatedProvider::Custom(name)`, which is
  what `with_oauth_provider` records. Every reload names it
  (`BuiltProvider::OAuth { provider, kind }` from a source); it is never
  read from the issuer URL, and a reload replaces the name's kind with its provider.
- `reload_fido2_as(actor, candidate)` and `reload_ldap_as(actor, candidate)`
  replace the single FIDO2 and LDAP providers; `remove_fido2_as(actor)` and
  `remove_ldap_as(actor)` remove them.
- A failed reload leaves the previous provider in force and answers a named
  `ProviderReloadError` inside `ProviderChangeError::Refused`.

With the FIDO2 or LDAP provider removed:

- the FIDO2 ceremony steps answer `AuthnError::NoFlow`, but for
  `prepare_factor`, which answers `Ready` with no challenge;
- a `Fido2` or `LdapBind` step of a factor chain answers
  `InvalidCredential`;
- registered passkeys stay in the store;
- each such answer logs an error naming the missing provider, on every
  request. Beginning a passkey login takes no credential, so take the
  passkey routes out of the router while the provider is out.

## The slots

`AuthnService` holds each category in an `arc_swap` slot:

| Category | Slot | Read on the request path |
|----------|------|--------------------------|
| global OAuth | `ArcSwap<OAuthProviderRegistry>` | `load()` for a lookup by name |
| tenant OAuth | `ArcSwap` of a map keyed by tenant, then name, in `LiveTenantOAuthProviders` | `load()` inside `TenantOAuthProviders::provider` |
| FIDO2 | `ArcSwapOption` of the provider | a snapshot at the top of a ceremony step |
| LDAP | `ArcSwapOption` of the provider | a snapshot before the bind |

A request takes a lock-free snapshot and keeps it for its step; it never
waits on a reload. A reload builds the next map aside and installs it with
`rcu`, so concurrent reloads of different names both land.

`AuthnService::oauth_providers()` returns an `Arc<OAuthProviderRegistry>`
as of the call, and `provider_names()` returns owned names.

## Validate before swap

The candidate is a future that builds the provider. The service awaits it
under a deadline (`DEFAULT_PROVIDER_VALIDATION_TIMEOUT`, 30 seconds;
`with_provider_validation_timeout`), checks it, and only then swaps.

- **OAuth.** The candidate is `OAuthProviderConfig::discover(..).build()`,
  so discovery, the issuer check, the HTTPS rule and the key-set transport
  check run inside it; a failure is `Build`. The service also requires the
  provider's `name()` to equal the `name` argument (`NameMismatch`), so a
  provider cannot answer logins meant for another IdP.
- **FIDO2.** The candidate parses the relying party
  (`WebauthnBuilder::build`); a bad RP id or origin is `Build`. A passkey is
  bound to its RP id, so a candidate whose `Fido2Provider::relying_party_id()`
  differs from the provider in force is refused as `RpIdChanged`. To mean
  it, call `reload_fido2_with_as(actor, candidate, ReloadFido2::allow_rp_id_change())`,
  or build `BuiltProvider::Fido2AllowingRpIdChange` from a source; the
  change is counted (`ProviderRegistryMetrics::fido2_rp_id_changed`) and
  logged with both ids. `relying_party_id()` is required because `Webauthn`
  does not expose its id. `DefaultFido2Provider::new` reads it from the
  instance it wraps, so it matches the ceremonies.
- **LDAP.** After the build, the service calls
  `LdapProvider::check_reachable` under the deadline. For
  `LdapProviderConfig` that connects with the configured transport (TLS or
  StartTLS, cleartext refused) and unbinds, sending no credential. A
  provider that does not override it answers a configuration error, so a
  custom provider is refused rather than swapped unchecked.

Refusals are `ProviderReloadError` variants: `Build`, `TimedOut`,
`NameMismatch`, `Unreachable`, `RpIdChanged`, `NotFound` (remove),
`NoTenantRegistry`, `PairHeld` (another provider holds the issuer and
client id) and `WrongCategory` (a source built another category than its
key names). Each increments `provider_reload_refused(category)` and logs a
`warn!` on `axess::authn::provider_reload`.

## A login in flight across a swap

The session holds the ceremony state: CSRF state, nonce, PKCE verifier and
the issuer of the provider that began it. **A login begun against the old
provider finishes against the new one only when the issuer is the same;
otherwise it is refused by name.** The issuer is compared as configured, so
a trailing slash or an explicit default port is another issuer. The check
is `verify_provider_issuer_matches`, audited as `ProviderMismatch`.

An authorization code from one issuer must never reach another's token
endpoint. With the same issuer and a rotated secret or new scopes, the code
is still good: the token request uses the new credentials, and a changed
client id fails at the IdP with `invalid_grant`. A refusal clears the
ceremony, so the user restarts the login.

- A provider removed mid-ceremony fails the callback with
  `UnknownProvider` (audited `ProviderUnavailable`).
- A FIDO2 ceremony finished by a provider with another RP id fails
  verification (the origin check, or the RP id hash). An attested-passkey
  ceremony finishes only against a trust anchor the new provider holds.
- An LDAP bind is one request and holds no state.
- A back-channel logout handler reads tenant providers at each logout; which
  global ones it follows is the next section's.

## Logout tokens after a reload

A back-channel logout handler built with
`BackChannelLogoutHandler::for_live_providers(authn.live_oauth_providers(), ..)`
reads the global slot for each token. A provider installed by a reload has its
tokens verified from the next one on, and the tokens of a provider that was
removed, or that moved to another issuer or client id, are refused: end the
sessions it opened with `invalidate_user` or let them lapse. A handler built
with `BackChannelLogoutHandler::new` holds the providers it was given and
follows no reload.

## The tenant-supplied IdP

`LiveTenantOAuthProviders` is a `TenantOAuthProviders` keyed by
`(TenantId, name)`. Pass it to
`AuthnServiceBuilder::with_live_tenant_oauth_providers`, which also makes it
the tenant source, and call `reload_tenant_oauth_provider_as`.

- A reload for tenant A replaces exactly `(A, name)`; tenant B's provider of
  the same name is never touched.
- `providers_for_issuer` serves back-channel logout from the same snapshot.
- One `(issuer, client_id)` pair belongs to one provider. A tenant's reload
  whose pair another tenant's provider or a global one holds is refused as
  `ProviderReloadError::PairHeld`, since two providers of one client make its
  logout tokens ambiguous. A reload of a global provider is not checked: the
  global provider wins, and a handler that reads the global slot gives it the
  logout tokens of the pair.
- The registry asks for no proof of ownership. The operator who installs a
  provider checks it, and the audit row names them.

`StoredTenantOAuthProviders` (rebuilt when a record's revision moves) is
for configuration the service reads from a database on demand. The live
registry is for pushing a built provider or following a `ProviderSource`.

## Across instances

`with_provider_coordinator(coordinator)` takes a `ReloadCoordinator` (from
`axess::reload`) on its own channel, a second coordinator value beside the
policy one: `InProcessCoordinator::new` for tests, or
`ValkeyReloadCoordinator::start_named(.., "provider-reloaded", ..)`, on
`{prefix}:provider-reloaded`. After a change the service announces a label
of the key (`oauth:tenant:name`, `fido2`, `ldap`) for logs.

`follow_provider_reloads(source, poll_every)` starts the receiving side,
over your `ProviderSource`:

- `desired()` lists `ProviderEntry { key, revision }`: the keys this
  instance should run, with an opaque revision each. It makes no network
  call.
- `build(key)` builds one provider, discovery included, only for a key
  whose revision moved. An OAuth provider is
  `BuiltProvider::OAuth { provider, kind }`.

On a notice, on a lagged receiver, and every `poll_every`, the follower
calls `desired()`, builds and installs what moved, and removes what it
installed earlier and the source no longer lists. It applies nothing from a
notice, and never removes a provider the source never named (providers
registered at construction stay). A refused provider is counted as a refusal, and
every failure is logged and retried next time.
`ProviderFollower::reads(ReadCause)` counts reads by cause
(`Start`, `Notice`, `Lagged`, `Poll`), to show whether notices arrive.

Each follower change writes an audit row: `MethodEnabled` for an install,
`MethodDisabled` for a removal, naming the provider (an OAuth provider by
its kind) and the tenant. It has no `actor_id` and carries the reason
`PROVIDER_SOURCE_REASON` (`provider_source`). A change whose row cannot be
written is undone and retried. One whose row the store sheds stands, since
the source accounts for it. The undo has a
row as an administrator's has, with no `actor_id`.

## Metrics

`ProviderRegistryMetrics`, over a closed `ProviderCategory` (`oauth`,
`fido2`, `ldap`), has `provider_reloaded(category)`,
`provider_removed(category)` and `provider_reload_refused(category)`, each
a no-op by default. The sqlite example exports them, summed over the
categories, as `axess_provider_reloads_total`,
`axess_provider_removals_total` and `axess_provider_reload_refusals_total`,
with no label. The
provider name and tenant are in the event, not labels.

## Who changed it

A provider change sends a tenant's logins wherever the new provider points,
so every change names who made it. The `_as` methods
(`reload_oauth_provider_as`, `remove_oauth_provider_as`,
`reload_tenant_oauth_provider_as`, `remove_tenant_oauth_provider_as`,
`reload_fido2_as`, `reload_fido2_with_as`, `remove_fido2_as`,
`reload_ldap_as`, `remove_ldap_as`) take the administrator's `UserId` first
and write one audit row per change:

- `MethodEnabled` for a reload, `MethodDisabled` for a removal, naming the
  administrator, the provider and the tenant, with the client address and
  user agent from the audit context;
- an OAuth provider is named by its kind (`factor_kind`);
- a refused change writes a failure row with the refusal;
- if the row cannot be written, the audit store sheds it
  (`AuditOutcome::Shed`), or the store does not answer within
  `with_provider_validation_timeout`, the swap is undone and the method returns
  `ProviderChangeError::Audit`. A caller that goes away before the row is
  written has its swap undone too. The undone change can still have its row,
  when the store wrote it and did not confirm it in time, so the undo writes
  one of its own: a failure of the same type, naming the same administrator,
  provider and tenant, with the reason `PROVIDER_CHANGE_UNDONE_REASON`
  (`provider_change_undone`) and a time no earlier. It is written after the
  answer, in the background, and a store that is still failing does not take
  it: after an `Audit` answer the previous provider serves, whatever the
  rows say.

Changes are made one at a time, a follower's included: from its swap until
its row is written or the swap undone, no other change is made, and a change
waits up to one validation timeout for each change before it. Candidates are
built and checked side by side before that. The turn is one service's: two
services built over the same `LiveTenantOAuthProviders` do not wait for each
other, so give each registry one service. Poll the future of a change to its
end or drop it: one that is kept and not polled holds its turn.

```rust
use axess::authn::FederatedProvider;
use axess::authn::provider_reload::ProviderChangeKind;
# use axess::authn::{AuditContext, AuthEventType, AuthnService, RequestAudit};
# use axess::federation::oauth::LiveTenantOAuthProviders;
# use axess::testing::{MockFactorStore, MockIdentityStore, MockOAuthProvider, tenant, user};
# use std::{convert::Infallible, sync::Arc};
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let (store, tenant) = (MockIdentityStore::new(), tenant("acme"));
# let live = Arc::new(LiveTenantOAuthProviders::new());
# let authn = AuthnService::builder(store.clone(), MockFactorStore::new())
#     .with_live_tenant_oauth_providers(live.clone())
#     .build();
# let (admin, audit) = (user("admin"), RequestAudit::for_test(AuditContext::default()));
# let candidate = async { Ok::<_, Infallible>(MockOAuthProvider::new("sso")) };

// `admin` is the administrator's `UserId`, `candidate` the future that builds
// the provider: `OAuthProviderBuilder::build`.
let request = authn.with_audit_context(audit);
let change = request
    .reload_tenant_oauth_provider_as(
        &admin,
        &tenant,
        "sso",
        FederatedProvider::Microsoft,
        candidate,
    )
    .await?;
assert_eq!(change.kind, ProviderChangeKind::Added);
assert!(live.get(&tenant, "sso").is_some(), "the next login uses it");
# let events = store.events();
# let row = events.iter().find(|row| row.event_type == AuthEventType::MethodEnabled);
# assert!(row.is_some_and(|row| row.actor_id == Some(admin)));
# Ok(())
# }
```

## Invariants

1. A provider is in a slot only after its candidate built, its name matched
   and, for LDAP, the directory answered.
2. The request path takes no lock and never waits on a reload.
3. A failed reload leaves every slot as it was.
4. A tenant's reload touches that tenant's entry only.
5. A notice never installs anything; the receiver builds from its source.
6. A login in flight across a swap finishes only against the same issuer.
7. A change made through an `_as` method stands only once the audit store has
   written its row; it serves while the row is being written. A row the store
   sheds is not written. A follower's change stands when its row is shed.

## Failure modes

| Failure | Result |
|---------|--------|
| discovery unreachable, issuer mismatch, bad RP id | `Build`; previous provider serves |
| candidate slower than the deadline | `TimedOut`; previous provider serves |
| LDAP directory down or provider cannot be probed | `Unreachable`; previous provider serves |
| name differs from the provider's | `NameMismatch` |
| FIDO2 candidate with another relying-party id, not acknowledged | `RpIdChanged`; previous provider serves |
| tenant method with no live registry | `NoTenantRegistry` |
| tenant provider whose issuer and client id another provider or a global one holds | `PairHeld`; previous provider serves |
| source built a provider of another category than its key | `WrongCategory`; previous provider serves |
| audit store fails, sheds the row, or does not answer within the deadline | `Audit`; the swap is undone, previous provider serves |
| coordinator down at announce | reload stands, `announced` is false, the followers' poll covers it |
| notice lost or receiver lagged | the follower re-reads the source; convergence by poll |
| source unreadable | warn, previous providers serve |
| the background JWKS refresh loop | it reads the live registry at every pass, so a reloaded provider's key set is the one refreshed and a removed provider is no longer polled |
