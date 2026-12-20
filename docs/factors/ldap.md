# LDAP bind

LDAP bind authenticates a user against a directory (Active Directory,
OpenLDAP or similar) that owns the passwords. Axess makes a simple bind with
the user's distinguished name and password; a successful bind authenticates
the user.

The feature flag is `ldap` (off by default): `features = ["ldap"]` on the
`axess` facade.

## When LDAP fits

- The user identities live in an LDAP directory you can reach.
- The directory administrators allow simple binds from your network.
- The directory speaks LDAP. OIDC goes through the OAuth factor; SAML
  federation is not supported.

The directory is then the source of truth for every login, and you store no
password. A user added to the directory can log in at once; a user removed
from it cannot. A session they already hold is not checked against the
directory again: it stays valid until it expires or is ended, for example by
`invalidate_user_sessions`.

Where these do not hold (users from many organisations, a directory without a
stable network path, a store that is not LDAP), use OAuth or OIDC against the
organisation's IdP.

## Configuration

`LdapProviderConfig` carries the connection details:

```rust,ignore
pub struct LdapProviderConfig {
    pub url: String,                          // ldaps://ad.example.com:636
    pub bind_dn_template: String,             // "uid={user},ou=people,dc=example,dc=com"
    pub starttls: bool,                       // upgrade ldap:// to TLS via STARTTLS
    pub connection_timeout: Duration,         // default 5 seconds
    pub group_search: Option<LdapGroupSearch>,
    pub allow_cleartext: bool,                // see allow_cleartext() below
}
```

`url` is the directory's URL. `ldaps://` is TLS at the transport layer
(port 636 by default). `ldap://` is cleartext, optionally upgraded with
STARTTLS.

TLS runs on the rustls crypto provider the process installed. Call
`axess::tls::install_default_provider()` at start, and stop when it returns
`OtherProviderInstalled` (see
[Security posture](../production/security-posture.md#tls-crypto-provider)).
With no provider installed, a TLS bind is refused with `LdapError::Config`
before any connection is opened.

A simple bind sends the password in the clear, so cleartext without STARTTLS
is refused with `LdapError::Config` before any connection is opened, unless
the host is exactly `localhost`, `127.0.0.1` or `[::1]`. The check parses the
host: `ldap://localhost.example.com` is not loopback. On a trusted segment
where you accept the risk, opt in with `LdapProviderConfig::allow_cleartext()`.

`bind_dn_template` builds the user's distinguished name: `{user}` is replaced
with the login identifier, escaped for a DN (RFC 4514), so a comma or plus
sign in the identifier cannot change which entry the bind names. The example
above turns `alice` into `uid=alice,ou=people,dc=example,dc=com`.

`starttls` upgrades a cleartext connection to TLS. Use it when the directory
serves cleartext and TLS on one port (usually 389). For a separate TLS port
(usually 636), use `ldaps://` and leave this false.

`connection_timeout` bounds connecting and each step after it (the bind, then
the group search). Rounded up to whole seconds, it is also the time limit the
group search asks the directory for. The default is five seconds; set it from
the directory's observed latency.

`group_search` is optional. When set, axess searches for the user's groups
after a successful bind. The provider returns them in `LdapBindResult`, and
the service keeps them in the session's authenticated state, not in the
custom data: a handler cannot overwrite them and the custom-data cap does not
apply. Read them with `ReadOnlySession::ldap_groups()` on any later request.
They are the groups at login; a change in the directory shows at the next
login. Without a group search, and for a session that did not authenticate
by LDAP bind, the list is empty.

```rust,ignore
pub struct LdapGroupSearch {
    pub base_dn: String,           // "ou=groups,dc=example,dc=com"
    pub filter_template: String,   // "(member={dn})"
    pub group_attr: String,        // "cn": attribute identifying the group
    pub size_limit: NonZeroU32,    // default 1000
}

let search = LdapGroupSearch::new("ou=groups,dc=example,dc=com", "(member={dn})", "cn");
```

The search is bounded. The directory is asked for at most `size_limit`
entries (1000 from `LdapGroupSearch::new`; change it with `with_size_limit`)
and at most the connection timeout, and the provider stops reading at the
first entry past the size limit.

The groups may feed a deny decision, so a cut-short result is never used in
part. A `sizeLimitExceeded` or `timeLimitExceeded` answer, or an entry past
the size limit, fails the login as an outage does (`LdapError::Search`, no
attempt counted against the user), and the provider logs it at warn. The
directory may hold a lower limit of its own (OpenLDAP's `olcSizeLimit` is 500
unless set), and its answer does not say which limit it met, so the refusal
names the limit sent and carries the directory's text. The connection timeout
ends the search no later than the time limit sent, so a `timeLimitExceeded`
answer comes from the directory's own limit.

`filter_template` interpolates `{dn}` (the bound user's DN) or `{user}` (the
login identifier) into an LDAP filter. `(member={dn})` matches groups that
list the user's DN in `member`, the OpenLDAP convention.

Axess does not read attributes of the user entry, such as Active Directory's
`memberOf`: groups come only from the group search, so an Active Directory
deployment configures one too. Its group objects carry `member`, which holds
full DNs, so `(member={dn})` matches only when the bind DN is the user's full
DN: a template that builds it, or a per-user `bind_dn` in
`LdapBindFactorConfig`. A bind DN such as `{user}@corp.example.com` or
`CORP\{user}` matches no group.

## The verification flow

Your handler takes a username and password and calls
`RequestAuthnService::verify_factor` with the LDAP bind credential. Axess
expands the bind DN template, connects (TLS for `ldaps://` or with
`starttls`; cleartext only where the rule above allows it), binds with the DN
and password, optionally searches for groups, and unbinds.

The connection's driver runs on its own task. When it fails (socket, TLS, or
bytes that are no LDAP message) it logs why at warn under the target
`axess::factors::ldap`, because the waiting step sees only a closed
connection.

A successful bind advances the session as any factor does: `advance_factor`
returns `Completed` if LDAP was the last required factor, or
`StillAuthenticating` if more are required. A failed bind returns
`FactorOutcome::InvalidCredential`, and the user sees the standard
failed-login message.

Each attempt opens a fresh connection and closes it; there is no connection
pool. Each login pays a new connection and, on TLS, a handshake. A directory
with thousands of binds per second is better served by a pool at the network
layer (HAProxy, nginx) than in your process.

## Combining LDAP with other factors

LDAP can be the only factor in a method, or one factor in a chain. A common
chain is LDAP then TOTP: the directory checks the password, then axess asks
for the TOTP code. The TOTP secret lives in axess's factor store, under the
user's scope, not in LDAP. LDAP then `AnyOf(vec![Totp, Fido2])` lets the user
register a passkey beside or instead of TOTP.

## Changing the provider on a running service

`reload_ldap_as(actor, candidate)`, on `authn.with_audit_context(audit)`,
swaps the LDAP provider as the administrator it names. It swaps only after the
candidate's `check_reachable` has connected with the configured transport (TLS
or STARTTLS, and the cleartext refusal) and unbound, without sending a
credential, within `with_provider_validation_timeout`. A directory that does
not answer, or a custom provider without the check, is refused by name, and
the previous provider keeps serving. See
[live provider reload](../authentication/live-provider-reload.md).

`LdapProviderConfig`'s `HealthCheck` makes the same `check_reachable`
connection within the connection timeout. A directory a login could not reach
over TLS or STARTTLS, or a cleartext URL a login would refuse, reads as
unhealthy.

## Threat model

An LDAP bind is a password factor verified by the directory. Axess holds no
password hash, so none can be stolen from the application and cracked
offline. Like any password, it does not resist reuse from another service or
a common-password guess; pair it with a second factor where that matters.

It is as strong as the directory. A directory that allows anonymous binds
leaks attributes; one that accepts empty passwords for any DN lets anyone in.
Configure and audit the directory accordingly.

Axess never logs the bind password, at any level. Your login handler must
make the same guarantee: keep the password in a zeroized field and pass it
straight to the verifier.

## Troubleshooting

| Symptom | Usually | What to do |
|---|---|---|
| "Invalid credentials" for passwords you know are good | The bind DN template. Active Directory usually expects `userPrincipalName` (an email address) or `sAMAccountName` (a short login name), not a constructed DN | Try `{user}@example.com` in place of `uid={user},ou=people,dc=example,dc=com` |
| The connection opens, then the bind times out | The directory is loaded, or a middlebox is inspecting the connection and buffering slowly. The timeout fires and the user sees a generic failure | Inspect the network path |
| Every login fails with an external-service error, and a warn names `size_limit` | The filter matches more entries than a size limit: the one sent, or a lower one the directory holds for the bound user. A user is in more groups than that, or the filter is wider than the user's groups | Narrow `filter_template` or `base_dn`. Where the warn says the directory answered `sizeLimitExceeded` and the user's groups number fewer than `size_limit`, raise the directory's limit for the bound user (OpenLDAP: `olcLimits`); otherwise raise `size_limit` with `with_size_limit` |
| Every login fails with an external-service error, and a warn names `time_limit_seconds` | The directory stopped the search at a time limit of its own, shorter than the connection timeout | Raise the directory's time limit for the bound user (OpenLDAP: `olcTimeLimit` or `olcLimits`), or narrow the search |
| The group search comes back empty | A wrong `filter_template`, or a bound user without permission to read group membership. OpenLDAP often wants an explicit ACL for a user to enumerate their own groups; Active Directory usually grants it | Run the same search through a known-good LDAP client |
| TLS fails on certificate validation | The directory's certificate is signed by a private CA your trust store does not carry | Add the CA through `SSL_CERT_FILE` or `SSL_CERT_DIR` |

## Further reading

*Factors and methods* covers the composition this chapter uses. *Identity
store implementation* covers provisioning the user records LDAP refers to,
typically just in time at the first LDAP login. *Multi-tenancy* covers tenants
that federate to different directories.
