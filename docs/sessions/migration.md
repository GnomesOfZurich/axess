# Schema migration

`SessionData` changes between axess versions: fields are added, renamed or
removed, and the auth state gains variants. Axess does not carry a stored
session across such a change. A row is read only in the shape the running
release writes; a row written under an earlier schema version is not served,
and its holder signs in again.

## The version field

`SessionData::version` is a `u8` set at construction and saved with the rest
of the data. The current value is `axess::session::SESSION_DATA_VERSION`; a row
with no `version` member reads as 1.

```rust
# use axess::{AuthState, authn::DeviceId};
# const fn default_version() -> u8 { 1 }
pub const SESSION_DATA_VERSION: u8 = 3;

# #[derive(serde::Deserialize, serde::Serialize)]
pub struct SessionData {
    #[serde(default = "default_version")]
    pub version: u8,
    pub auth_state: AuthState,
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub device_id: Option<DeviceId>,
    pub custom: serde_json::Value,
    // ... `revision`, `touched_at`, `key_binding` and `ending`; and
    // `device_proven`, `device_key` and `key_proven`, which are never stored.
}
# axess_check_book::same_struct!(axess::SessionData => .. SessionData {
#     version, auth_state, fingerprint, device_id, custom,
# });
# assert_eq!(axess::session::SESSION_DATA_VERSION, SESSION_DATA_VERSION);
# assert_eq!(axess::SessionData::default().version, SESSION_DATA_VERSION);
```

Version 2 added `device_id`. Version 3 added the pending state's `flow`, the
signed-in state's `signed_in_at` and the session's `key_binding`.

## A row below the current version

The stores that share the session codec (SQLite, PostgreSQL, MySQL and Valkey)
decode a row, then check its version. For a row below `SESSION_DATA_VERSION`
the store hands up its version alone and never re-seals or writes it back. A
row below the version that does not decode is read again for its version
alone, so it is refused for its version, not as a damaged row. The memory
store holds typed rows and hands the version up as saved.

The session layer refuses such a row whatever state it carries. The request
runs as a fresh guest, and the row is left untouched: not written, deleted or
claimed, so no ending is made and no audit row names it. It expires with its
lifetime. The refusal is counted (`SessionMetrics::session_row_refused`) and
logged at `warn`:

```text
WARN a stored session below the current schema version was not served session=4be3d46f... version=2 current=3
```

`session` is the first eight characters of the session's key, never the id a
cookie carries; the line holds nothing else of the row.

Every later read of the row in the same request refuses it too: the merge of a
rotation, the merging write of a changed session, the release of an ending
claim and the ending of a failed rotation. Each treats it as a store error.

A row of a higher version is served, so that during a rolling upgrade an older
node reads rows a newer node wrote. A save writes the version of the release
that saves it: an older node saves such a row in its own shape, without the
fields it does not know. The newer nodes then refuse that row as below the
version, and its user signs in again. A read that finds a row of a higher
version never writes it back, even when only the previous key opens it.

A store of your own whose decoder fails on a row below the version reports its
own error instead; the request is a guest all the same, and nothing is counted.

## One shape is read

The reader of `AuthState` reads only the shape its own release writes. A
field the writer always writes is required: a pending state's `flow` (`login`,
or `{"step_up": {"signed_in_at": ...}}`), its `remaining` steps and timed
`completed` factors, and a signed-in state's `signed_in_at` and timed
`factors_completed`. A field the writer skips when empty (`ldap_groups`,
`impersonator`, `assurance`) reads as empty when absent. A row at the
current version or above in any other shape fails to decode in the store's
`load`; one below it is refused for its version.

The session layer logs such a row at `warn` and runs the request as a fresh
`Guest`. The row stays until its expiry or the next cleanup. The layer cannot
tell a row that will never decode from a store that is briefly down, so it
does not replace the cookie: each request fails the load and logs again, until
a response stores a session for the guest and sets its cookie (the login, or
earlier for pages that mint a CSRF token).

A row that decodes but no longer means anything (its user was deleted, its
tenant is gone) is ended by the session registry, or by a gate whose validator
is `session_validator_with_identity_check()`.

## Upgrades and rollbacks

A release that raises `SESSION_DATA_VERSION` signs out, once, every session
the previous release stored. Watch `session_row_refused` through the upgrade:
it rises while clients present the old sessions' cookies and falls to zero as
they sign in again. A count above zero after that means something other than
this library writes rows to the session store.

0.21.0 keeps the `SESSION_DATA_VERSION` of 0.20.0 and reads the sessions
0.20.0 sealed, so the upgrade from 0.20.0 signs no session out. 0.22.0 keeps
the version too and refuses what 0.20.0 sealed: such a session is served as a
guest's, the refusal is logged with the way to carry it over, and the row is
kept. Run the session store's
[`reseal_earlier_rows`](../production/operations.md#re-sealing-every-row)
before the upgrade to 0.22.0, and it signs no session out either.

A rollback serves a row the newer release stored only if the older release
decodes it in the shape it reads. A rollback from 0.21.0 to 0.20.0 finds the
sessions 0.21.0 stored and opens none of them: 0.21.0 seals in a form 0.20.0
does not read, and re-seals each 0.20.0 row in that form when it first reads
it. On 0.20.0 each such session reads as a decryption failure and its user
signs in again. Device rows and device-bindings blobs are sealed the same way
and outlive sessions:
[Operations](../production/operations.md#the-envelope-key-has-no-write-budget)
says what a rollback does to them. Earlier upgrades are on the
[migration guide](../production/migrating.md).

## Versioning a custom field

`SessionData::custom` is JSON that axess does not version. Version each
application-owned key in your own code, for example by wrapping it in a struct
with its own version field:

```rust
use axess::SessionData;
use serde::{Deserialize, Serialize};
# #[derive(Default, Serialize, Deserialize)]
# struct UserPreferences { theme: String }
# #[derive(Default, Serialize, Deserialize)]
# struct DraftForm { title: String }

// `default`: a field an earlier version did not write reads as its default.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct MyAppSessionData {
    schema_version: u32,
    preferences: UserPreferences,
    feature_flags: Vec<String>,
    draft_form_state: Option<DraftForm>,
}

impl MyAppSessionData {
    fn upgrade_if_needed(mut self) -> Self {
        if self.schema_version < 2 {
            // Convert what version 1 wrote in another form, then:
            self.schema_version = 2;
        }
        self
    }
}

fn read_app_data(session: &SessionData) -> MyAppSessionData {
    session
        .custom
        .get("my_app")
        .and_then(|v| serde_json::from_value::<MyAppSessionData>(v.clone()).ok())
        .unwrap_or_default()
        .upgrade_if_needed()
}
# let mut session = SessionData::default();
# assert_eq!(read_app_data(&session).schema_version, 2);
# session.custom = serde_json::json!({
#     "my_app": { "schema_version": 1, "preferences": { "theme": "dark" } }
# });
# let read = read_app_data(&session);
# assert_eq!((read.schema_version, &*read.preferences.theme), (2, "dark"));
# assert!(read.feature_flags.is_empty() && read.draft_form_state.is_none());
```

## What the version field does not cover

- Moving between storage backends: a one-off copy script over the old
  backend's own rows (neither store trait lists them).
- The encryption envelope: key rotation handles it (see
  [Operations](../production/operations.md#key-rotation)).
- Application data in the database, such as a new field on every user record:
  run it against the user store with your migration tool. The session store
  does not touch the user table.

## Further reading

[Session lifecycle and crypto envelope](lifecycle.md) covers the load this
check is part of. [Backends](backends.md) covers the stores and their
database schema statements. The [migration guide](../production/migrating.md)
covers each release's breaking changes, including those that raise
`SESSION_DATA_VERSION`.
