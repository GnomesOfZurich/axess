# Axess Example: Cedar Policy Authorization

The authorization layer on its own: Cedar policies with RBAC, ReBAC and ABAC
in one application. No database, sessions or authentication. Start here to
learn how Cedar policies work with Axess.

**What to copy.** The policies, the schema and the entity provider. The
acting user in the URL path and the `?mfa=true` flag are demo inputs that
let `curl` drive the policies; the caller chooses both. In a service the
principal comes from the authenticated session and the MFA fact from its
verified factors, never from the request.

## Scenario

A document system with three users and three authorization patterns.

### RBAC (role-based)

| User | Role | View | Edit | Delete |
|------|------|------|------|--------|
| alice | admin | all | all | all (with MFA) |
| bob | viewer | all | no | no |
| carol | editor | all | all | no |

### ReBAC (relationship-based)

An owner can view and edit their own documents, whatever their role. Bob is a viewer but owns `doc-3`, so he can edit it.

### ABAC (attribute-based)

Deleting a document requires MFA. An admin without `?mfa=true` gets a 403, from a Cedar `forbid` policy on `context.mfa_verified`.

## Running

```sh
cargo run -p axess-example-authz
```

The server starts on [http://127.0.0.1:3000](http://127.0.0.1:3000).

## Test requests

```sh
# Bob can view any document (viewer role)
curl http://localhost:3000/users/bob/documents/doc-1

# Bob cannot edit doc-2 (viewer, not the owner)
curl -X POST http://localhost:3000/users/bob/documents/doc-2/edit
# 403

# Bob CAN edit doc-3 (he owns it, ReBAC)
curl -X POST http://localhost:3000/users/bob/documents/doc-3/edit
# 200

# Carol can edit any document (editor role)
curl -X POST http://localhost:3000/users/carol/documents/doc-2/edit

# Alice can delete, but only with MFA (ABAC)
curl -X DELETE "http://localhost:3000/users/alice/documents/doc-1?mfa=false"
# 403

curl -X DELETE "http://localhost:3000/users/alice/documents/doc-1?mfa=true"
# 200

# What can Bob do with doc-1?
curl http://localhost:3000/users/bob/documents/doc-1/permissions
# {"document_id":"doc-1","can_view":true,"can_edit":false,"can_delete":false}

# Bob's permissions across all documents
curl http://localhost:3000/users/bob/capabilities
```

## Project structure

```
src/
  main.rs        Axum router, AuthzStore setup, startup
  provider.rs    AuthzEntityProvider (in-memory users, roles, documents)
  handlers.rs    Route handlers using require(), is_permitted(), batch_check()
policies/
  app.cedar              Cedar policy rules (RBAC + ReBAC + ABAC)
  app.cedarschema.json   Entity type and action schema
```

## Key patterns

**AuthzStore.** Built once at startup and shared through `Arc` in Axum
state. Holds the compiled policies, the entity provider and the Cedar
namespace.

```rust
let policy_store = Arc::new(PolicyStore::from_text(policy_text, schema_json)?);
let provider = Arc::new(DocEntityProvider::new(data, "DocApp"));
// try_new checks the provider against the schema: a mismatch is a startup error.
let authz = Arc::new(AuthzStore::try_new(policy_store, provider, "DocApp")?);
```

**AuthzEntityProvider.** The application implements this trait. It loads
users, roles and resources and builds Cedar `Entity` values with their
attributes and parents.

**AuthzSession.** Built per request from the store:

- `require(action, resource)` returns `Ok(())` or an `AuthzRefusal`: a denial
  (403), or a check that could not be made (503);
- `is_permitted(action, resource)` returns a boolean, for UI hints, or
  `AuthzUndecided` when the check could not be made;
- `batch_check(checks)` evaluates several (action, resource) pairs in one call.

**ABAC context.** On a store whose policies read `context` (here the delete
rule's `context.mfa_verified`), `for_user_id()` returns
`AuthzError::ContextRequired`, because an empty context would switch a
guarded `forbid` off. So every handler here starts with
`for_user_id_with_context()`. A service builds the session with
`for_session()` and reads the MFA fact from the session's factors:

```rust
// The principal and the MFA fact come from the authenticated session,
// never from the request.
let mfa = auth_session.has_completed_factor(&FactorKind::Totp).await;
let ctx = StandardRequestContext::new(mfa, ip_address);
let authz = state.authz.for_session(&auth_session, ctx).await?;
authz.require("DeleteDocument", &doc_id).await?;
```

## License

MIT OR Apache-2.0
