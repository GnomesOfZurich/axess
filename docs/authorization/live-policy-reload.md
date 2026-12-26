# Live policy reload

A running service can replace its Cedar policy text and schema without a
restart. Roles, groups and ownership already reach each request live
through the entity provider; a reload does the same for the policies.
Nothing changes for an application that never calls it.

- `AuthzStore::reload_policies(policy_text, schema_json)` compiles and
  validates a new set and, only if every check passes, makes it the set
  the next decision uses.
- A failed reload leaves the previous set in force and names the error:
  `PolicyParse`, `SchemaParse`, `PolicyValidation`,
  `ContextProviderRequired`, or the provider's own `validate_schema` error.
- After a successful swap the store drops the entity caches you
  registered.
- With a coordinator, one reload reaches every instance. A receiving
  instance re-reads the policy from your source; the notice carries
  nothing it applies.

## The swap slot

`AuthzStore` holds the evaluator in an `arc_swap::ArcSwap`. A request takes
a wait-free snapshot with `load()` (no lock, no `.await`), decides against
it, and drops it. A reload builds the new evaluator aside and stores it
with one atomic pointer write. The request path takes no lock, so a
waiting reload cannot stall readers.

The slot holds an `Arc<dyn PolicyEvaluator>`, so a `MockPolicyEvaluator` in
a test and a `PolicyStore` in production share it.

## Route gates

`require_authz!` decides with the `Arc<PolicyStore>` its `AuthzGates`
handle holds. **Hand the same `Arc<PolicyStore>` to `AuthzGates::new` and
`AuthzStore::try_new`.** A reload then builds the new set beside that
object and points the original `PolicyStore` at it with one atomic write,
so every holder of the `Arc`, gates and store alike, decides on the new set
from its next request.

- The pointer always runs from the original to the newest set, never a
  chain.
- `PolicyStore::digest()`, `schema()` and `mentions_context()` follow a
  reload, as do `PolicyEvaluator::digest()`, `AuthzStore::policy_digest()`
  and `PolicyEvaluator::schema()`. `original_digest()` and
  `original_schema()` name the text the object was built from.
- A gate wired with a different `PolicyStore` has its own set and is not
  reloaded.
- An evaluator that is not a `PolicyStore` (a mock, your own) is replaced
  in the slot instead. A wrapper of your own around a `PolicyStore` is
  such an evaluator: the reload puts the new `PolicyStore` in its place,
  and the wrapped store, with every gate over it, keeps its old set. Give
  `AuthzStore::try_new` the `Arc<PolicyStore>` itself, not a wrapper.

**Gates without a context provider.** `AuthzGates::new` refuses a store
whose policies read `context` when it has no context provider. A handle
built with `None` then holds its store, for as long as it, a clone or a
gate built from it lives: the store refuses a reload to a set that reads
`context` with `ContextProviderRequired`, since those gates would decide on
an empty context. The set in force stays everywhere, and the refusal is
logged and counted, on the reloading instance and on a follower. If a
reload may add a read of `context`, give the handle a provider from the
start; it is accepted whether or not the first set reads `context`.

## The reload entry point

```rust
use axess::authz::{AuthzEntityProvider, AuthzStore};
# use axess_check_book::setup::authorization::{POLICIES, SCHEMA, documents};
# use std::sync::Arc;
# use axess::{authz::StandardRequestContext, testing::user};

/// Puts a new policy set in force and says what became of it, for the
/// administrator who asked. A refused set changes nothing.
async fn publish<P: AuthzEntityProvider>(
    authz_store: &AuthzStore<P>,
    policy_text: &str,
    schema_json: &str,
) -> String {
    match authz_store.reload_policies(policy_text, schema_json).await {
        Ok(reloaded) => format!("in force: {}", reloaded.digest),
        Err(refused) => format!("refused, the earlier policies stay: {refused}"),
    }
}
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let (store, report) = (documents()?, "report".to_string());
# let bob_views = async || {
#     let context = StandardRequestContext::new(false, None);
#     let bob = store.for_user_id_with_context(&user("bob").to_string(), context)?;
#     Ok::<_, Box<dyn std::error::Error>>(bob.is_permitted("View", &report).await?)
# };
# assert!(bob_views().await?);
# let told = publish(&store, "permit (this is no policy);", SCHEMA).await;
# assert!(told.starts_with("refused") && bob_views().await?);
# let told = publish(&store, &POLICIES.replace("viewer", "auditor"), SCHEMA).await;
# assert!(told.starts_with("in force") && !bob_views().await?);
# Ok(())
# }
```

The call takes these steps:

```text
reload_policies(policy_text, schema_json)
  1. take the reload lock            (reloads are serialised, requests are not)
  2. PolicyStore::from_text(..)      depth-limited parse, schema depth and parse, validate_policies
  3. provider.validate_schema(new)   the provider still fits the new schema
  4. swap                            the only step that changes behaviour:
                                     the PolicyStore in the slot takes the new
                                     set, or refuses one that reads `context`
                                     under a gates handle without a context
                                     provider; another evaluator is replaced
  5. invalidate registered caches    invalidate_all() on each
  6. announce on the coordinator     if one is set
  7. return Reloaded { digest, cache_invalidated, announced }
```

- **Validate before swap.** Steps 2 and 3 finish before step 4. Step 2 runs
  strict `validate_policies`; step 3 is the `validate_schema` that `try_new`
  runs at startup, against the incoming schema. A refusal returns before
  the swap.
- **Depth limits.** Step 2 refuses a policy or template deeper than
  `PolicyStore::POLICY_DEPTH_LIMIT` with `PolicyParse`, and a schema type
  deeper than `PolicyStore::SCHEMA_DEPTH_LIMIT` with `SchemaParse`, so
  deep text cannot overflow the reloading thread's stack. See
  [Cedar policy fundamentals](cedar-fundamentals.md#depth-limits).
- **The digest.** `Reloaded::digest` is the hex SHA-256 of the policy text
  and the schema JSON, each length-prefixed. It names what is in force,
  appears in the tracing event, and is what instances compare. A
  whitespace change gives a new digest and a redundant swap, never a wrong
  one. `AuthzStore::policy_digest()` returns it, or `None` for an
  evaluator without one.
- **Steps 5 and 6 never undo the swap.** A failed cache invalidation or
  announce is reported (`cache_invalidated: false`, `announced: false`)
  and logged as an error. Stale entity sets age out by TTL; a missed
  announce is caught by the followers' poll.

## Bounded steps

The reload lock is held across steps that leave the process, so each is
bounded by `ReloadTimeouts` (`AuthzStore::with_reload_timeouts`):

- `source_read`, a follower's `PolicySource` read: 30 seconds;
- `hook`, each `ReloadHook` or cache invalidation: 30 seconds;
- `announce`: 10 seconds.

A hung `ValkeyEntityCache::invalidate_all` SCAN cannot hold an emergency
`forbid` behind it: the step is reported as failed and the lock released.
A source read that fails, times out or panics counts as a refusal
(`authz_policy_reload_refused`); alert on it, since it is the sign of an
instance stuck on its starting policy.

Each follower read runs in its own task, so a panicking `PolicySource` ends
that read, not the follower. `ReloadFollower::is_finished()` is `true` only
when the follower task has ended (the runtime shut down); a health check
can poll it.

## Caches

`with_cache_invalidator(cache)` registers a `CacheInvalidator` (the
in-process `EntityCache`, `ValkeyEntityCache`, or your own). After every
successful swap the store calls `invalidate_all()` on each. Any cached
entity set may be stale under new policies; in particular, an entity with
an attribute the new schema retired would be denied by strict request
validation until its TTL ran out. The caches' generation guard stops a
load begun before the swap from writing its result back. A cache does not
pass the call on to a cache it wraps: register stacked caches as one
`CacheInvalidator` of your own that drops the wrapped one first, then the
outer.

## Coordination across instances

```text
instance A                         Valkey                      instance B
reload_policies(..) ok
announce(digest) ------------- PUBLISH {prefix}:authz-policy-reloaded
                                                     -------> notice(digest)
                                                              source.load()
                                                              digest differs?
                                                              apply (no announce)
```

`ReloadCoordinator` has `announce(digest)` and `subscribe()`, returning a
`tokio::sync::broadcast::Receiver<ReloadNotice>`. Two implementations
ship:

- `InProcessCoordinator`, for tests and several stores in one process;
- `ValkeyReloadCoordinator`, behind the `valkey` feature, on
  `{prefix}:authz-policy-reloaded`, beside the entity cache's
  `{prefix}:authz-entities-invalidated:{principal}`. It subscribes on its
  own connection and again after a reconnect.

`AuthzStore::follow_reloads(source, poll_every)` starts the follower, over
a `PolicySource` you implement to return the current
`PolicyBundle { policy_text, schema_json }` from a file, a row or an
object store:

```rust
use axess::authz::reload::{InProcessCoordinator, PolicyBundle, PolicySource, ReloadFuture};
use axess::authz::{AuthzError, AuthzStore};
use std::{num::NonZeroUsize, path::PathBuf, sync::Arc, time::Duration};
# use axess_check_book::setup::authorization::{Documents, POLICIES, SCHEMA, policies};

/// The directory the deployment publishes its policies to.
struct PolicyFiles(PathBuf);

impl PolicySource for PolicyFiles {
    fn load(&self) -> ReloadFuture<'_, Result<PolicyBundle, AuthzError>> {
        Box::pin(async move {
            let read = async |name: &str| {
                let text = tokio::fs::read_to_string(self.0.join(name)).await;
                text.map_err(|e| AuthzError::PolicyParse(format!("{name}: {e}")))
            };
            Ok(PolicyBundle {
                policy_text: read("app.cedar").await?,
                schema_json: read("app.cedarschema.json").await?,
            })
        })
    }
}

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let (policy_store, provider, published) = (policies()?, Arc::new(Documents), tempfile::tempdir()?);
# std::fs::write(published.path().join("app.cedar"), POLICIES)?;
# std::fs::write(published.path().join("app.cedarschema.json"), SCHEMA)?;
# let directory = published.path().to_path_buf();
// Several instances share a `ValkeyReloadCoordinator` instead.
let coordinator = Arc::new(InProcessCoordinator::new(NonZeroUsize::MIN));
let authz_store = Arc::new(
    AuthzStore::try_new(policy_store, provider, "MyApp")?.with_coordinator(coordinator.clone()),
);
// Keep the follower for as long as the store: dropping it ends the following.
let follower = authz_store
    .follow_reloads(Arc::new(PolicyFiles(directory)), Duration::from_secs(60))
    .await?;
# let other = AuthzStore::try_new(policies()?, Arc::new(Documents), "MyApp")?.with_coordinator(coordinator);
# let stricter = POLICIES.replace("viewer", "auditor");
# std::fs::write(published.path().join("app.cedar"), &stricter)?;
# let reloaded = other.reload_policies(&stricter, SCHEMA).await?;
# assert!(reloaded.announced);
# tokio::time::timeout(Duration::from_secs(30), async {
#     while authz_store.policy_digest() != Some(reloaded.digest.clone()) {
#         tokio::time::sleep(Duration::from_millis(5)).await;
#     }
# })
# .await?;
# assert!(!follower.is_finished());
# Ok(())
# }
```

- **A notice cannot inject policy.** The follower ignores the notice's
  contents, calls `source.load()`, and applies the result after the same
  validation as a local reload. Publishing on the channel can only cause a
  re-read. The source is the trust boundary; protect it as you protect
  the policy files.
- **Publish whole bundles.** A file cut short at the end of a policy still
  parses, without the `forbid` that followed. Write each release to a
  directory of its own and switch a link to it, so a load reads all of the
  old bundle or all of the new one.
- **Missed notices.** Pub/sub is at-most-once, so the follower also
  re-reads every `poll_every` and applies the bundle when its digest
  differs. `poll_every` is required, since how long an instance may run a
  retired policy is your decision; zero is refused (`CoordinationError`).
  A lagging receiver triggers the same re-read.
- **Convergence.** A source that gives every instance the same bundle
  brings them to one digest. A source mid-update may give two instances
  different bundles; they converge at the next poll.
- **Generations.** A source with a monotonic version (a revision column)
  overrides `PolicySource::load_versioned` and returns
  `VersionedBundle::new(bundle).with_generation(n)`. The follower refuses,
  logs and counts a bundle below the highest generation it applied, so a
  stale replica cannot undo a tightening. A bundle of the same or a higher
  generation, or with none (the default), applies when its digest
  differs.
- **A local reload on a following instance** changes that instance only,
  until its next read (at most `poll_every`) replaces it with the source's
  bundle. To make an emergency `forbid` last, write it to the source and
  reload; the local call only makes it take effect sooner. Without
  `follow_reloads`, a local reload stands until the next one.

## Failure modes

| Failure | Result |
|---|---|
| Policy text does not parse, nests deeper than `PolicyStore::POLICY_DEPTH_LIMIT`, or fails strict validation | Reload refused; previous set in force; `PolicyParse` / `PolicyValidation` |
| Schema does not parse, or holds a type nested deeper than `PolicyStore::SCHEMA_DEPTH_LIMIT` | Refused; `SchemaParse` |
| Provider does not fit the new schema | Refused; the provider's `validate_schema` error; previous set in force |
| Source cannot be read by the follower, or the read outlasts `source_read` | Event logged and counted on the refused counter, nothing applied; retried at the next notice or poll |
| Source read panics | The panic is contained to that read, logged and counted; the follower carries on |
| A cache or hook, or the announce, outlasts its limit | Swap stands; `cache_invalidated: false` or `announced: false`; the reload lock is released |
| Source offers an older generation than the one applied | Refused and counted; previous set in force |
| Source returns a bad bundle to the follower | Refused on that instance only, event logged and counted; previous set in force |
| Cache invalidation fails | Swap stands; `cache_invalidated: false`; entries age out by TTL |
| Announce fails | Swap stands; `announced: false`; peers catch up by poll |
| Notice missed or lagged | Next poll re-reads the source |
| Two reloads at once | Serialised by the reload lock; the later one wins, each fully validated |

**A reload racing a request.** A decision takes one snapshot and uses it
to the end, so it is made against one complete set, old or new, and never
against a set that was not valid. An entity set built before the swap may
be evaluated against the new set; strict request validation denies an
entity that no longer fits the schema, and the cache invalidation removes
such entries for later requests.

## Observability

- A successful reload emits `tracing::info!` on `axess::authz::reload` with
  `origin`, `digest`, `previous_digest`, `cache_invalidated` and
  `announced`. A refusal emits `warn!` with `origin` and the error.
  `origin` is `"local"` for `reload_policies`, `"notice"` or `"poll"` for a
  follower.
- `AuthzCacheMetrics` has `authz_policy_reloaded()` and
  `authz_policy_reload_refused()`, no-ops by default, wired with
  `AuthzStore::with_metrics(MetricSinks)`. The sqlite example exports the
  refusals as `axess_authz_policy_reload_refusals_total`.

Reloading authentication providers (OAuth, FIDO2, LDAP) is covered in
[Live provider reload](../authentication/live-provider-reload.md), on a
coordinator channel of its own (`{prefix}:provider-reloaded`).
