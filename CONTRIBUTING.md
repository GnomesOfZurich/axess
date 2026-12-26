# Contributing to Axess

Axess accepts bug reports, feature requests, documentation and code.

For non-trivial work, open an issue before the pull request. The issue shows whether the change overlaps [`ROADMAP.md`](ROADMAP.md) and fits the [architecture](docs/intro/architecture.md).

## Before you submit

1. **Fork** the repository and create a topic branch from `release/next` (see [Branches and pull requests](#branches-and-pull-requests)).
2. **Tests.** Add or update tests for every behaviour change. Inject `MockClock` / `MockRng`; never call `SystemTime::now()` or `rand::rng()` directly.
3. **Run the full check locally:**
   ```bash
   cargo fmt --all
   cargo clippy --workspace --all-features --lib --tests -- -D warnings
   cargo test --workspace --all-features
   ```
4. **Update `CHANGELOG.md`.** Add an entry under `## [Unreleased]`. A change that breaks a public API goes under `### Changed (breaking)`.
5. **Open a pull request** against `release/next`. Say why, link the issue, and name any trade-off.

## Branches and pull requests

Pull requests target `release/next`, never `main`. `main` holds only releases, one squashed commit each, and changes only by the release pull request a maintainer opens from a release branch; GitHub refuses any other change to it.

A fix for a line that is already released goes to its `release/X.Y.x` branch when one exists (for example `release/0.18.x`); the maintainers release it from there and merge it forward into `release/next`. When no such branch exists, target `release/next` and say in the pull request that the fix should reach a released line; a maintainer cuts the branch from the release tag if a patch release is warranted.

A pull request into `release/next` or `release/X.Y.x` runs every job of [`.github/workflows/ci.yml`](.github/workflows/ci.yml): formatting, clippy, the test suite with the live stores, the feature matrix, MSRV, the documentation gates, the book, semver, audit and the publish dry-runs. The changelog entry goes under `## [Unreleased]`, or under `## [X.Y.Z] - unreleased` once the version is known. The release gate, with the dated changelog section and the coverage badge, runs on the release pull request into `main` ([`docs/project/publishing.md`](docs/project/publishing.md)).

## Coding conventions

- Idiomatic Rust, `async`/`await` for IO, `thiserror` for error types, `tracing` for logs.
- Traits and generics on hot paths; `Box<dyn …>` only where dynamic dispatch is needed.
- Every public item has rustdoc; a new trait or builder has a usage example.
- All time and randomness goes through the `Clock` / `SecureRng` traits. No exceptions: the test suite is deterministic because of it.

See [`.github/copilot-instructions.md`](.github/copilot-instructions.md) for the full house style.

## Workspace layout

| Crate | Role |
|---|---|
| `axess` | Public facade: middleware builder, re-exports, feature gates |
| `axess-core` | Core types, session orchestrator, Cedar authz integration, the gates and the authorization macros (`macro_rules!`), on-behalf-of credential storage + token exchange |
| `axess-cache` | Generic clock-aware TTL cache |
| `axess-clock` | `Clock` / `MockClock` traits for DST |
| `axess-events` | Typed event envelope and sink, serde and rkyv |
| `axess-factors` | Authentication factor implementations |
| `axess-identity` | Typed ids, the session key, `Principal`, the log-text predicate |
| `axess-rng` | `SecureRng` / `MockRng` traits |
| `axess-strings` | Short hot-path string primitive |
| `axess-testing` | Test fixtures for a dev-dependency (tracing capture, OIDC provider over wiremock); on no production edge |
| `checks/*` | Unpublished check crates, each run by a CI job of its own; `checks/book` compiles the Rust blocks of the book |
| `examples/*` | Reference example applications |

## Repository conventions

Rules the code does not show, which apply to every pull request.

### Module layout

A module with submodules is `foo.rs` beside a `foo/` directory; `foo.rs` declares the submodules. No `mod.rs` files.

### Tests beside the module

Tests live beside the module they test, in a sibling file declared with `#[cfg(test)] mod <name>;` or in the crate's `tests/` directory. An inline `#[cfg(test)] mod <name> { ... }` block in a production file is allowed while its body is at most 200 lines.

A block past the limit moves to a sibling `tests.rs`:

```text
axess-core/src/path/file.rs      ; production code +
                                    #[cfg(test)] mod tests;
axess-core/src/path/file/tests.rs; the actual tests, gated by
                                    #![cfg(test)]
```

`./scripts/check-inline-tests.sh` enforces the limit for each block, and CI and the release preflight run it.

### `pub(crate)` for state-machine internals

`AuthSession`'s accessors are `pub`. The transitions the factor pipeline drives (`set_authenticated`, `begin_authenticating`, `advance_factor`, `record_attempt_at`) are `pub(crate)`, so handler code cannot put the state machine in a wrong state. Applications drive the flow through `AuthnService`.

A test that needs a session in a given state imports `axess::testing::AuthSessionTestExt` (`axess_core::testing::AuthSessionTestExt` inside axess-core), which exposes the transitions. An import of it in handler code is a review flag.

The workflow methods (`set_identifying`, `set_pending_workflow`, `clear`, `regenerate`) are `pub`, for an application's own identify, workflow-step and logout flows.

### `#[deprecated]` pre-1.0: pure renames only

Before 1.0, breaks land with a minor release, and each minor release has one migration page.

- A pure rename (the same item under a new name) keeps the old name as an alias, `#[deprecated(note = "renamed to ...")]`, for one minor release; the next removes it. Code inside the workspace uses the new name: a use of the alias fails under `-D warnings`.
- A change of type or behaviour gets no alias.
- The CHANGELOG lists each break under `### Changed (breaking)`, or under `### Upgrade` (the first heading of a release) when an operator must act before upgrading. The migration page names the old name and the new.

### The toolchain is the stable channel

[`rust-toolchain.toml`](rust-toolchain.toml) names the stable channel, not a release: build with the newest stable (`rustup update`), as CI does. Cargo does not read the file in a dependency; adopters are held to the MSRV below, which CI's `MSRV` job checks.

- A lint a new stable release adds fails the clippy gate on the day it ships, on every branch. Fix it in a pull request of its own.
- [`.github/workflows/beta.yml`](.github/workflows/beta.yml) runs the clippy gate on the beta channel and blocks nothing; a failure there is a lint on its way.
- The gate scripts print `rustc --version` and `cargo --version` first; name the compiler when you report a failure.
- A release is built with one exact stable release, which the release workflow resolves when it runs ([`docs/project/publishing.md`](docs/project/publishing.md), The release workflow).

### MSRV bumps are breaking changes

The workspace sets `rust-version` in `[workspace.package]`; `./scripts/check-msrv.sh` reports it and builds the tree on it. Raising the MSRV takes a minor-version bump of every published crate (0.x to 0.x+1; 1.x to 1.x+1 after 1.0), because adopters pin their toolchains and a higher floor breaks their builds.

Procedure for an MSRV bump:

1. Say in the pull request which compiler feature needs the bump.
2. Update `rust-version` in `[workspace.package]`. That is the only place
   it is written: `./scripts/check-msrv.sh` and the `MSRV` job in
   [`.github/workflows/ci.yml`](.github/workflows/ci.yml) both read it from
   there, and `./scripts/check-doc-versions.sh` fails if the docs disagree.
3. Add an entry under `### Changed (breaking)` in CHANGELOG.md naming the new floor.
4. Bump the workspace `version` (in `[workspace.package]`) accordingly.

### Every break `cargo semver-checks` reports is named on the migration page

`./scripts/check-semver.sh` (CI's SemVer Checks job and the release preflight) runs the tool against the last release tag as a minor release, so every lint that needs a major release runs. Each break the report names must then be named on the release's migration page (`docs/production/migrating/<previous>-to-<next>.md`) inside backticks, by its full path or its last two segments (`SessionStore::load`), or the check fails and lists the breaks the page leaves out. There is no allowlist: a break the release does not mean is fixed in the code.

The tool does not see everything. It has no lint for a **public struct field changing type**, so `pub client_secret: String` becoming `ZeroizedString` is a breaking change that the tool reports clean, and it cannot see a change of behaviour. Those are written on the migration page and under `### Changed (breaking)` in CHANGELOG.md by hand.

### New dependency versions wait seven days

[`.cargo/config.toml`](.cargo/config.toml) sets `registry.global-min-publish-age = "7 days"`: cargo 1.100 and later resolve no crates.io version published less than seven days ago. `./scripts/check-lock-age.sh` holds every tracked `Cargo.lock` (the fuzz crate's included) to the same age, in CI's Lockfile Drift job and in the release preflight: each crates.io entry added since the last release tag must have been published at least that long ago, by the publish time the crates.io index gives, or the check fails. An entry whose publish time cannot be read fails too.

There are two exceptions, each admitted by a trailer on the commit that changes the lockfile. The first is a fix for a published advisory. Take the young version with

```bash
CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow cargo update -p <crate> --precise <version>
```

and end the message of the commit that changes the lockfile with one trailer per crate so taken:

```text
Cooldown-Exempt: RUSTSEC-2026-0001 <crate>
```

The id is a `RUSTSEC-`, `GHSA-` or `CVE-` id. The trailer admits the crate it names, at the version that commit adds, and nothing else: a dependency the update pulls in at a young version needs a trailer of its own, and an advisory named anywhere else in the message admits nothing. A squash merge keeps the admission only when the squashed message ends with the same trailers.

The second is a series yanked from the lockfile's release on: the advisory tools refuse the yanked version the lockfile holds, and the cooldown has no aged release to move forward to. Take the young version the same way and end the message with

```text
Cooldown-Exempt: yanked <crate>
```

The gate verifies this exemption on every run. It reads the crates.io index and admits the entry only when every release of its semver-compatible series, from the one the lockfile held at the last release tag up to the entry, is yanked, and there is at least one. When the lockfile held no release of the series at that tag, every release of the series below the entry counts. A move below the release the lockfile held is refused. The entry is refused by name when one release in the range is not yanked, has no yanked state, or the index cannot be read. When index.crates.io cannot be reached, the check reads cargo's index cache and says so; a crate the cache does not hold is refused.

The release's publish takes the workspace's own crates at the version it published minutes before, in the lock packaged into each crate, and changes no lockfile of the repository ([publishing](docs/project/publishing.md), The publish).

### No `#[non_exhaustive]` on first-party enums

`#[non_exhaustive]` makes every downstream `match` carry a wildcard arm, and so loses exhaustiveness checks on a closed set. A new variant is a breaking change with a version bump instead. CI's `ban_non_exhaustive` job refuses the attribute.

### No tracking keys or date stamps in code

Source comments, doc strings and test names carry no tracking keys and no date stamps. A comment says what holds and why; a test name says what it proves. The CHANGELOG is the timeline, and the ROADMAP names its entries by what they are.

### Promoting a module out of `axess-core`

A proposal to move a module out of axess-core into a crate of its own meets four conditions:

1. **axess-core does not depend on it.** If its types appear in `AuthnService` signatures or an axess-core trait, invert the dependency first.
2. **It has dependencies of its own.** A crate that pulls no dependency axess-core lacks adds nothing.
3. **It is usable alone.** A consumer of the new crate does not compile axess-core's protocol code.
4. **The facade keeps the import path.** Adopters write `axess::RateLimiter`, not `axess_core::middleware::ratelimit::RateLimiter`. The facade lifts the types an adopter needs to its root and the layers to their own modules (`axess::csrf`, `axess::request_id`, `axess::trace_context`).

## Security

**Do not** open public issues for security vulnerabilities. Report them privately per [`SECURITY.md`](SECURITY.md).

## Licensing

By contributing, you agree your contribution will be dual-licensed under [MIT](LICENSE-MIT) and [Apache-2.0](LICENSE-APACHE), matching the project licence.

## Community

Be respectful and constructive. See [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).

Review turnaround is best-effort.
