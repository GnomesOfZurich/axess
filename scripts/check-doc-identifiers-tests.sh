#!/usr/bin/env bash
# axess: crafted cases for scripts/check-doc-identifiers.sh.
#
# Each case runs a copy of the gate in a git work tree of its own, on the
# files git lists there: the fixture tree every case starts from (`fixture`
# below: one library crate whose source defines the names its pages use, a
# page of the book, a migration page and a README) and the files the case
# adds or replaces. The gate runs with `--floor 1`, since a fixture names a
# handful of identifiers, and with one entry of each shape added to its
# REMOVED_RECENTLY set, beside the names a commit put there when it removed
# them.
#
# The contract: a name in REMOVED_RECENTLY passes on a page under
# docs/production/migrating/ and fails on any other page and in a README,
# even while a compile-fail case names it in Rust; a name in REMOVED passes
# anywhere; a README naming a type the workspace lacks fails; each token
# shape fails outside the migration pages wherever the gate reads it, a
# removed macro by its bare name too (imported, or in backticks), and a
# longer name that only begins like one does not match; a doc comment of a
# library crate's production source naming a removed name fails, and the
# same line in a test file, under #[cfg(test)], above a #[cfg(test)] item or
# outside a library crate passes, while one above a production item that a
# test item follows still fails. And the forms the READMEs held when the
# gate first read them: a type a page defines with `define_id!`, a free
# function a page's block defines with its body (a method is still
# compared, and so is a declaration of that name in another block), and a
# crate's name just before "features" resolve, while a crate's name given
# as a feature fails. A member named on a type the workspace implements
# something for is judged against those impls, a foreign type's and a type a
# macro declares alike, and a foreign member passes by its `Type::member`
# entry in ALLOW. And the handoff check: a page of the book outside the
# migration pages that writes the code of a request-extension handoff
# (`extensions_mut()`, a `get`, `get_mut`, `insert` or `remove` on
# `.extensions()` or on the field `.extensions`, a chain of them across
# lines included, `Extension<`, `Extension(`) or its prose ("request
# extension", "request's extensions", in any case, wrapped across a line
# break included, though not across a paragraph break) fails, unless
# HANDOFF_ALLOW names the page with the number of such lines it holds; a
# page that holds more or fewer fails too, and a longer name that only ends
# like one (`TypedExtension<`), a README and a migration page pass. And
# the facade's root: a name a Rust block imports from the root of `axess`
# that the root does not export fails, on one line or over several, at the
# line of its `use`; a name the root re-exports, under its own name or
# another, passes, and so do a name imported through a module, one in prose
# outside a Rust block, and any import while a glob at the root leaves the
# root's names open.
#
# Usage: ./scripts/check-doc-identifiers-tests.sh

# The cases hold Markdown as data: a backtick in single quotes is meant as
# written.
# shellcheck disable=SC2016
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CHECK="${CHECK:-$SCRIPT_DIR/check-doc-identifiers.sh}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/axess-doc-identifiers.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
# shellcheck source=lib/case_harness.sh
. "$SCRIPT_DIR/lib/case_harness.sh"

passed=0
failed=0

OK="all resolve"

# Arguments a few cases add to the run, beside REMOVED: an entry of
# HANDOFF_ALLOW for the cases that prove the allowance.
EXTRA=()

# One entry of each shape the gate reads: a bare name, an owner member, a
# lowercase module path, a member called with arguments, a macro, a
# lowercase name, and a crate in both of its spellings.
REMOVED=(
  --removed KeyExtractor
  --removed Source::Unknown
  --removed client_ip::
  --removed KeyEnforcement::of
  --removed 'require_authn!'
  --removed allow_shared_bucket
  --removed axess-macros
  --removed axess_macros
)

LIB='//! A crate for the cases of the documentation gate.

/// A widget the pages name.
pub struct GateWidget;

impl GateWidget {
    /// Opens the widget.
    pub fn open(&self) {}
}'

# fixture DIR: write the tree every case starts from.
fixture() {
  local dir="$1"
  mkdir -p "$dir/axess-fixture/src" "$dir/docs/production/migrating"
  printf '%s\n' '[package]' 'name = "axess-fixture"' 'version = "0.1.0"' '' \
    '[features]' 'fast = []' > "$dir/axess-fixture/Cargo.toml"
  printf '%s\n' "$LIB" > "$dir/axess-fixture/src/lib.rs"
  printf '%s\n' '# Guide' '' 'Build a `GateWidget` and call `GateWidget::open()`.' \
    > "$dir/docs/guide.md"
  printf '%s\n' '# Upgrade' '' 'Nothing to change.' > "$dir/docs/production/migrating/upgrade.md"
  printf '%s\n' '# Fixture' '' '`GateWidget` is the type.' > "$dir/README.md"
}

# case_ NAME EXPECTED_EXIT FRAGMENT [UNWANTED] -- [FILE CONTENT...]
case_() {
  local name="$1" want="$2" fragment="$3" unwanted=""
  shift 3
  if [ "$1" != "--" ]; then unwanted="$1"; shift; fi
  shift
  local dir="$WORK/case-$passed-$failed"
  mkdir -p "$dir/scripts/lib"
  cp "$CHECK" "$dir/scripts/check-doc-identifiers.sh"
  cp "$SCRIPT_DIR"/lib/*.py "$dir/scripts/lib/"
  fixture "$dir"
  while [ $# -gt 0 ]; do
    mkdir -p "$(dirname "$dir/$1")"
    printf '%s\n' "$2" > "$dir/$1"
    shift 2
  done
  git -C "$dir" -c init.defaultBranch=main init -q
  local out status
  out="$("$dir/scripts/check-doc-identifiers.sh" --floor 1 "${REMOVED[@]}" ${EXTRA[@]+"${EXTRA[@]}"} \
    2>"$WORK/stderr")"
  status=$?
  rm -rf "$dir"
  judge "$name" "$want" "$fragment" "$status" "$out" "$unwanted"
}

# A compile-fail case that names the removed type, so the workspace's Rust
# still holds the name.
UI=(axess-fixture/tests/ui/key_extractor.rs 'use axess_fixture::KeyExtractor;
fn main() {}')

case_ "the fixture tree passes" 0 "$OK" --

# The set: answered on a migration page only.
case_ "a removed name passes on a migration page" 0 "$OK" -- \
  docs/production/migrating/upgrade.md '# Upgrade

`KeyExtractor` is gone: pick a constructor.' "${UI[@]}"
case_ "a removed name fails on another page while a compile-fail case names it" 1 \
  "KeyExtractor at docs/guide.md:1" -- \
  docs/guide.md 'Configure `KeyExtractor` first.' "${UI[@]}"
case_ "a removed name fails in the top README while a compile-fail case names it" 1 \
  "KeyExtractor at README.md:3" -- \
  README.md '# Fixture

`KeyExtractor` keys the limiter.' "${UI[@]}"
case_ "a removed name fails in a crate's README" 1 "KeyExtractor at axess-fixture/README.md:1" -- \
  axess-fixture/README.md 'The `KeyExtractor` keys the limiter.'
case_ "a removed name fails in SECURITY.md" 1 "KeyExtractor at SECURITY.md:1" -- \
  SECURITY.md 'Key the limiter with `KeyExtractor`.'
case_ "the changelog is not read" 0 "$OK" -- \
  CHANGELOG.md '- `KeyExtractor` is gone.'
case_ "a name REMOVED holds passes on any page" 0 "$OK" -- \
  docs/guide.md 'The `AuthnMetrics` trait is gone; build a `GateWidget`.'
case_ "a README naming a type the workspace lacks fails" 1 "MockBackend" -- \
  README.md '`MockBackend` runs the flow without a database.'

# The names the set holds of its own, with none added for the run.
case_ "a removed function of the resource-id gate fails on a page" 1 \
  "interpolate_path_params at docs/guide.md:1" -- \
  docs/guide.md 'Fill the template with `interpolate_path_params`.'
case_ "the resource-id gate's removed separator set fails in a doc comment" 1 \
  "SINGLE_VALUE_SEPARATORS at axess-fixture/src/lib.rs:3" -- \
  axess-fixture/src/lib.rs '//! A crate for the cases of the documentation gate.

/// A widget the pages name; it ignores `SINGLE_VALUE_SEPARATORS`.
pub struct GateWidget;

impl GateWidget {
    /// Opens the widget.
    pub fn open(&self) {}
}'
case_ "the removed client-assertion refusal variant fails on a page" 1 \
  "ClientAssertionError::RsaNotChosen at docs/guide.md:1" -- \
  docs/guide.md 'Match `ClientAssertionError::RsaNotChosen` when RSA was not chosen.' \
  axess-fixture/src/assertion.rs 'pub enum ClientAssertionError { Signing }'
case_ "the removed client-assertion feature fails on a page" 1 \
  "client-assertion-rsa at docs/guide.md:1" -- \
  docs/guide.md 'Enable the client-assertion-rsa feature to sign with RSA.'
case_ "the removed client-assertion feature fails in a doc comment" 1 \
  "client-assertion-rsa at axess-fixture/src/lib.rs:3" -- \
  axess-fixture/src/lib.rs '//! A crate for the cases of the documentation gate.

/// A widget the pages name; RSA keys need `client-assertion-rsa`.
pub struct GateWidget;

impl GateWidget {
    /// Opens the widget.
    pub fn open(&self) {}
}'
case_ "the removed alias of the replay store's constructor fails on a page" 1 \
  "ValkeyJtiReplayStore::checked at docs/guide.md:1" -- \
  docs/guide.md 'Build the store with `ValkeyJtiReplayStore::checked`.'
case_ "the removed alias of the Argon2 opt-out passes on a migration page" 0 "$OK" -- \
  docs/production/migrating/upgrade.md '# Upgrade

Call the plural of `without_previous_argon2_cost`.'
case_ "the removed single earlier Argon2 cost called with an argument fails in a Rust block" 1 \
  "with_previous_argon2_cost at docs/guide.md:4" -- \
  docs/guide.md '# Guide

```rust,ignore
let builder = builder.with_previous_argon2_cost(old);
```'
case_ "the removed single earlier Argon2 cost fails in a doc comment" 1 \
  "with_previous_argon2_cost at axess-fixture/src/lib.rs:3" -- \
  axess-fixture/src/lib.rs '//! A crate for the cases of the documentation gate.

/// A widget the pages name; see `AuthnServiceBuilder::with_previous_argon2_cost`.
pub struct GateWidget;

impl GateWidget {
    /// Opens the widget.
    pub fn open(&self) {}
}'
case_ "the list of earlier Argon2 costs does not match the removed single one" 0 "$OK" \
  " at docs/guide.md" -- \
  docs/guide.md 'Keep the old hashes verifiable with `with_previous_argon2_costs`.'
case_ "the removed hash-run recorder fails on a page" 1 "take_runs at docs/guide.md:1" -- \
  docs/guide.md 'Read the runs with `recording::take_runs`.'
case_ "the removed DPoP signing constant fails on a page by its bare name" 1 \
  "DPOP_SIGNING_ALG at docs/guide.md:1" -- \
  docs/guide.md 'A proof is signed with the `DPOP_SIGNING_ALG` constant.'
case_ "the DPoP signing set does not match the removed single constant" 0 "$OK" \
  " at docs/guide.md" -- \
  docs/guide.md 'A proof is signed with one of `DPOP_SIGNING_ALGS`.'
# The services of the edge's and the CSRF step's layers, which the
# workspace still declares, crate-private.
SERVICES=(axess-fixture/src/services.rs 'pub(crate) struct CsrfService;
pub(crate) struct RequestIdService;
pub(crate) struct TraceContextMiddleware;')
case_ "the CSRF step's service, no longer public, fails on a page" 1 \
  "CsrfService at docs/guide.md:1" -- \
  docs/guide.md 'The refusal is logged in `CsrfService`'"'"'s `call`.' "${SERVICES[@]}"
case_ "the request id service, no longer public, fails on a page" 1 \
  "RequestIdService at docs/guide.md:1" -- \
  docs/guide.md 'Wrap the router in `RequestIdService`.' "${SERVICES[@]}"
case_ "the trace context service, no longer public, fails on a page" 1 \
  "TraceContextMiddleware at docs/guide.md:1" -- \
  docs/guide.md 'Wrap the router in `TraceContextMiddleware`.' "${SERVICES[@]}"

# Owner members.
case_ "a removed variant of the live type fails" 1 "Source::Unknown at docs/guide.md:1" -- \
  docs/guide.md 'Match `Source::Unknown` for a request with no address.'
case_ "the same variant through a module path fails" 1 "Source::Unknown at docs/guide.md:1" -- \
  docs/guide.md 'Match `client_address::Source::Unknown`.'
case_ "the stored type's variant of the same name passes" 0 "$OK" -- \
  docs/guide.md 'A row written without a request says `IpSource::Unknown`.' \
  axess-fixture/src/lib.rs "$LIB
/// Where a stored address came from.
pub enum IpSource {
    /// Not known.
    Unknown,
}"

# Tokens in backticks and in Rust blocks.
case_ "a module path in backticks fails" 1 "client_ip:: at docs/guide.md:1" -- \
  docs/guide.md 'Install `client_ip::layer` outside the session.'
case_ "a crate path through the module in backticks fails" 1 "client_ip:: at docs/guide.md:1" -- \
  docs/guide.md '`axess::client_ip::TrustedProxies` lists the proxies.'
case_ "a module path in a Rust block fails" 1 "client_ip:: at docs/guide.md:4" -- \
  docs/guide.md 'The address:

```rust
let app = app.layer(client_ip::layer(proxies));
```'
case_ "a crate path through the module in a Rust block fails" 1 "client_ip:: at docs/guide.md:2" -- \
  docs/guide.md '```rust
use axess::client_ip::TrustedProxies;
```'
case_ "a member called with its argument fails" 1 "KeyEnforcement::of at docs/guide.md:1" -- \
  docs/guide.md 'Call `KeyEnforcement::of(&parts)` in the handler.'
case_ "a removed macro in a Rust block fails" 1 "require_authn! at docs/guide.md:4" -- \
  docs/guide.md 'Gate the route:

```rust
let routes = routes.layer(require_authn!());
```'
case_ "a removed macro imported by its bare name fails" 1 "require_authn! at docs/guide.md:2" -- \
  docs/guide.md '```rust
use axess::require_authn;
```'
case_ "a removed macro in a braced import fails" 1 "require_authn! at docs/guide.md:2" -- \
  docs/guide.md '```rust
use axess::{require_authn, require_authz};
```'
case_ "a removed macro named bare in backticks fails" 1 "require_authn! at docs/guide.md:1" -- \
  docs/guide.md 'Use `require_authn` on the route.'
case_ "a removed method called in a Rust block fails" 1 "allow_shared_bucket at docs/guide.md:2" -- \
  docs/guide.md '```rust
let config = config.allow_shared_bucket();
```'

# The crate, anywhere on a line.
case_ "a crate in a table cell fails" 1 "axess-macros at docs/guide.md:3" -- \
  docs/guide.md '| crate | holds |
|---|---|
| axess-macros | the macros |'
case_ "a crate in a shell loop fails" 1 "axess-macros at docs/guide.md:2" -- \
  docs/guide.md '```sh
for c in axess-core axess-macros axess; do cargo package -p "$c"; done
```'
case_ "a crate in prose fails" 1 "axess-macros at docs/guide.md:1" -- \
  docs/guide.md 'The macros live in axess-macros, beside the core.'
case_ "the crate's path name in a Rust block fails" 1 "axess_macros at docs/guide.md:2" -- \
  docs/guide.md '```rust
use axess_macros::require_authz;
```'
case_ "a longer name that begins like a removed one does not match" 0 "$OK" " at docs/guide.md" -- \
  docs/guide.md 'Pass `client_ip_fn` to a `GateWidget`, or `require_authn_layer`; axess-macros-like crates are their own.'

# Doc comments of the library crates' production sources.
case_ "a doc comment naming a removed name fails" 1 "KeyExtractor at axess-fixture/src/lib.rs:3" -- \
  axess-fixture/src/lib.rs '//! A crate for the cases of the documentation gate.

/// A widget the pages name; it replaces [`KeyExtractor`].
pub struct GateWidget;

impl GateWidget {
    /// Opens the widget.
    pub fn open(&self) {}
}'
case_ "a doc comment naming a removed macro bare fails" 1 "require_authn! at axess-fixture/src/lib.rs:3" -- \
  axess-fixture/src/lib.rs '//! A crate for the cases of the documentation gate.

/// A widget the pages name; gate it with [`require_authn`](crate::require_authn).
pub struct GateWidget;

impl GateWidget {
    /// Opens the widget.
    pub fn open(&self) {}
}'
case_ "an inner doc comment naming the crate fails" 1 "axess-macros at axess-fixture/src/lib.rs:1" -- \
  axess-fixture/src/lib.rs '//! Folded in from axess-macros.

/// A widget the pages name.
pub struct GateWidget;

impl GateWidget {
    /// Opens the widget.
    pub fn open(&self) {}
}'
case_ "the same line in a test file passes" 0 "$OK" -- \
  axess-fixture/src/widget/tests.rs '/// Replaces [`KeyExtractor`].
fn f() {}' \
  axess-fixture/tests/limits.rs '/// Replaces [`KeyExtractor`].
fn f() {}'
case_ "the same line under cfg(test) passes" 0 "$OK" -- \
  axess-fixture/src/lib.rs "$LIB

#[cfg(test)]
mod tests {
    /// Replaces [\`KeyExtractor\`].
    fn f() {}
}"
case_ "a doc comment above a cfg(test) item is the item's own" 0 "$OK" -- \
  axess-fixture/src/lib.rs "$LIB

/// Tests of what replaces [\`KeyExtractor\`].
#[cfg(test)]
mod tests;

/// A helper the tests share, in place of [\`KeyExtractor\`].

#[inline]
#[cfg(test)]
fn helper() {}"
case_ "a doc comment above a production item before a cfg(test) item fails" 1 \
  "KeyExtractor at axess-fixture/src/lib.rs:11" -- \
  axess-fixture/src/lib.rs "$LIB

/// Replaces [\`KeyExtractor\`].
pub fn before() {}
#[cfg(test)]
mod tests;"
case_ "a doc comment outside a library crate is not read" 0 "$OK" -- \
  examples/demo/Cargo.toml '[package]
name = "demo"' \
  examples/demo/src/main.rs '/// Replaces KeyExtractor.
fn main() {}'
case_ "a plain comment is not a doc comment" 0 "$OK" -- \
  axess-fixture/src/lib.rs "$LIB
// KeyExtractor once keyed the limiter.
//// KeyExtractor, again."

# What the READMEs held when the gate first read them.
case_ "a type a page defines with define_id! resolves" 0 "$OK" -- \
  docs/guide.md '```rust
define_id!(pub InvoiceId);
let invoice = InvoiceId::new();
```'
case_ "a function a page's block defines with its body is the page's own" 0 "$OK" -- \
  docs/guide.md '```rust
fn open(widget: &GateWidget) {
    widget.open();
}
```'
case_ "a member of the type another derefs to is a member of both" 0 "$OK" -- \
  axess-fixture/src/lib.rs "$LIB
pub struct Reader;
impl Reader {
    pub fn peek(&self) {}
}
pub struct Writer(Reader);
impl std::ops::Deref for Writer {
    type Target = Reader;
    fn deref(&self) -> &Reader { &self.0 }
}" \
  docs/guide.md 'Read it with `Writer::peek`.'
case_ "a function a block in a list item defines with its body is the page's own" 0 "$OK" -- \
  docs/guide.md '- Before:

  ```rust
  fn open(widget: &GateWidget) {
      widget.open();
  }
  ```'
case_ "a function another block defines with its body does not exempt a declaration" 1 \
  "open(widget), declared as (self)" -- \
  docs/guide.md '```rust
fn open(widget: &GateWidget) {
    widget.open();
}
```

The signature:

```rust
fn open(widget: &GateWidget);
```'
case_ "a method a page's block defines with its body is still compared" 1 \
  "open(self, widget), declared as (self)" -- \
  docs/guide.md '```rust
fn open(&self, widget: &GateWidget) {
    widget.open();
}
```'
case_ "a crate's name before features is not read as a feature" 0 "$OK" -- \
  docs/guide.md 'Turn on the `fast` feature among the `axess-fixture` features.'
case_ "a crate's name given as a feature fails" 1 "axess-fixture" -- \
  docs/guide.md 'Turn on the `axess-fixture` feature.'
case_ "a crate's name after the word features fails" 1 "axess-fixture" -- \
  docs/guide.md 'Turn on the features `axess-fixture` and `fast`.'

# A workspace trait implemented for a foreign type makes the type's members
# the trait's: a member of the workspace named on it fails unless the trait
# gives it, and the foreign type's own member a page names passes only by
# its ALLOW entry. A type a macro declares is judged by its impls alike.
GATES="$LIB
/// Gates on a router.
pub trait RouterGates {
    /// Attach a gate.
    fn gate(self) -> Self;
}

impl RouterGates for Router {
    fn gate(self) -> Self {
        self
    }
}

macro_rules! widget_id {
    (\$name:ident) => {
        /// An id.
        pub struct \$name;
    };
}
widget_id!(WidgetId);

impl GateWidget {
    /// Layers the widget.
    pub fn layer(&self) {}

    /// Layers one route of the widget.
    pub fn route_layer(&self) {}
}

impl WidgetId {
    /// The system widget.
    pub fn system() -> Self {
        WidgetId
    }
}"
case_ "a workspace trait's member and an allowed foreign member pass on a foreign type" 0 "$OK" -- \
  docs/guide.md 'Wrap the routes with `Router::layer`, then call `Router::gate`.' \
  axess-fixture/src/lib.rs "$GATES"
case_ "a workspace member a foreign type's workspace traits lack fails" 1 "Router::open" -- \
  docs/guide.md 'Then call `Router::open()`.' \
  axess-fixture/src/lib.rs "$GATES"
case_ "a foreign type's own member the gate does not allow fails" 1 "Router::route_layer" -- \
  docs/guide.md 'Then call `Router::route_layer`.' \
  axess-fixture/src/lib.rs "$GATES"
case_ "a member a type a macro declares lacks fails" 1 "WidgetId::open" -- \
  docs/guide.md 'Build `WidgetId::system()`, then call `WidgetId::open()`.' \
  axess-fixture/src/lib.rs "$GATES"
case_ "a member a workspace type lacks still fails" 1 "GateWidget::close" -- \
  docs/guide.md 'Then call `GateWidget::close()`.' \
  axess-fixture/src/lib.rs "$GATES"

# The handoff check: the code of a request-extension handoff, and its prose,
# on a page of the book.
case_ "a page that inserts into the extensions fails" 1 "handoff at docs/guide.md:2" -- \
  docs/guide.md '```rust,ignore
req.extensions_mut().insert(GateWidget);
```'
case_ "a page that reads the extensions fails" 1 "handoff at docs/guide.md:1" -- \
  docs/guide.md 'Read it with `req.extensions().get::<GateWidget>()`.'
case_ "a page that reads the extensions of the head's fields fails" 1 "handoff at docs/guide.md:2" -- \
  docs/guide.md '```rust,ignore
let widget = parts.extensions.get::<GateWidget>();
```'
case_ "a page that inserts into the extensions of the head's fields fails" 1 \
  "handoff at docs/guide.md:2" -- \
  docs/guide.md '```rust,ignore
parts.extensions.insert(GateWidget);
```'
case_ "a page that takes axum's extension extractor fails" 1 "handoff at docs/guide.md:1" -- \
  docs/guide.md 'Take `Extension<GateWidget>` in the handler.'
case_ "a page that destructures axum's extension extractor fails" 1 "handoff at docs/guide.md:2" -- \
  docs/guide.md '```rust,ignore
async fn handler(Extension(widget): axum::Extension<GateWidget>) {}
```'
case_ "a page that says to leave a value in a request extension fails" 1 \
  "handoff at docs/guide.md:1" -- \
  docs/guide.md 'The gate leaves the `GateWidget` in a request extension.'
case_ "the prose of a handoff fails in any case" 1 "handoff at docs/guide.md:1" -- \
  docs/guide.md 'A layer puts the `GateWidget` into the Request'"'"'s Extensions.'
case_ "a page that wraps the prose of a handoff across a line break fails" 1 \
  "handoff at docs/guide.md:1" -- \
  docs/guide.md 'The gate leaves the `GateWidget` in a request
extension, for the handler to read.'
case_ "a page that wraps the possessive prose of a handoff fails" 1 \
  "handoff at docs/guide.md:1" -- \
  docs/guide.md '- A layer puts the `GateWidget` into the request'"'"'s
  extensions, for the handler to read.'
case_ "a paragraph break between the words of the prose passes" 0 "$OK" -- \
  docs/guide.md 'The `GateWidget` answers the request

extension by extension, as the list below says.'
case_ "a page that reads the extensions of the head's field mutably fails" 1 \
  "handoff at docs/guide.md:2" -- \
  docs/guide.md '```rust,ignore
let widget = parts.extensions.get_mut::<GateWidget>();
```'
case_ "a page that removes from the extensions of the head's field fails" 1 \
  "handoff at docs/guide.md:2" -- \
  docs/guide.md '```rust,ignore
let widget = parts.extensions.remove::<GateWidget>();
```'
case_ "a page that chains a read of the extensions across lines fails" 1 \
  "handoff at docs/guide.md:3" -- \
  docs/guide.md '```rust,ignore
let widget = req
    .extensions()
    .get::<GateWidget>();
```'
case_ "a longer name that only ends like the extractor passes" 0 "$OK" -- \
  docs/guide.md '```rust,ignore
struct TypedExtension<T>(T);
let widget: TypedExtension<GateWidget> = TypedExtension(GateWidget);
```'
case_ "a migration page that names the handoff passes" 0 "$OK" -- \
  docs/production/migrating/upgrade.md '# Upgrade

Replace `Extension<GateWidget>` with the extractor.'
case_ "a README is not read for the handoff" 0 "$OK" -- \
  README.md '# Fixture

`GateWidget` is not a request extension.'
EXTRA=(--handoff-allow docs/guide.md=2)
case_ "a page HANDOFF_ALLOW names with its count of lines passes" 0 "$OK" -- \
  docs/guide.md '```rust,ignore
// The layer'"'"'s own handle, in the request extensions.
req.extensions_mut().insert(GateWidget);
```'
case_ "a page with more handoff lines than HANDOFF_ALLOW names fails" 1 \
  "HANDOFF_ALLOW holds 2 line(s) for docs/guide.md, which has 3" -- \
  docs/guide.md '```rust,ignore
// The layer'"'"'s own handle, in the request extensions.
req.extensions_mut().insert(GateWidget);
let widget = req.extensions().get::<GateWidget>();
```'
case_ "a page with fewer handoff lines than HANDOFF_ALLOW names fails" 1 \
  "HANDOFF_ALLOW holds 2 line(s) for docs/guide.md, which has 1" -- \
  docs/guide.md '```rust,ignore
req.extensions_mut().insert(GateWidget);
```'
EXTRA=()

# The facade's root: a name a Rust block imports from the root of `axess`
# must be one that root exports, not only a name the workspace defines.
FACADE_MANIFEST=(axess/Cargo.toml '[package]
name = "axess"
version = "0.1.0"')
case_ "a type imported from the facade's root, which exports it only from a module, fails" 1 \
  "axess::GateWidget" -- \
  docs/guide.md '```rust,ignore
use axess::{App, GateWidget};
```' "${FACADE_MANIFEST[@]}" axess/src/lib.rs 'pub struct App;
pub mod widgets {
    pub use axess_fixture::GateWidget;
}'
case_ "a type imported alone from the facade's root, which does not export it, fails" 1 \
  "axess::GateWidget" -- \
  docs/guide.md '```rust,no_run
use axess::GateWidget;
```' "${FACADE_MANIFEST[@]}" axess/src/lib.rs 'pub mod widgets {
    pub use axess_fixture::GateWidget;
}'
case_ "a root import over several lines names the line of its use" 1 \
  "docs/guide.md:3" -- \
  docs/guide.md '```rust,ignore
// The imports.
use axess::{
    widgets::GateWidget,
    GateWidget,
};
```' "${FACADE_MANIFEST[@]}" axess/src/lib.rs 'pub mod widgets {
    pub use axess_fixture::GateWidget;
}'
case_ "a type the facade's root re-exports passes" 0 "$OK" -- \
  docs/guide.md '```rust,ignore
use axess::{GateWidget, widgets};
```' "${FACADE_MANIFEST[@]}" axess/src/lib.rs '#[cfg(feature = "fast")]
pub use axess_fixture::{
    GateWidget,
};
pub mod widgets {}'
case_ "a type imported through a module of the facade passes" 0 "$OK" -- \
  docs/guide.md '```rust,ignore
use axess::widgets::GateWidget;
use axess::{widgets::{self, GateWidget}};
```' "${FACADE_MANIFEST[@]}" axess/src/lib.rs 'pub mod widgets {
    pub use axess_fixture::GateWidget;
}'
case_ "a name the facade's root re-exports under another name passes" 0 "$OK" -- \
  docs/guide.md '```rust,ignore
use axess::OpenWidget;
```' "${FACADE_MANIFEST[@]}" axess/src/lib.rs 'pub use axess_fixture::GateWidget as OpenWidget;'
case_ "a glob re-export at the facade's root leaves its imports unjudged" 0 "$OK" -- \
  docs/guide.md '```rust,ignore
use axess::GateWidget;
```' "${FACADE_MANIFEST[@]}" axess/src/lib.rs 'pub use axess_fixture::*;'
case_ "a root import in prose outside a Rust block is not judged" 0 "$OK" -- \
  docs/guide.md 'Write `use axess::GateWidget;` once the root exports it.' \
  "${FACADE_MANIFEST[@]}" axess/src/lib.rs 'pub mod widgets {}'

echo "check-doc-identifiers tests: $passed passed, $failed failed"
[ "$failed" -eq 0 ]
