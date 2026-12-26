#!/usr/bin/env bash
# axess: crafted cases for scripts/check-uncompiled-examples.sh.
#
# Each case writes files under a temporary root, runs the check against it
# with `--root`, and asserts the exit status and a fragment of the output.
#
# Usage: ./scripts/check-uncompiled-examples-tests.sh

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CHECK="$SCRIPT_DIR/check-uncompiled-examples.sh"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/axess-uncompiled.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

passed=0
failed=0

# case NAME EXPECTED_EXIT FRAGMENT -- FILE CONTENT [FILE CONTENT...]
case_() {
  local name="$1" want="$2" fragment="$3"
  shift 4
  local root="$WORK/$((passed + failed))"
  mkdir -p "$root"
  while [ $# -gt 0 ]; do
    mkdir -p "$root/$(dirname "$1")"
    printf '%s\n' "$2" > "$root/$1"
    shift 2
  done
  local out status
  out="$("$CHECK" --root "$root" 2>&1)"
  status=$?
  if [ "$status" -eq "$want" ] && grep -qF -- "$fragment" <<<"$out"; then
    passed=$((passed + 1))
  else
    failed=$((failed + 1))
    echo "FAIL: $name: wanted exit $want with '$fragment', got exit $status:" >&2
    printf '%s\n' "$out" | sed 's/^/    /' >&2
  fi
}

BOOK=checks/book/src/lib.rs
TAKES='#[doc = include_str!("../../../docs/a/b.md")]
mod b {}'
PAGE=docs/a/b.md
LIST=scripts/uncompiled-examples-baseline.txt
RUNS='```rust
let a = 1;
```'
BARE='```rust,ignore
let a = 1;
```'
WHY='<!-- not compiled: a sketch of the reader'"'"'s own handler -->
```rust,ignore
let a = 1;
```'

case_ "a block that compiles passes" 0 "ok: 1 Rust block(s) in 2 file(s); 0 not compiled" -- $BOOK "$TAKES" $PAGE "$RUNS"
case_ "a block with a reason passes and is counted" 0 "1 not compiled for a reason they give, 0 without one" -- $BOOK "$TAKES" $PAGE "$WHY"
case_ "a block without a reason is refused by line" 1 "docs/a/b.md: 1 Rust block(s) marked ignore without a reason (allowed 0), at line(s) 1" -- $BOOK "$TAKES" $PAGE "$BARE"
case_ "a reason with no word in it is refused" 1 "at line(s) 2" -- $BOOK "$TAKES" $PAGE "<!-- not compiled: ... -->
$BARE"
case_ "a reason a line above is not the block's" 1 "at line(s) 3" -- $BOOK "$TAKES" $PAGE "<!-- not compiled: a sketch -->

$BARE"
case_ "a reason holds for one block" 1 "at line(s) 5" -- $BOOK "$TAKES" $PAGE "$WHY
$BARE"
case_ "an ignore for one target is an ignore" 1 "at line(s) 1" -- $BOOK "$TAKES" $PAGE '```ignore-windows
let a = 1;
```'
case_ "a block in a quote is read" 1 "at line(s) 1" -- $BOOK "$TAKES" $PAGE '> ```rust,ignore
> let a = 1;
> ```'
case_ "a block of another language passes" 0 "ok: 1 Rust block(s)" -- $BOOK "$TAKES" $PAGE "$RUNS
"'```cedar,ignore
permit(principal, action, resource);
```'
case_ "a block that includes an example passes" 0 "0 without one" -- $BOOK "$TAKES" $PAGE '```rust,ignore
{{#include ../../examples/minimal/src/main.rs:state}}
```'
case_ "an include with code beside it is refused" 1 "at line(s) 1" -- $BOOK "$TAKES" $PAGE '```rust,ignore
{{#include ../../examples/minimal/src/main.rs:state}}
let a = 1;
```'
case_ "a fence shown inside a longer one is not a block" 0 "ok: 1 Rust block(s)" -- $BOOK "$TAKES" $PAGE "$RUNS
"'````text
```rust,ignore
let a = 1;
```
````'

# The doc comments, whose fence needs no language to be Rust.
case_ "a bare ignore in a doc comment is refused" 1 "a/src/x.rs: 1 Rust block(s) marked ignore without a reason (allowed 0), at line(s) 2" -- a/src/x.rs '/// Does it.
/// ```ignore
/// a();
/// ```
fn a() {}'
case_ "a reason in a doc comment passes" 0 "1 not compiled for a reason" -- a/src/x.rs '//! <!-- not compiled: needs a running agent and its socket -->
//! ```rust,ignore
//! a();
//! ```'
case_ "a fence without a language is a Rust block" 0 "ok: 1 Rust block(s)" -- a/src/x.rs '/// ```
/// let a = 1;
/// ```
fn a() {}'
case_ "a plain comment is not read" 1 "no Rust block read" -- a/src/x.rs '// ```rust,ignore
// a();
// ```'

case_ "a documentation file beside the code is read" 1 "a/src/x.md: 1 Rust block(s)" -- a/src/x.md "$BARE"
case_ "an unconditional ignore in an attribute is refused" 1 "at line(s) 1" -- a/src/x.rs '#[doc = "```ignore"]
/// a();
#[doc = "```"]
fn a() {}'
case_ "an ignore for the builds without a feature passes" 0 "0 without one" -- $BOOK "$TAKES" $PAGE "$RUNS" a/src/x.rs '#[cfg_attr(feature = "x", doc = "```")]
#[cfg_attr(not(feature = "x"), doc = "```ignore")]
/// a();
/// ```
fn a() {}'

COND='#[cfg_attr(feature = "x", doc = "```")]
#[cfg_attr(not(feature = "x"), doc = "```ignore")]
/// a();
/// ```'
case_ "a block after one with conditional fences is read" 1 "at line(s) 6" -- a/src/x.rs "$COND
/// Then:
/// \`\`\`ignore
/// b();
/// \`\`\`
fn a() {}"
case_ "a conditional fence over several lines is read" 0 "ok: 1 Rust block(s) in 1 file(s); 0 not compiled" -- a/src/x.rs '#[cfg_attr(all(feature = "x", feature = "y"), doc = "```")]
#[cfg_attr(
    not(all(feature = "x", feature = "y")),
    doc = "```ignore"
)]
/// a();
/// ```
fn a() {}'
case_ "an ignore with nothing compiled beside it is refused" 1 "at line(s) 1" -- a/src/x.rs '#[cfg_attr(feature = "x", doc = "```ignore")]
/// a();
/// ```
fn a() {}'
case_ "a word rustdoc does not know hides nothing" 1 "at line(s) 1, 4" -- $BOOK "$TAKES" $PAGE '```rust,ignore,noplayground
a();
```
```rust,editable,ignore
a();
```'
case_ "a block marked rs is refused" 1 "at line(s) 1" -- $BOOK "$TAKES" $PAGE '```rs
a();
```'
case_ "a block comment of documentation is read" 1 "at line(s) 2" -- a/src/x.rs '/** Does it.
 * ```ignore
 * a();
 * ```
 */
fn a() {}'

# The baseline goes down only.
case_ "a counted block passes" 0 "1 without one, which the baseline counts" -- $BOOK "$TAKES" $PAGE "$BARE" $LIST '# why
docs/a/b.md 1'
case_ "one more than counted is refused" 1 "(allowed 1), at line(s) 1, 4" -- $BOOK "$TAKES" $PAGE "$BARE
$BARE" $LIST 'docs/a/b.md 1'
case_ "one fewer than counted is refused" 1 "counts 2: lower it" -- $BOOK "$TAKES" $PAGE "$BARE" $LIST 'docs/a/b.md 2'
case_ "a file with none left is removed" 1 "lower it (remove the line)" -- $BOOK "$TAKES" $PAGE "$RUNS" $LIST 'docs/a/b.md 1'
case_ "a file that is gone is refused" 1 "names docs/a/c.md, which is not read" -- $BOOK "$TAKES" $PAGE "$RUNS" $LIST 'docs/a/c.md 1'
case_ "a line that is no count is refused" 1 "$LIST:1: not" -- $BOOK "$TAKES" $PAGE "$RUNS" $LIST 'docs/a/b.md none'

# A chapter nothing takes is a chapter nothing compiles.
case_ "a chapter the crate does not include is refused" 1 "docs/a/c.md: has a Rust block and is not included" -- $BOOK "$TAKES" $PAGE "$RUNS" docs/a/c.md "$RUNS"
case_ "a chapter without Rust need not be included" 0 "ok: 1 Rust block(s)" -- $BOOK "$TAKES" $PAGE "$RUNS" docs/a/c.md '```sh
ls
```'
case_ "a migration page is not read" 0 "ok: 1 Rust block(s)" -- $BOOK "$TAKES" $PAGE "$RUNS" docs/production/migrating/x.md "$BARE"
case_ "a root with no block is refused" 1 "no Rust block read" -- a/README.md hello

echo "check-uncompiled-examples tests: $passed passed, $failed failed"
[ "$failed" -eq 0 ]
