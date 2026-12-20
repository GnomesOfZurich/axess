"""Where a page or a doc comment still teaches a name a release removed.

Read by scripts/check-doc-identifiers.sh for its REMOVED_IN_0_21 set, whose
entries the CamelCase patterns of that gate cannot all see: a lowercase
module path (`client_ip::`), a member called with its arguments
(`KeyEnforcement::of(&parts)`), a macro (`require_authn!`), a lowercase name
(`allow_shared_bucket`) and a crate (`axess-macros`). So every entry is
matched as a token, by `occurs`:

- it starts where the character before it is not a name character (a
  letter, a digit, `_` or `-`) and is not a lone `:`; a `::` before it ends
  a leading path, which is skipped, so `client_ip::` is found in
  `axess::client_ip::TrustedProxies` and `Source::Unknown` in
  `client_address::Source::Unknown`, but not in `IpSource::Unknown`;
- it ends where the character after it is not a name character, unless the
  entry itself ends in `::`, after which anything may follow; so
  `client_ip_fn` is not `client_ip::`, `axess-macros-like` is not
  `axess-macros`, and `KeyEnforcement::of` is found in
  `KeyEnforcement::of(&parts)`;
- a macro (an entry ending in `!`) is looked for by its bare name, since a
  page imports it (`use axess::{require_authn, ..}`) and a doc comment links
  it (`crate::require_authn`) without the `!`; so `require_authn!` is found
  in `require_authn!()`, `use axess::require_authn;` and `require_authn`,
  but not in `require_authn_layer`.

Where an entry is looked for (`taught_on_page`, `taught_in_doc_comments`):

- on a page, a crate (an entry that holds a `-`, and the `_` form of such an
  entry when the set holds that too) is looked for on every line, since
  pages name crates in prose, tables, diagrams and shell loops; every other
  entry is looked for inside backticks and on the lines of a fenced Rust
  block;
- in a doc comment (`///`, `//!`) of a library crate's production source
  (`library_sources`), every entry is looked for anywhere in its text, and
  a comment inside a `#[cfg(test)]` item, or a doc comment above one, is
  the tests' own (scripts/lib/rust_source.py).

Run with `python3 -I`; the caller puts this directory on sys.path.
"""

import re

from rust_source import production_comments, test_file

NAME_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
)
TICKED = re.compile(r"`([^`]+)`")


def token(entry):
    """The text `occurs` looks for: a macro's bare name, any other entry as
    it is written."""
    return entry[:-1] if entry.endswith("!") else entry


def occurs(entry, text):
    """Whether `entry` stands in `text` as a token (see the module's text)."""
    entry = token(entry)
    start = 0
    while True:
        at = text.find(entry, start)
        if at < 0:
            return False
        start = at + 1
        before = text[at - 1] if at else ""
        if before and before in NAME_CHARS:
            continue
        if before == ":" and text[at - 2 : at - 1] != ":":
            continue
        after = text[at + len(entry) : at + len(entry) + 1]
        if entry[-1] in NAME_CHARS and after and after in NAME_CHARS:
            continue
        return True


def holds_any(text, entries):
    """Whether any of `entries` stands in `text` as a token."""
    return any(occurs(entry, text) for entry in entries)


def crates(entries):
    """The entries that name a crate: those holding a `-`, and the `_` form
    of each such entry when `entries` holds it too."""
    named = {e for e in entries if "-" in e}
    return named | {e.replace("-", "_") for e in named if e.replace("-", "_") in entries}


def taught_on_page(line, in_rust_block, entries, crate_entries):
    """The entries a line of a page writes: a crate anywhere on the line,
    any other entry in a backticked span or on a line of a Rust block."""
    spans = TICKED.findall(line)
    found = []
    for entry in sorted(entries):
        if entry in crate_entries or in_rust_block:
            places = [line]
        else:
            places = spans
        if any(occurs(entry, place) for place in places):
            found.append(entry)
    return found


def library_sources(listed, manifests):
    """The production sources of the library crates: every path of `listed`
    under the `src/` of a crate (a directory of `manifests`) that has a
    `src/lib.rs`, outside `examples/` and `fuzz/`, less the test files."""
    roots = []
    for manifest in manifests:
        crate = manifest.rsplit("/", 1)[0] if "/" in manifest else "."
        if crate == "." or crate.split("/")[0] in ("examples", "fuzz"):
            continue
        if f"{crate}/src/lib.rs" in listed:
            roots.append(f"{crate}/src/")
    if not roots:
        return []
    return sorted(p for p in listed if p.startswith(tuple(roots)) and not test_file(p))


def taught_in_doc_comments(sources, entries):
    """{entry: ["path:line", ..]} for the doc comments of `sources` (path to
    text) that write an entry. A file that holds no entry at all is not
    lexed."""
    taught = {}
    for path, text in sources.items():
        if not any(token(entry) in text for entry in entries):
            continue
        for no, comment in production_comments(text):
            if not comment.startswith(("///", "//!")) or comment.startswith("////"):
                continue
            for entry in sorted(entries):
                if occurs(entry, comment[3:]):
                    taught.setdefault(entry, []).append(f"{path}:{no}")
    return taught


def report(taught, migrating):
    """The lines that report each entry still taught, one per mention."""
    total = sum(len(sites) for sites in taught.values())
    lines = [
        f"ERROR: {len(taught)} name(s) removed in 0.21.0 are still taught outside "
        f"the migration pages ({total} mention(s)):",
        "",
    ]
    for entry in sorted(taught):
        lines += [f"  {entry} at {site}" for site in taught[entry]]
    lines += [
        "",
        f"A removed name is written only on a page under {migrating}. Rewrite the "
        "page or the doc comment to teach what takes its place.",
        "",
    ]
    return lines
