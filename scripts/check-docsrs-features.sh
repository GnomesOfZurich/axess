#!/usr/bin/env bash
# axess: what docs.rs builds for each published crate, feature by feature.
#
# docs.rs builds a crate with the features its `[package.metadata.docs.rs]`
# names, on a machine this project does not control. `all-features = true`
# is the short form, and it builds every feature there is, one that needs a
# tool or a system library the docs.rs image may not hold included:
# `sqlite-unbundled` generates its bindings with libclang and links the
# system's SQLite, so with it on, a missing libclang there is a release
# whose documentation does not build. A crate with such a feature names its
# features one by one and leaves that one out.
#
# A list written by hand goes stale without a word: a feature added to
# `[features]` and not to the list builds everywhere but on docs.rs, and its
# items show up there as if they did not exist. So for every published crate
# of the workspace this check holds:
#
#   - `all-features = true` only while the crate has no feature in EXCLUDED;
#   - otherwise a `features` list, with the default features left on, in
#     which every feature of the crate (the named ones, and the one cargo
#     makes of an optional dependency no feature names with `dep:`) is
#     either listed or in EXCLUDED, never both, and nothing else is listed:
#     a name docs.rs is given that the crate does not define fails its build.
#   - every name in EXCLUDED is a feature of its crate.
#
# EXCLUDED is short and each entry says why.
#
# The same list is written by hand in a second place, and goes stale the
# same way: the feature table a reader finds on the crate's front page.
# axess-core's named a `full` feature the crate does not define and spelled
# `accept-client-id` with underscores, and the README and AGENTS.md tables
# named `full`, `admin`, `request_id` and `trace_id`, none of them a feature;
# a reader who copies such a name gets a build error from cargo. So this
# check also holds every feature table to the manifest of the crate it
# documents, in both directions: each row starts with features of that crate
# and nothing else, and every feature of the crate but `default` has one row.
# The tables are those under a "Feature flags" heading in
#
#   - the crate-level documentation of a published crate's `src/lib.rs`,
#     which documents that crate. A row that links an item of one feature
#     is written as a pair of `cfg_attr` doc attributes, one for the feature
#     on and one for it off, so the table is put together and held three
#     times: as the build with every feature off compiles it, as docs.rs
#     builds it, and with every feature on. A doc attribute compiled on a
#     condition other than `feature`, `all`, `any` and `not` is refused, as
#     which builds show it is not known;
#   - `README.md`, which documents the facade, `axess`;
#   - `AGENTS.md`, under each sub-heading that starts with a crate's name.
#
# A first cell holds one feature in backticks, or several separated by `/`.
#
# And a feature is named in running text, where a table check does not look:
# the request-id middleware's documentation wrote `accept_client_id` eleven
# times for `accept-client-id`. So the check also reads
#
#   - every comment line of a member's Rust sources (`//`, `///`, `//!`) and
#     every page of the book under `docs/`, for a backticked name that stands
#     directly beside the word "feature" or "features" (`the `x` feature`,
#     `feature `x``);
#   - every `feature = "x"` in the code of a member's Rust sources, which is
#     how a `cfg`, a `cfg_attr`, a `cfg!` and a `doc(cfg(..))` name one.
#
# A name in a published crate's sources is a feature of that crate, or of a
# workspace crate named on the same line. An unpublished member (an example)
# is a consumer, and a book page belongs to no crate: there the name is a
# feature of some crate of the workspace. NOT_OURS lists, with the reason,
# the few names that are written precisely because they are not features
# here: a dependency's feature, a feature a release removed, a feature the
# text says does not exist.
#
# A run of comment lines and a paragraph of a page are each read as one
# text, so a name at the end of a line with the word on the next is found.
#
# Left out by rule, because they cannot be told from other text: a name that
# is not directly beside the word (`the `x` and `y` features` reads `y`
# only), a name in a comment that trails code on the same line, a name
# inside a fenced block of a book page, and a `feature = \"x\"` written
# inside a string literal.
#
# Usage: ./scripts/check-docsrs-features.sh [--root DIR]
#   --root DIR  read the workspace under DIR (used by the crafted cases).

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [ "${1:-}" = "--root" ]; then
  ROOT="${2:?--root needs a directory}"
fi

exec python3 -I -B - "$ROOT" <<'PY'
import glob
import os
import re
import sys

try:
    import tomllib
except ImportError:
    sys.exit("ERROR: check-docsrs-features needs Python 3.11 or later (tomllib).")

# crate -> feature -> why docs.rs does not build it.
EXCLUDED = {
    "axess-core": {
        "sqlite-unbundled": "needs libclang and the system SQLite header at build time; "
                            "`sqlite` documents the same stores",
    },
    "axess": {
        "sqlite-unbundled": "forwards to axess-core's, which needs libclang and the "
                            "system SQLite header at build time",
    },
}

# file or crate -> name -> why the text names something that is no feature
# of the workspace.
NOT_OURS = {
    "axess-core": {
        "bundled": "a feature of libsqlite3-sys, named by the test that pins it",
        "raw_value": "a feature of serde_json, named by the test of nested raw values",
        "zeroize": "a feature of aes-gcm, sha1 and sha2, named by the tests that pin it",
    },
    "axess-factors": {
        "danger-user-presence-only-security-keys": "a feature of webauthn-rs, named to say it is off",
        "raw_value": "a feature of serde_json, named by the test of nested raw values",
        "use_pem": "a feature of jsonwebtoken, named by the test that works without it",
    },
    "axess-strings": {
        "sqlx": "named to say the crate deliberately has none",
    },
    "axess-example-workload-identity": {
        "wif-buildkite": "named to say there is no per-issuer feature",
    },
    "docs": {
        "wif-gitlab": "named to say there is no per-issuer feature",
        "mysql-rsa": "a feature of sqlx, named by the backends chapter and a migration page",
        "testing-oauth": "removed in 0.19.0; the migration page names it",
        "moka-cache": "removed in 0.15.0; the migration page names it",
        "trace-id": "renamed `trace-context` in 0.20.0; the migration page names it",
        "client-assertion-rsa": "removed in 0.21.0; the migration pages name it",
    },
}

root = sys.argv[1]
problems = []


def load(path):
    with open(path, "rb") as handle:
        return tomllib.load(handle)


def features_of(manifest):
    """Every feature cargo sees: the named ones, and one for each optional
    dependency that no feature names with `dep:`."""
    named = manifest.get("features", {})
    taken = {item[4:] for items in named.values() for item in items if item.startswith("dep:")}
    tables = [manifest.get("dependencies", {}), manifest.get("build-dependencies", {})]
    for target in manifest.get("target", {}).values():
        tables += [target.get("dependencies", {}), target.get("build-dependencies", {})]
    implicit = {
        name
        for table in tables
        for name, spec in table.items()
        if isinstance(spec, dict) and spec.get("optional") and name not in taken
    }
    return set(named) | implicit


def check(crate, manifest):
    excluded = EXCLUDED.get(crate, {})
    features = features_of(manifest)
    for name in sorted(set(excluded) - features):
        problems.append(f"{crate}: EXCLUDED names `{name}`, which is not a feature of the crate")
    docs = manifest.get("package", {}).get("metadata", {}).get("docs", {}).get("rs")
    if docs is None:
        problems.append(f"{crate}: no [package.metadata.docs.rs]")
        return
    if docs.get("all-features"):
        for name in sorted(set(excluded) & features):
            problems.append(
                f"{crate}: `all-features = true` makes docs.rs build `{name}` "
                f"({excluded[name]}); list the features one by one without it"
            )
        return
    if docs.get("no-default-features"):
        problems.append(f"{crate}: docs.rs is told to drop the default features")
    listed = docs.get("features")
    if not isinstance(listed, list):
        problems.append(f"{crate}: [package.metadata.docs.rs] has neither `all-features = true` nor a `features` list")
        return
    listed = set(listed)
    wanted = features - {"default"}
    for name in sorted(wanted - listed - set(excluded)):
        problems.append(
            f"{crate}: the feature `{name}` is in neither the docs.rs `features` list nor EXCLUDED, "
            f"so docs.rs would leave it out without a word"
        )
    for name in sorted(listed & set(excluded)):
        problems.append(f"{crate}: `{name}` is in the docs.rs `features` list and in EXCLUDED ({excluded[name]})")
    for name in sorted(listed - features):
        problems.append(f"{crate}: the docs.rs `features` list names `{name}`, which is not a feature of the crate")


HEADING = re.compile(r"(#{1,6})\s+(.*?)\s*$")
FENCE = re.compile(r"\s*(```|~~~)")
SEPARATOR = re.compile(r"[|:\- ]+")
# What the README's feature tables document.
FACADE = "axess"
tables_checked = 0


def sections(lines, wanted):
    """The lines under each heading `wanted(level, text)` accepts, up to the
    next heading of the same or a higher level, as `(text, lines)`. A `#`
    inside a fenced block is code, not a heading."""
    found, current, level, fenced = [], None, 0, False
    for line in lines:
        if FENCE.match(line):
            fenced = not fenced
        heading = None if fenced else HEADING.match(line)
        if heading and current is not None and len(heading.group(1)) <= level:
            current = None
        if heading and current is None and wanted(len(heading.group(1)), heading.group(2)):
            level = len(heading.group(1))
            current = []
            found.append((heading.group(2), current))
        elif current is not None:
            current.append(line)
    return found


def feature_flags(level, text):
    return text.lower() == "feature flags"


def table_rows(lines):
    """The data rows of the Markdown tables in `lines`: every table row but
    the separator and the header a separator follows."""
    rows = [line.strip() for line in lines]
    data = []
    for index, row in enumerate(rows):
        if not row.startswith("|") or SEPARATOR.fullmatch(row):
            continue
        following = rows[index + 1] if index + 1 < len(rows) else ""
        if following.startswith("|") and SEPARATOR.fullmatch(following):
            continue
        data.append(row)
    return data


def table_problems(crate, features, lines):
    """What is wrong with the feature tables in `lines`, held to `features`,
    the features of `crate`, in both directions, with each feature in one
    row; None when `lines` hold no table row at all."""
    rows = table_rows(lines)
    if not rows:
        return None
    found, named, repeated = [], set(), set()
    for row in rows:
        cell = row.strip("|").split("|")[0].strip()
        names = re.findall(r"`([^`]*)`", cell)
        if not names or re.sub(r"`[^`]*`", "", cell).replace("/", "").strip():
            found.append(
                f"a row of the feature table does not start with feature names "
                f"in backticks: {row[:80]}"
            )
            continue
        repeated |= named & set(names)
        named |= set(names)
    for name in sorted(repeated):
        found.append(f"the feature table names `{name}` in more than one row")
    for name in sorted(named - features):
        found.append(f"the feature table names `{name}`, which is not a feature of {crate}")
    for name in sorted(features - named - {"default"}):
        found.append(f"the feature `{name}` of {crate} has no row in the feature table")
    return found


def check_table(where, crate, features, lines):
    """Hold the feature tables in `lines` to `features`, the features of
    `crate`, in both directions."""
    global tables_checked
    found = table_problems(crate, features, lines)
    if found is None:
        problems.append(f"{where}: a \"Feature flags\" section with no table row for {crate}")
        return
    tables_checked += 1
    problems.extend(f"{where}: {problem}" for problem in found)


DOC_ATTRIBUTE = re.compile(
    r'#!\[\s*(?:cfg_attr\(\s*(?P<when>.*?)\s*,\s*)?doc\s*=\s*"(?P<text>(?:[^"\\]|\\.)*)"\s*\)?\s*\]\s*$',
    re.S,
)


def inner_attribute(lines, start):
    """The inner attribute that opens at `lines[start]`, joined, and the index
    of the line after it: its brackets are counted outside string literals."""
    depth, quoted, escaped, joined = 0, False, False, []
    for index in range(start, len(lines)):
        joined.append(lines[index])
        for char in lines[index]:
            if escaped:
                escaped = False
            elif quoted:
                escaped, quoted = char == "\\", char != '"'
            elif char == '"':
                quoted = True
            elif char in "[(":
                depth += 1
            elif char in "])":
                depth -= 1
        if depth == 0 and not quoted:
            return "\n".join(joined), index + 1
    return "\n".join(joined), len(lines)


def crate_root_docs(directory, manifest):
    """The crate-level documentation of the crate's library, as a list of
    `(condition, line)`: each Markdown line with the `cfg_attr` condition it
    is compiled on, or None for a line compiled in every build. Empty when
    there is no library source to read.

    A line with a link to an item of one feature is written twice, in a pair
    of `cfg_attr` doc attributes: with the link where the feature is on and
    as plain text where it is off. Which of the two a reader sees depends on
    the build, so the documentation is put together for each build by
    `rendered`."""
    path = os.path.join(directory, manifest.get("lib", {}).get("path", "src/lib.rs"))
    if not os.path.isfile(path):
        return []
    with open(path, encoding="utf-8") as handle:
        lines = handle.read().splitlines()
    docs, index = [], 0
    while index < len(lines):
        line = lines[index]
        if line.startswith("//!"):
            docs.append((None, line[4:] if line.startswith("//! ") else line[3:]))
            index += 1
            continue
        if not line.startswith("#!["):
            index += 1
            continue
        attribute, index = inner_attribute(lines, index)
        found = DOC_ATTRIBUTE.match(attribute)
        if found:
            text = re.sub(r"\\(.)", r"\1", found.group("text"))
            docs.extend((found.group("when"), part) for part in text.split("\n"))
    return docs


CFG_GROUP = re.compile(r"\s*(all|any|not)\s*\(")
CFG_FEATURE = re.compile(r'\s*feature\s*=\s*"([^"\\]*)"')
CFG_COMMA = re.compile(r"\s*,")
CFG_CLOSE = re.compile(r"\s*\)")


def cfg_holds(condition, enabled):
    """Whether the cfg predicate `condition` holds in a build with the
    features in `enabled` on. Any predicate but `feature = ".."`, `all`,
    `any` and `not` raises ValueError: whether it holds is not known here."""

    def predicate(at):
        group = CFG_GROUP.match(condition, at)
        if not group:
            feature = CFG_FEATURE.match(condition, at)
            if not feature:
                raise ValueError(condition)
            return feature.group(1) in enabled, feature.end()
        values, at = [], group.end()
        while not CFG_CLOSE.match(condition, at):
            value, at = predicate(at)
            values.append(value)
            comma = CFG_COMMA.match(condition, at)
            if comma:
                at = comma.end()
            elif not CFG_CLOSE.match(condition, at):
                raise ValueError(condition)
        at = CFG_CLOSE.match(condition, at).end()
        if group.group(1) == "not":
            if len(values) != 1:
                raise ValueError(condition)
            return not values[0], at
        return (all(values) if group.group(1) == "all" else any(values)), at

    value, at = predicate(0)
    if condition[at:].strip():
        raise ValueError(condition)
    return value


def readable(condition):
    """Whether `cfg_holds` can tell if `condition` holds."""
    try:
        cfg_holds(condition, set())
    except ValueError:
        return False
    return True


def rendered(docs, enabled):
    """The documentation lines of `docs` (from `crate_root_docs`) that a
    build with the features in `enabled` compiles."""
    return [line for when, line in docs if when is None or cfg_holds(when, enabled)]


def switched_on(manifest, names):
    """The features of the crate that switching on `names` turns on: each
    name with every feature it lists, followed to the end. A `dep:x` entry
    turns on a dependency and no feature; `x/y` turns on `x` too when `x` is
    an optional dependency no feature names with `dep:`."""
    named = manifest.get("features", {})
    implicit = features_of(manifest) - set(named)
    on, pending = set(), list(names)
    while pending:
        name = pending.pop()
        if "/" in name:
            name = name.split("/")[0]
            if name.endswith("?") or name not in implicit:
                continue
        if name.startswith("dep:") or name in on:
            continue
        on.add(name)
        pending.extend(named.get(name, []))
    return on


def builds(manifest):
    """The builds whose crate-level documentation is held, as
    `(name, features on)`: with every feature off, as docs.rs makes it (its
    `all-features` or its list, with the default features unless it drops
    them) and with every feature on, which reaches a feature docs.rs leaves
    out."""
    docs = manifest.get("package", {}).get("metadata", {}).get("docs", {}).get("rs") or {}
    every = features_of(manifest)
    if docs.get("all-features"):
        docs_rs = every
    else:
        listed = [name for name in docs.get("features") or [] if isinstance(name, str)]
        defaults = [] if docs.get("no-default-features") else ["default"]
        docs_rs = switched_on(manifest, listed + defaults)
    return [
        ("the build with every feature off", set()),
        ("the build docs.rs makes", docs_rs),
        ("the build with every feature on", every),
    ]


def check_crate_root(crate, directory, manifest, features):
    """Hold the feature tables of the crate's own documentation to
    `features`, in every build of `builds`. A problem that every build shows
    is reported once; one that only some show names them."""
    global tables_checked
    where = f"{crate}: src/lib.rs"
    docs = crate_root_docs(directory, manifest)
    unread = sorted({when for when, _ in docs if when is not None and not readable(when)})
    for when in unread:
        problems.append(f"{where}: a doc attribute is compiled on a condition the check cannot read: {when}")
    if unread:
        return
    held = builds(manifest)
    seen_in = {}
    counts = set()
    for name, enabled in held:
        found = sections(rendered(docs, enabled), feature_flags)
        counts.add(len(found))
        for _, lines in found:
            table = table_problems("the crate", features, lines)
            if table is None:
                table = ["a \"Feature flags\" section with no table row for the crate"]
            for problem in table:
                seen_in.setdefault(problem, []).append(name)
    if len(counts) > 1:
        problems.append(f"{where}: the builds do not hold the same number of \"Feature flags\" sections")
    tables_checked += max(counts)
    for problem, names in seen_in.items():
        everywhere = len(names) == len(held)
        problems.append(f"{where}: {problem}" + ("" if everywhere else ", in " + " and ".join(names)))


PROSE_FEATURE = re.compile(
    r"\bfeatures?\s+`([a-z0-9][a-z0-9_-]*)`|`([a-z0-9][a-z0-9_-]*)`\s+features?\b"
)
CODE_FEATURE = re.compile(r"\bfeature\s*=\s*\"([^\"\\]*)\"")
names_checked = 0


def prose_names(run):
    """The feature names a run of prose lines writes beside the word, as
    `(line number, name, line text)`. The lines are read as one text, so a
    name at the end of one line with the word on the next is found."""
    starts, text = [], ""
    for number, line in run:
        starts.append((len(text), number, line))
        text += line + " "
    found = []
    for match in PROSE_FEATURE.finditer(text):
        group = 1 if match.group(1) else 2
        at = match.start(group)
        _, number, line = [start for start in starts if start[0] <= at][-1]
        found.append((number, match.group(group), line))
    return found


def check_sources(crate, directory, own, everyone, is_published):
    """Hold the feature names in the Rust sources under `directory`: the
    ones a comment writes beside the word, and the ones a cfg names."""
    global names_checked
    allowed = NOT_OURS.get(crate, {})
    for base, folders, files in os.walk(directory):
        folders[:] = sorted(f for f in folders if f not in ("target", ".git"))
        for name in sorted(files):
            if not name.endswith(".rs"):
                continue
            path = os.path.join(base, name)
            shown = os.path.relpath(path, root)
            with open(path, encoding="utf-8", errors="replace") as handle:
                lines = handle.read().splitlines()
            run = []
            # A line past the end closes the last run of comment lines.
            for number, line in enumerate(lines + [""], 1):
                text = line.strip()
                if text.startswith("//"):
                    run.append((number, text.lstrip("/!").strip()))
                    continue
                for at, feature, said in prose_names(run):
                    names_checked += 1
                    named_crates = [f for c, f in everyone.items() if c in said]
                    known = own if is_published else set().union(*everyone.values())
                    if feature in known or feature in allowed:
                        continue
                    if any(feature in features for features in named_crates):
                        continue
                    problems.append(
                        f"{shown}:{at}: the comment names the feature `{feature}`, "
                        f"which is not a feature of {crate}"
                    )
                run = []
                for feature in CODE_FEATURE.findall(line):
                    names_checked += 1
                    if feature not in own:
                        problems.append(
                            f"{shown}:{number}: `feature = \"{feature}\"` names no feature of {crate}"
                        )


def check_book(everyone):
    """Hold the feature names the book's pages write beside the word to the
    features of the workspace. A fenced block is code, not prose."""
    global names_checked
    known = set().union(*everyone.values()) if everyone else set()
    allowed = NOT_OURS.get("docs", {})
    pattern = os.path.join(root, "docs", "**", "*.md")
    for path in sorted(glob.glob(pattern, recursive=True)):
        shown = os.path.relpath(path, root)
        if shown.startswith(os.path.join("docs", "book") + os.sep):
            continue
        fenced = False
        with open(path, encoding="utf-8", errors="replace") as handle:
            lines = handle.read().splitlines()
        run = []
        for number, line in enumerate(lines + [""], 1):
            if FENCE.match(line):
                fenced = not fenced
            if line.strip() and not fenced and not FENCE.match(line):
                run.append((number, line.strip()))
                continue
            # A blank line, a fence or the end closes the paragraph.
            for at, feature, _ in prose_names(run):
                names_checked += 1
                if feature not in known and feature not in allowed:
                    problems.append(
                        f"{shown}:{at}: the page names the feature `{feature}`, "
                        f"which is not a feature of any crate of the workspace"
                    )
            run = []


def read_lines(name):
    path = os.path.join(root, name)
    if not os.path.isfile(path):
        return []
    with open(path, encoding="utf-8") as handle:
        return handle.read().splitlines()


try:
    members = load(os.path.join(root, "Cargo.toml"))["workspace"]["members"]
except (OSError, KeyError, tomllib.TOMLDecodeError) as error:
    sys.exit(f"ERROR: no workspace members read from {root}/Cargo.toml: {error}")

seen = set()
published = {}
everyone = {}
directories = {}
for pattern in members:
    for directory in sorted(glob.glob(os.path.join(root, pattern))):
        path = os.path.join(directory, "Cargo.toml")
        if not os.path.isfile(path):
            continue
        manifest = load(path)
        package = manifest.get("package", {})
        crate = package.get("name", directory)
        everyone[crate] = features_of(manifest)
        directories[crate] = directory
        if package.get("publish") is False:
            continue
        seen.add(crate)
        published[crate] = features_of(manifest)
        check(crate, manifest)
        check_crate_root(crate, directory, manifest, published[crate])

for crate in sorted(set(EXCLUDED) - seen):
    problems.append(f"EXCLUDED names the crate `{crate}`, which is not a published member of the workspace")
if not seen:
    sys.exit(f"ERROR: no published crate found under {root}: the selection is broken, not the tree.")

for crate in sorted(everyone):
    check_sources(crate, directories[crate], everyone[crate], everyone, crate in published)
check_book(everyone)

for _, lines in sections(read_lines("README.md"), feature_flags):
    if FACADE in published:
        check_table("README.md", FACADE, published[FACADE], lines)
    else:
        problems.append(
            f"README.md has a \"Feature flags\" section, which documents `{FACADE}`, "
            f"and `{FACADE}` is not a published member of the workspace"
        )
for _, lines in sections(read_lines("AGENTS.md"), feature_flags):
    # Each sub-heading that starts with a crate's name documents that crate;
    # the others (combinations, advice) are not feature tables.
    for heading, body in sections(lines, lambda level, text: text.split(" ")[0] in published):
        crate = heading.split(" ")[0]
        check_table(f"AGENTS.md: {crate}", crate, published[crate], body)

if problems:
    for line in problems:
        print("ERROR: " + line, file=sys.stderr)
    print(f"{len(problems)} feature list problem(s).", file=sys.stderr)
    sys.exit(1)
explicit = sorted(crate for crate in seen if crate in EXCLUDED)
print(
    f"OK: {len(seen)} published crates; docs.rs builds every feature of each but the "
    f"{sum(len(v) for v in EXCLUDED.values())} named in EXCLUDED ({', '.join(explicit)}); "
    f"{tables_checked} documented feature table(s) name exactly the features of their crates; "
    f"{names_checked} feature name(s) in comments, cfg attributes and book pages are features."
)
PY
