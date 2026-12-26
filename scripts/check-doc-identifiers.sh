#!/usr/bin/env bash
# axess: fail when the book names a Rust type that does not exist.
#
# `check-doc-links.sh` catches a broken *intra-doc link* in a doc comment.
# It cannot see the book: `docs/**.md` is prose plus fenced Rust blocks.
# The blocks are compiled (`checks/book`), the prose is not.
# So a chapter can confidently document a struct, an enum variant or an
# error that was renamed, or never existed, and every gate stays green. The
# shapes it catches include:
#
#   - an event catalogue naming per-outcome event types (`LoginStarted`,
#     `LoginFailed`) against a flat `AuthEvent` whose outcome lives in
#     `event_status`;
#   - a route through a feature that does not exist;
#   - a store type misnamed in a tutorial, so the first block an adopter
#     copies does not compile.
#
# The check is deliberately crude and therefore cheap: every CamelCase
# identifier the docs write in backticks must appear somewhere in the
# workspace's Rust. It proves nothing about semantics; it catches the one
# failure that matters most, a name a reader cannot find.
#
# Legitimate exceptions live in ALLOW below, with a reason each. Adding a
# name there is a claim that it is not ours to define, so say why.
#
# What is read: the book, and the pages an adopter reads beside it, every
# README outside `docs/` (the crates', the examples', the fuzz targets'),
# `SECURITY.md` and `CONTRIBUTING.md`. `CHANGELOG.md` is not read: it is the
# release history, and names every name every release removed. For the
# names of REMOVED_RECENTLY below, the library crates' doc comments as well.
#
# And a page of the book outside the migration pages that teaches a
# request-extension handoff fails, unless HANDOFF_ALLOW names it and why.
#
# Usage: ./scripts/check-doc-identifiers.sh [--floor N] [--removed NAME]...
#                                          [--handoff-allow PAGE=N]...
#   --floor N               refuse a run that scanned fewer than N
#                           identifiers (200; the crafted cases of
#                           scripts/check-doc-identifiers-tests.sh name a few)
#   --removed NAME          hold NAME in REMOVED_RECENTLY for this run (the
#                           crafted cases prove each shape the set reads)
#   --handoff-allow PAGE=N  hold PAGE in HANDOFF_ALLOW with N lines (the same)
set -euo pipefail

cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

python3 -I -B - "$@" <<'PY'
import pathlib, re, sys, collections, textwrap

ROOT = pathlib.Path(".")
sys.path.insert(0, "scripts/lib")
from removed_names import crates, holds_any, library_sources, report
from removed_names import taught_in_doc_comments, taught_on_page
from removed_earlier import NAMES as NAMES_REMOVED_EARLIER
from removed_in_0_21 import NAMES as NAMES_REMOVED_IN_0_21
from removed_in_0_22 import NAMES as NAMES_REMOVED_IN_0_22
import request_handoffs
from rust_signatures import declared_signatures
from facade_root import root_imports, root_names

FLOOR, ADDED_REMOVED, ADDED_HANDOFF, args = 200, set(), {}, sys.argv[1:]
while args:
    if args[0] == "--floor" and args[1:2] and args[1].isdigit():
        FLOOR = int(args[1])
    elif args[0] == "--removed" and args[1:2] and args[1]:
        ADDED_REMOVED.add(args[1])
    elif args[0] == "--handoff-allow" and request_handoffs.crafted(args[1:2]):
        ADDED_HANDOFF.update(request_handoffs.crafted(args[1:2]))
    else:
        raise SystemExit("usage: check-doc-identifiers.sh [--floor N] [--removed NAME]... "
                         "[--handoff-allow PAGE=N]...")
    args = args[2:]

# Names earlier releases removed, which the migration guide still writes
# (scripts/lib/removed_earlier.py says what belongs there).
REMOVED = set(NAMES_REMOVED_EARLIER)

# The names 0.21.0 and 0.22.0 remove. Unlike REMOVED, a name here is answered only on
# a page under `docs/production/migrating/`. On any other page and in a
# doc comment of a library crate's production source it is reported as a
# removed name still taught, whether or not a `.rs` file still names it: a
# compile-fail case names the very name it proves gone. It holds bare names
# (`ClientIp`), owner members (`Source::Unknown`, so a page that gives the
# live type its removed variant fails), lowercase module paths
# (`client_ip::`), members called with arguments (`KeyEnforcement::of`),
# macros (`require_authn!`), lowercase names unique to a removed item, and
# crates (`axess-macros`, `axess_macros`), each matched as a token
# (scripts/lib/removed_names.py). A removal of 0.22.0 goes into
# scripts/lib/removed_in_0_22.py, never into REMOVED.
REMOVED_RECENTLY = set(NAMES_REMOVED_IN_0_21) | set(NAMES_REMOVED_IN_0_22) | ADDED_REMOVED
CRATE_ENTRIES = crates(REMOVED_RECENTLY)
MIGRATING = "docs/production/migrating/"

# The pages that may teach a handoff (scripts/lib/request_handoffs.py).
HANDOFF_ALLOW = {**request_handoffs.ALLOW, **ADDED_HANDOFF}

ALLOW = {
    # rkyv's derive, not this workspace's source: the archived forms and
    # resolvers it makes under the `rkyv` feature, which the migration pages
    # name where the semver inventory reads a break of theirs.
    "ArchivedAuthEventType", "AuthEventTypeResolver", "ArchivedAuthEvent",
    "ArchivedIpSource", "IpSourceResolver",
    # std / core
    "RwLock", "HashMap", "AtomicU64", "DashMap",
    # std's clock type and span. axess-clock implements its conversions for
    # them (`impl TryFrom<Timestamp> for SystemTime`), which reads here as
    # owning them, and their members are std's to define.
    "SystemTime", "Duration",
    # SQL, Redis and HTTP vocabulary that happens to be CamelCase
    "SELECT", "INSERT", "MERGE", "NULL", "DATETIME", "EXPIRE", "SETNX", "PING",
    "HttpOnly", "README",
    # webauthn-rs ceremony and option types
    "CreationChallengeResponse", "RegisterPublicKeyCredential",
    "RequestChallengeResponse", "PublicKeyCredential",
    "AttestationConveyancePreference", "ResidentKeyRequirement",
    "UserVerificationPolicy", "verify_attestation",
    # webauthn-rs's relying-party builder, named by the FIDO2 chapter.
    "append_allowed_origin",
    # webauthn-rs's error variants for a relying-party id hash or origin
    # that does not match, named by the FIDO2 chapter's refusal table.
    "InvalidRPIDHash", "InvalidRPOrigin",
    # rustls: the TLS alert a peer sends (`AlertReceived` with
    # `BadCertificate` or `UnknownCA`) and the connection's
    # `peer_certificates`, named by the mTLS pages for what the handshake
    # reports.
    "AlertReceived", "BadCertificate", "UnknownCA", "peer_certificates",
    # axum's `Router::layer`, named by the 0.19.0 to 0.20.0 page. The gate
    # traits this workspace implements for `Router` make its members
    # judged here; axum's own are axum's to define.
    "Router::layer",
    # webauthn-rs-core's expert constructor, named by the assurance page to
    # say axess does not build on it.
    "WebauthnCore", "new_unsafe_experts_only",
    # webauthn-rs 0.6.0-dev byte types, named by the 0.17.0 to 0.18.0 page
    # as what 0.6.2 replaced with `Vec<u8>`.
    "Base64UrlSafeData", "HumanBinaryData",
    # The `iggy` crate's client, named in the analytics-sink recipe.
    "IggyClient",
    # Not ours: the `getrandom` crate, and `cluster`, which is a feature of
    # a redis client rather than of axess.
    "getrandom", "cluster",
    # jsonwebtoken's: the constructor of its `EncodingKey` and `DecodingKey`
    # from an HMAC secret, which returns a `Result` from 12 on; the "0.20.0
    # to 0.21.0" section names it to say what an application's own code
    # changes.
    "from_secret",
    # A feature of sqlx, not of axess: the backends chapter and the
    # migration guide name it as one of the two ways an adopter's own sqlx
    # can sign in to a default MySQL 8 account.
    "mysql-rsa",
    # A feature named precisely because axess does NOT ship it: `wif-gitlab`
    # is the per-issuer adapter the federation chapter explains why there is
    # no point building.
    "wif-gitlab",
    # cedar-policy
    "EntitySet",
    # AWS STS action name, and the Kubernetes API that mints pod tokens
    "AssumeRoleWithWebIdentity", "TokenRequest",
    # AWS: an IAM condition operator, the AWS SDK's config type, and the
    # error Secrets Manager returns; named in workload-identity/aws.md.
    "StringLike", "BehaviorVersion", "AccessDeniedException",
    # Named precisely to say it does NOT exist; the prose depends on it.
    # A chapter that could not write the name a reader is looking for
    # could not tell them it is not there.
    "JwtSvidLayer", "LoginFailed",
    "AttemptRecord", "LockoutRecord", "NewUser",   # identity/store.md
    "TenantStore",                                  # identity/tenancy.md
    "JwtSvidError", "NoCredential",                 # workload-identity/jwt-svid.md
    # The adopter's own types, standing in for a domain axess does not
    # have: the app data in a session, an error a sink or a middleware
    # returns. Named, not declared, because the chapter is showing the
    # shape of the caller's code rather than ours.
    "DraftForm", "UserPreferences", "MyError", "MySinkError",
    # ROADMAP items, named as not-yet-built.
    "SpireWorkloadApiResolver",
    # Named by the migration guide precisely because they were REMOVED.
    # A migration guide that could not name a deleted symbol would be useless.
    "AxessSession", "SqliteStore",
    # Not a Rust name: the CI job that builds on the minimum supported Rust
    # version, which CONTRIBUTING.md names by its title.
    "MSRV",
    # axum-server's TLS configuration, which the workload-identity example's
    # README names as one way an adopter serves HTTPS without a proxy.
    "RustlsConfig",
}

# The files git lists: the tracked ones, and the untracked ones it does not
# ignore, so a file not yet added is checked as well. Two local-only trees
# would otherwise be read, both ignored, and both hold stale copies of the
# source: `.mutants-worktree`, which `mutants.sh` leaves behind, and
# `target/package/`, where `cargo package` unpacks every release ever built
# here. Reading either lets a name deleted from the real source keep
# resolving, which is the one thing this gate exists to notice.
#
# A substring test for "/target" does not do it: it never matches the
# top-level `target/`, because a relative path has no leading slash, and a
# name removed from the source goes on resolving locally against a packaged
# copy under `target/package/` while CI, which checks out clean, refuses it.
# A filesystem walk cannot tell a
# stale copy from the real thing, so ask git instead.
import subprocess


def tracked(pattern):
    """Paths git tracks, and untracked paths it does not ignore: what a
    clean checkout will contain once the files not yet added are."""
    try:
        out = subprocess.run(
            ["git", "ls-files", "--cached", "--others", "--exclude-standard", "--deduplicate", "-z", pattern],
            capture_output=True, text=True, check=True, cwd=ROOT,
        ).stdout
    except (subprocess.CalledProcessError, FileNotFoundError) as exc:
        raise SystemExit(
            "ERROR: this gate lists its inputs, the tracked files and the "
            "untracked ones git does not ignore, with `git ls-files`, and that "
            "failed. Run it inside a git checkout of the repository; a "
            "filesystem walk was the previous approach and it read stale "
            f"copies under target/ that a clean checkout does not have. ({exc})"
        )
    return [ROOT / p for p in out.split("\0") if p]


RS = tracked("*.rs")
src = "\n".join(p.read_text(errors="ignore") for p in RS)
defined = set(re.findall(r"\b([A-Z][A-Za-z0-9_]*)\b", src))

# Lower-case names: functions, struct fields and consts. A chapter writes
# `Type::method()` and `Type::field` in the same shape, so one set answers
# both. Fabricated verbs are the half of this problem the CamelCase scan
# never saw: `mint_token`, `revoke_credential`, `last_attempts`,
# `AuthzSession::decide` and `SessionLayer::with_absolute_ttl` all named
# something that was never in the workspace, and all of them are lower-case.
lower_defined = set(re.findall(r"\bfn\s+([a-z_][a-z0-9_]*)", src))
lower_defined |= set(
    re.findall(r"^\s*(?:pub(?:\([^)]*\))?\s+)?([a-z_][a-z0-9_]*)\s*:\s*[A-Za-z_&<\[]", src, re.M)
)
lower_defined |= set(re.findall(r"\b(?:const|static)\s+([A-Za-z_][A-Za-z0-9_]*)", src))

# Every feature declared anywhere in the workspace. A chapter that routes an
# adopter through a feature that does not exist sends them to a build error
# with no obvious cause; `crypto-aws-lc` in the security-posture chapter was
# exactly that.
FEATURES = set()
for manifest in tracked("*Cargo.toml"):
    body = re.search(
        r"^\[features\]$(.*?)(?=^\[|\Z)", manifest.read_text(errors="ignore"), re.M | re.S
    )
    if body:
        FEATURES |= set(re.findall(r"^([A-Za-z0-9_-]+)\s*=", body.group(1), re.M))

# Every crate's package name: "the `axess` features" names a crate's
# features, so a crate's name just before "features" is not read as one.
CRATES = set()
for manifest in tracked("*Cargo.toml"):
    text = manifest.read_text(errors="ignore")
    package = re.search(r"^\[package\]$(.*?)(?=^\[|\Z)", text, re.M | re.S)
    if package:
        CRATES |= set(re.findall(r'^name\s*=\s*"([^"]+)"', package.group(1), re.M))

# Which type owns which member. `Type::method` resolving *somewhere* in the
# workspace is a weak claim: `DeviceStore::revoke` passed the lower-case scan
# because `revoke` is real, on `DelegatedCredentialStore`. The reader is sent
# to a method the type does not have, which is the same dead end as an
# invented name. So attribute members to the type or trait that declares them,
# and let a trait's members flow to its implementors.
OWNS = collections.defaultdict(set)
IMPLS = collections.defaultdict(set)
# A type that dereferences to another answers that type's methods too, as a
# call on it does: `AuthSession::session_key` is `ReadOnlySession`'s.
DEREFS = {}
DEREF_TARGET = re.compile(r"\btype\s+Target\s*=\s*(?:\w+::)*([A-Z]\w*)")
HEAD = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:unsafe\s+)?"
    r"(?:trait\s+(?P<tname>[A-Z]\w*)"
    r"|impl(?:<[^>]*>)?\s+(?:(?P<tr>[A-Za-z_][\w:]*(?:<[^>]*>)?)\s+for\s+)?"
    r"(?P<ity>(?:\w+::)*[A-Z]\w*))"
)
TYPE_DECL = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum)\s+([A-Z]\w*)")
DERIVE = re.compile(r"#\[derive\(([^)]*)\)\]")
MEMBER = re.compile(
    r"^\s+(?:pub(?:\([^)]*\))?\s+)?(?:default\s+)?"
    r"(?:const\s+|async\s+|unsafe\s+|extern\s+\"[^\"]*\"\s+)*fn\s+([a-z_]\w*)"
    r"|^\s+(?:pub(?:\([^)]*\))?\s+)?([a-z_]\w*)\s*:\s*[A-Za-z_&<\[(]"
    r"|^\s+(?:pub(?:\([^)]*\))?\s+)?const\s+([A-Z_][A-Z0-9_]*)"
)

# A line's code, for counting its braces: a brace in a comment, a string or
# a char literal opens or closes nothing. A doc comment that writes a prefix
# beginning with `}` ended the impl block it stood in, and the members after
# it went unattributed.
NOT_CODE = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])\'|//.*$')


def code_of(line):
    return NOT_CODE.sub("", line)


for f in RS:
    lines = f.read_text(errors="ignore").splitlines()
    code = [code_of(line) for line in lines]
    i = 0
    derives = set()
    while i < len(lines):
        line = lines[i]
        d = DERIVE.search(line)
        if d:
            derives |= {t.strip().split("::")[-1] for t in d.group(1).split(",") if t.strip()}
            i += 1
            continue
        head, decl = HEAD.match(line), TYPE_DECL.match(line)
        if not (head or decl):
            if line.strip() and not line.lstrip().startswith(("//", "#[")):
                derives = set()
            i += 1
            continue
        if head:
            owner = (head.group("tname") or head.group("ity")).split("::")[-1]
            impl_of = (head.group("tr") or "").split("::")[-1].split("<")[0]
            if impl_of:
                IMPLS[owner].add(impl_of)
        else:
            owner = decl.group(1)
        IMPLS[owner] |= derives
        derives = set()
        # Walk to the body's opening brace, past a multi-line `where`. A `;`
        # first means the item has no body (a bare `struct Foo;`).
        j = i
        while j < len(lines) and "{" not in code[j]:
            if lines[j].rstrip().endswith(";"):
                break
            j += 1
        if j >= len(lines) or "{" not in code[j]:
            i += 1
            continue
        depth = code[j].count("{") - code[j].count("}")
        j += 1
        while j < len(lines) and depth > 0:
            target = DEREF_TARGET.search(code[j]) if head and impl_of == "Deref" else None
            if target:
                DEREFS[owner] = target.group(1)
            member = MEMBER.match(lines[j])
            if member:
                name = member.group(1) or member.group(2) or member.group(3)
                if name:
                    OWNS[owner].add(name)
            depth += code[j].count("{") - code[j].count("}")
            j += 1
        i = j

for ty, traits in list(IMPLS.items()):
    for tr in traits:
        OWNS[ty] |= OWNS.get(tr, set())
for ty, target in DEREFS.items():
    OWNS[ty] |= OWNS.get(target, set())
ENUMERABLE = {t for t in OWNS if OWNS[t]}

# Members that arrive from a derive or from a trait declared outside this
# workspace. Their definitions are not here to read, so they are not judged.
EXTERNAL_MEMBERS = {
    "clone", "fmt", "default", "deserialize", "serialize", "eq", "ne", "hash",
    "cmp", "partial_cmp", "drop", "from", "into", "try_from", "try_into",
    "next", "poll", "poll_ready", "call", "as_ref", "as_mut", "deref",
    "deref_mut", "borrow", "borrow_mut", "to_string", "from_str", "source",
    "to_owned", "extend", "len", "is_empty", "iter", "into_iter", "add",
    "sub", "mul", "div", "index", "zeroize",
}
owner_pat = re.compile(r"`([A-Z]\w*)::([a-z_]\w*)(?:\(\))?`")

# Declared signatures: where a fenced block declares a function the
# workspace also declares, the parameter-name sequences are compared
# (scripts/lib/rust_signatures.py says why).
REAL_SIGS = collections.defaultdict(list)
for f in RS:
    for fn, seqs in declared_signatures(f.read_text(errors="ignore")).items():
        REAL_SIGS[fn] += seqs

# From git for the same reason as the Rust sources above: `docs/book/` is
# generated output that is present locally and absent in a clean checkout,
# and a gate whose input depends on what happens to be on disk reports
# something different in CI than it does here.
docs = [p for p in tracked("docs/*.md") if "docs/book/" not in str(p)]
# The pages beside the book (the header says why CHANGELOG.md is not one).
docs += [p for p in tracked("*README.md") if not str(p).startswith("docs/")]
docs += tracked("SECURITY.md") + tracked("CONTRIBUTING.md")
# A name inside backticks, allowing a trailing path, call or generic:
# `Foo`, `Foo::bar()`, `Foo<T>`. Without the tail, `TestSuite::default()`
# slips past, which is how a fabricated test harness survived a sweep.
pat = re.compile(r"`([A-Z][A-Za-z0-9]*(?:[A-Z][A-Za-z0-9]*)+)(?:::[a-z_]+\(?\)?|<[^`]*>)?`")

# `use axess...::{A, B}` inside a fenced block. More precise than the
# backtick scan and, unlike it, this reaches into code: every Rust block of
# the book is ```rust,ignore, so an import that cannot resolve is
# invisible to every other gate. The getting-started tutorial imported
# `InMemorySessionStore` for exactly that reason.
use_pat = re.compile(r"use\s+axess[A-Za-z_]*(?:::[a-z_]+)*::\{?([^;]*)")

# `Type::Variant` in backticks. The backtick pattern above cannot see the
# variant: its optional tail is `::lower_case()` or `<T>`, so a CamelCase
# tail makes the whole reference fail to match and the mention is skipped
# entirely. That is how `MtlsError::MalformedSpiffeId` and
# `MtlsError::TrustDomainMismatch`, neither of which has ever been a
# variant of that enum, survived a sweep that was looking for exactly
# this. An error a reader is told to match on is worth as much as a type.
variant_pat = re.compile(
    r"`([A-Z][A-Za-z0-9]*)::([A-Z][A-Za-z0-9]*)(?:\([^`]*\)|\s*\{[^`]*\})?`"
)

# CamelCase written as code inside a fenced Rust block, rather than in
# backticks. The `use` scan above reaches into those blocks for imports
# only, which leaves every type named in the body of an example invisible:
# a `let config = OutboundOAuthConfig { .. }` or a
# `client: &CachedOutboundOAuthClient` is as fabricated as a bad import
# and rather more likely to be copied. Two humps are required, as in the
# backtick pattern, so `Ok`, `Some`, `Vec` and friends stay out.
# `Type::method()`, `method()`, `Type::field`. The parens or the `Type::`
# prefix are what make it unambiguously code rather than an English word in
# backticks, which is why a bare `foo` is not checked.
method_pat = re.compile(
    r"`(?:[A-Z][A-Za-z0-9]*(?:::[A-Za-z0-9_]+)*::)?([a-z_][a-z0-9_]*)\(\)`"
    r"|`[A-Z][A-Za-z0-9]*::([a-z_][a-z0-9_]*)`"
)

# A cargo feature, recognised by the word "feature" beside it.
feature_pat = re.compile(
    r"features?\s+`([a-z0-9][a-z0-9_-]*)`|`([a-z0-9][a-z0-9_-]*)`\s+feature"
)

FENCE = re.compile(r"^\s*```+\s*([A-Za-z0-9_,+-]*)")
code_pat = re.compile(r"\b([A-Z][A-Za-z0-9]*(?:[A-Z][A-Za-z0-9]*)+)\b")
STRING = re.compile(r"\"(?:[^\"\\]|\\.)*\"")
LINE_COMMENT = re.compile(r"//.*$")


def code_names(line):
    """CamelCase in the executable part of a line of an example.

    Strings and trailing comments are prose: `// VPN range` and
    `.expect("cert has a CN")` are English, and scanning them reports
    `VPN` and `CN` as undefined types. Strings go first so a `//` inside
    a URL does not truncate the line.
    """
    return code_pat.findall(LINE_COMMENT.sub("", STRING.sub('""', line)))

checked = 0
missing = collections.defaultdict(list)
# A chapter's examples routinely name the *adopter's* types: the
# `DocumentRow` a Cedar provider loads, the `AppEntityProvider` an adopter
# writes. Those are not ours to define, and listing each one in ALLOW would
# turn a provenance claim into a mute button. Instead, treat a name the
# chapter itself declares as locally defined: if the prose shows
# `struct DocumentRow` or `impl AppEntityProvider`, the reader has the
# definition in front of them and the name is answered.
local_pat = re.compile(
    r"\b(?:struct|enum|trait|type|union)\s+([A-Z][A-Za-z0-9]*)"
    r"|\bimpl(?:<[^>]*>)?\s+(?:[A-Za-z0-9_:<>, ]+?\s+for\s+)?([A-Z][A-Za-z0-9]*)"
    r"|\bdefine_id!\(\s*(?:pub\s+)?([A-Z][A-Za-z0-9]*)"
)
# So is a free function (no `self`) a Rust block defines, unindented and
# with its body: that block's declarations of the name are its own, and are
# not compared with a workspace function of the same name. Unindented is
# measured against the block's own indentation, which a block inside a list
# item carries on every line.
local_fn_pat = re.compile(
    r"^(?:pub(?:\([^)]*\))?\s+)?(?:(?:const|async|unsafe)\s+)*fn\s+([a-z_]\w*)[^;{]*\{",
    re.M,
)

# The names the facade's crate root exports: a name a block imports from
# the root of `axess` must be one of them (scripts/lib/facade_root.py says
# why). None when there is no facade or a glob at its root leaves them open.
FACADE = [p for p in tracked("axess/src/lib.rs")]
FACADE_ROOT = root_names(FACADE[0].read_text(errors="ignore")) if FACADE else None


def check_block(doc, start_line, body):
    """Compare every function the block declares, and every name it imports
    from the facade's root, against the workspace."""
    global checked
    if FACADE_ROOT is not None:
        for line, name in root_imports(body):
            if name in ALLOW or name in REMOVED or name in REMOVED_RECENTLY:
                continue
            checked += 1
            if name not in FACADE_ROOT:
                missing[f"axess::{name}"].append(f"{doc}:{start_line + 1 + line}")
    local_fns = set(local_fn_pat.findall(textwrap.dedent(body)))
    for fn, seqs in declared_signatures(body).items():
        if fn not in REAL_SIGS or fn in ALLOW:
            continue
        real = REAL_SIGS[fn]
        # Nothing to compare against if every real variant is unparseable.
        if all("?" in r for r in real):
            continue
        for seq in seqs:
            if "?" in seq or (fn in local_fns and seq[:1] != ["self"]):
                continue
            checked += 1
            if not any(seq == r for r in real):
                shown = ", ".join(real[0])
                missing[f"{fn}({', '.join(seq)}), declared as ({shown})"].append(
                    f"{doc}:{start_line}"
                )


removed_taught, handoffs = collections.defaultdict(list), collections.defaultdict(list)
for d in docs:
    text = d.read_text(errors="ignore")
    local = {g for match in local_pat.findall(text) for g in match if g}
    migration = str(d).startswith(MIGRATING)
    if str(d).startswith("docs/") and not migration:
        handoffs[str(d)] = request_handoffs.sites(text)
    in_rust_block = False
    block, block_start = [], 0
    for i, line in enumerate(text.splitlines(), 1):
        fence = FENCE.match(line)
        if fence:
            if in_rust_block:
                check_block(d, block_start, "\n".join(block))
            block, block_start = [], i
            # An opening fence carries a language, a closing one does not,
            # so a bare ``` always leaves the block.
            lang = fence.group(1).split(",")[0]
            in_rust_block = (not in_rust_block) and lang == "rust"
            continue
        if in_rust_block:
            block.append(line)
        if not migration:
            for entry in taught_on_page(line, in_rust_block, REMOVED_RECENTLY, CRATE_ENTRIES):
                removed_taught[entry].append(f"{d}:{i}")
        names = [m.group(1) for m in pat.finditer(line)]
        for m in variant_pat.finditer(line):
            if f"{m.group(1)}::{m.group(2)}" not in REMOVED_RECENTLY:
                names += [m.group(1), m.group(2)]
        for m in use_pat.finditer(line):
            names += re.findall(r"\b([A-Z][A-Za-z0-9]*)\b", m.group(1))
        if in_rust_block:
            names += code_names(line)
        for name in names:
            if name in ALLOW or name in local or name in REMOVED or name in REMOVED_RECENTLY:
                continue
            checked += 1
            if name not in defined:
                missing[name].append(f"{d}:{i}")

        for m in method_pat.finditer(line):
            name = m.group(1) or m.group(2)
            # A reference that holds a name of REMOVED_RECENTLY is judged by that set's rule.
            if name in ALLOW or name in local or name in REMOVED or holds_any(m.group(0), REMOVED_RECENTLY):
                continue
            checked += 1
            if name not in lower_defined:
                missing[name].append(f"{d}:{i}")

        for m in owner_pat.finditer(line):
            ty, member = m.group(1), m.group(2)
            if ty not in ENUMERABLE or member in EXTERNAL_MEMBERS or ty in ALLOW or f"{ty}::{member}" in ALLOW:
                continue
            if f"{ty}::{member}" in REMOVED or f"{ty}::{member}" in REMOVED_RECENTLY:
                continue
            checked += 1
            if member not in OWNS[ty]:
                missing[f"{ty}::{member}"].append(f"{d}:{i}")

        for m in feature_pat.finditer(line):
            name = m.group(1) or m.group(2)
            crates_features = m.group(2) in CRATES and line[m.end() : m.end() + 1] == "s"
            if name in ALLOW or name in REMOVED or name in REMOVED_RECENTLY or crates_features:
                continue
            checked += 1
            if name not in FEATURES:
                missing[name].append(f"{d}:{i}")


# The doc comments the library crates publish.
if REMOVED_RECENTLY:
    manifests = [str(m) for m in tracked("*Cargo.toml")]
    sources = library_sources({str(p) for p in RS}, manifests)
    texts = {p: pathlib.Path(p).read_text(errors="ignore") for p in sources}
    for entry, sites in taught_in_doc_comments(texts, REMOVED_RECENTLY).items():
        removed_taught[entry] += sites

# An empty result over an empty search space proves nothing, so say how
# much was looked at. A scan that stops finding identifiers is a broken
# scan, not a clean book.
if checked < FLOOR:
    print(
        f"check-doc-identifiers: only {checked} identifiers scanned across "
        f"{len(docs)} pages; the scan is not reaching the docs.",
        file=sys.stderr,
    )
    sys.exit(2)

if removed_taught:
    print("\n".join(report(removed_taught, MIGRATING)), file=sys.stderr)

handoff_faults = request_handoffs.faults(handoffs, HANDOFF_ALLOW, {str(p) for p in docs})
if handoff_faults:
    print("\n".join(request_handoffs.report(handoff_faults)), file=sys.stderr)
if missing:
    total = sum(len(v) for v in missing.values())
    print(
        f"ERROR: {len(missing)} identifier(s) named in the book do not exist "
        f"in the workspace ({total} mention(s), {checked} scanned):\n",
        file=sys.stderr,
    )
    for name in sorted(missing):
        print(f"  {name}", file=sys.stderr)
        for site in missing[name][:3]:
            print(f"      {site}", file=sys.stderr)
    print(
        "\nEither the name is wrong (fix the chapter) or it is not ours to "
        "define (add it to ALLOW in this script, with the reason), or it "
        "is ours and deliberately removed and a migration section has to "
        "name it (add it to REMOVED_RECENTLY, or to REMOVED for an older release).",
        file=sys.stderr,
    )

if missing or removed_taught or handoff_faults:
    sys.exit(1)

print(f"check-doc-identifiers: {checked} identifiers across {len(docs)} pages, all resolve.")
PY
