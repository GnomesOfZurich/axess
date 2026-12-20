"""The minimum publish age at release: what scripts/check-publish-age.sh judges.

.cargo/config.toml sets a minimum publish age, and a crate packaged alone, as
`cargo publish -p` packages it, reads the workspace crates it depends on from
crates.io, where the release run put them minutes before. The release
workflow admits them with CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow on
each crate's own `cargo package` and `cargo publish`, and on nothing else.

The static read (`static ROOT [CONFIG]`) holds the workflows and local actions under
.github/ and the shell blocks of the two release runbooks to that. Whenever
the configuration sets a minimum publish age:

1. a `cargo publish` that is not a dry run, and a `cargo package` that packages
   one crate alone (no `--workspace`, `--all` or `--list`), carry the exact
   assignment CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow before `cargo`,
   written as it stands here, and `--locked` (or `--frozen`);
2. a `--workspace` or `--all` package or publish carries no exemption: there
   the crates read one another from the packages cargo makes in the same run;
3. in a workflow or local action, the exemption, the age settings
   (CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE, CARGO_REGISTRIES_*_MIN_PUBLISH_AGE)
   and their `--config` keys stand nowhere else: no key of an `env:` mapping,
   no word that assigns one (a bare assignment, `export`, `env`, a line written
   to $GITHUB_ENV), no other command's prefix, no `--config` value;
4. what cannot be read is refused: a YAML file, a script with a problem the
   shell reader reports, a fenced block that does not close;
5. at least one workflow publishes a crate, so the check never passes on
   nothing.
The runbooks are held to rules 1 and 2. A repository script a workflow runs is
not read: the publish job runs none (scripts/check-workflow-pins.sh refuses
one beside the OIDC permission), so every upload is in the workflow text.

The other subcommands are the judges of the probe, which packages each crate
of the last release against crates.io (scripts/check-publish-age.sh):
`members METADATA` lists the crates the workspace publishes, `held CRATE_FILE
CRATE VERSION MEMBER...` the members the lock packaged into a crate holds,
`too-new LOG NAME...` names the member cargo refused as too new, and
`lock-subset CRATE_FILE WORKSPACE_LOCK CRATE VERSION MEMBER...` holds the lock
packaged into a crate to the crate itself, the members at the release version
from crates.io, and entries of the workspace lock.
"""

import json
import os
import re
import sys
import tarfile
import tomllib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import shell_words  # noqa: E402
import workflow_yaml as yaml  # noqa: E402

EXEMPTION = "CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow"
NAMES = re.compile(r"CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE|CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE"
                   r"|CARGO_REGISTRIES_[A-Za-z0-9_]+_MIN_PUBLISH_AGE")
SETS = re.compile(r"(?:" + NAMES.pattern + r")\s*=")
KEYS = re.compile(r"incompatible-publish-age|min-publish-age")
ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(\[[^]]*\])?\+?=")
DECLARES = {"export", "declare", "typeset", "readonly", "local"}
# cargo's own options before the subcommand, and those that take a value.
GLOBAL_VALUED = {"--color", "--config", "-Z", "-C"}
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
DOCS = ("docs/project/publishing.md", "docs/production/release.md")
SHELL_INFO = {"bash", "sh", "shell", "console"}
TOO_NEW = re.compile(r"failed to select a version for the requirement `([A-Za-z0-9_-]+) = \"=?([^\"]+)\"`\s*\n"
                     r"\s*version (\S+) is too new \(")
COLOUR = re.compile(r"\x1b\[[0-9;]*m")


class Refused(Exception):
    pass


def printable(text, limit=300):
    """One line of printable ASCII, cut at `limit`."""
    return re.sub(r"[^\x20-\x7e]", " ", str(text))[:limit]


# The configuration.

def zero(value):
    """Whether an age setting admits every version: a count of zero."""
    m = re.match(r"\s*(\d+)", value) if isinstance(value, str) else None
    return bool(m) and int(m.group(1)) == 0


def cooldown(path):
    """The minimum publish age the cargo configuration at `path` sets, or None."""
    try:
        with open(path, "rb") as handle:
            config = tomllib.load(handle)
    except FileNotFoundError:
        return None
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise Refused("%s cannot be read: %s" % (path, printable(error)))
    registry = config.get("registry")
    age = registry.get("global-min-publish-age") if isinstance(registry, dict) else None
    if age is not None and not zero(age):
        return "registry.global-min-publish-age = %s" % printable(age)
    registries = config.get("registries")
    for name, table in sorted(registries.items()) if isinstance(registries, dict) else []:
        age = table.get("min-publish-age") if isinstance(table, dict) else None
        if age is not None and not zero(age):
            return "registries.%s.min-publish-age = %s" % (printable(name), printable(age))
    return None


# Commands.

def program(words):
    """(index of the program word, the assignment words before it)."""
    words = shell_words.opened(words)
    k = 0
    while k < len(words) and ASSIGNMENT.match(words[k].raw):
        k += 1
    return words, k


def cargo_command(words):
    """(assignments, subcommand or None, its arguments, every argument) when
    the command runs cargo, else None."""
    words, k = program(words)
    if k >= len(words):
        return None
    name = words[k].literal()
    if name is None or os.path.basename(name) != "cargo":
        return None
    args = words[k + 1:]
    j = 0
    while j < len(args):
        text = args[j].literal()
        if text is None:
            break
        if text.startswith("+") or (text.startswith("-") and "=" in text):
            j += 1
        elif text in GLOBAL_VALUED:
            j += 2
        elif text.startswith("-"):
            j += 1
        else:
            break
    sub = args[j].literal() if j < len(args) else None
    return words[:k], sub, args[j + 1:], args


def flags(args):
    return {a.literal() for a in args if a.literal() is not None}


def needs(sub, args):
    """Whether the command packages a crate alone against crates.io."""
    given = flags(args)
    if sub == "publish":
        return not given & {"--dry-run", "-n", "--workspace", "--all"}
    if sub == "package":
        return not given & {"--workspace", "--all", "--list", "-l"}
    return False


def whole(sub, args):
    return sub in ("publish", "package") and bool(flags(args) & {"--workspace", "--all"})


def config_values(args):
    """Every value cargo's `--config` is given among `args`."""
    out = []
    for k, word in enumerate(args):
        text = word.raw
        if text == "--config" and k + 1 < len(args):
            out.append(args[k + 1].raw)
        elif text.startswith("--config="):
            out.append(text[len("--config="):])
    return out


def judge_command(command, where, docs, refuse):
    """Rules 1 to 3 for one command; True when it needs the exemption."""
    cargo = cargo_command(command.words)
    line = "%s:%d" % (where, command.line)
    need = cargo is not None and needs(cargo[1], cargo[2])
    judged = set()
    if cargo is not None:
        assignments, sub, rest, every = cargo
        held = any(w.bare() == EXEMPTION for w in assignments)
        if need and not held:
            refuse("%s: cargo %s packages a crate alone, reading the workspace crates it depends on from "
                   "crates.io, without %s before cargo: the minimum publish age refuses a crate published "
                   "minutes before" % (line, sub, EXEMPTION))
        if need and not flags(every) & {"--locked", "--frozen"}:
            refuse("%s: cargo %s packages a crate alone without --locked, so the lock it packages may change"
                   % (line, sub))
        if held and whole(sub, rest):
            refuse("%s: cargo %s --workspace carries %s: packaged together the crates read one another "
                   "from the packages of the same run, so it admits nothing and stands only where needed"
                   % (line, sub, EXEMPTION))
            judged.update(id(w) for w in assignments if w.bare() == EXEMPTION)
        elif held and need:
            judged.update(id(w) for w in assignments if w.bare() == EXEMPTION)
        if not docs:
            for value in config_values(every):
                if KEYS.search(value):
                    refuse("%s: a --config value sets the publish age or its exemption: %s"
                           % (line, printable(value, 120)))
    if docs:
        return need
    words, k = program(command.words)
    declares = k < len(words) and words[k].literal() in DECLARES
    for word in command.words:
        if id(word) in judged:
            continue
        if SETS.search(word.raw) or (declares and NAMES.fullmatch(word.literal() or "")):
            refuse("%s: %s is set outside the crate-by-crate cargo package and cargo publish: %s"
                   % (line, NAMES.search(word.raw).group(0), printable(word.raw, 120)))
    return need


def judge_script(text, line_of, where, refuse, docs=False):
    """Every command of a script; how many need the exemption. A runbook
    block holds placeholders (`<repository-id>`) the shell cannot read, so
    there a problem refuses only a block that runs cargo."""
    lexed = shell_words.lex(text, line_of)
    for line, message in lexed.problems:
        if not docs or re.search(r"\bcargo\b", text):
            refuse("%s:%d: a script this check cannot read: %s" % (where, line, printable(message)))
    return sum(judge_command(c, where, docs, refuse) for c in lexed.commands)


def line_index(text, first=1):
    starts = [m.end() for m in re.finditer("\n", text)]

    def line_of(offset):
        return first + sum(1 for s in starts if s <= offset)
    return line_of


# Files.

def yaml_files(root):
    out = []
    for sub in (".github/workflows", ".github/actions"):
        base = os.path.join(root, sub)
        for directory, _, names in sorted(os.walk(base)):
            for name in sorted(names):
                if name.endswith((".yml", ".yaml")):
                    out.append(os.path.relpath(os.path.join(directory, name), root))
    return out


def judge_yaml(root, path, refuse):
    try:
        doc = yaml.read(open(os.path.join(root, path), encoding="utf-8").read())
    except yaml.Refusal as error:
        refuse("%s:%d: YAML this check cannot read: %s" % (path, error.line, printable(error.message)))
        return 0
    except (OSError, UnicodeDecodeError) as error:
        refuse("%s: cannot be read: %s" % (path, printable(error)))
        return 0
    count = 0
    for node in yaml.walk(doc):
        if not isinstance(node, yaml.Mapping):
            continue
        env = node.get("env")
        if isinstance(env, yaml.Mapping):
            for key, _ in env.pairs:
                if NAMES.fullmatch(key.value or ""):
                    refuse("%s:%d: %s is set in an env: mapping, so every command under it takes it"
                           % (path, key.line, key.value))
        run = node.get("run")
        if isinstance(run, yaml.Scalar):
            count += judge_script(run.value, run.line_at, path, refuse)
    return count


def fenced_blocks(text, path, refuse):
    """(info, body, first line of the body) of each fenced block."""
    out, lines, k = [], text.split("\n"), 0
    while k < len(lines):
        m = re.match(r"^\s{0,3}(`{3,}|~{3,})\s*([^`\s]*)", lines[k])
        if not m:
            k += 1
            continue
        fence, info, start = m.group(1), m.group(2).lower(), k
        k += 1
        while k < len(lines) and not re.match(r"^\s{0,3}" + re.escape(fence[0]) + "{%d,}\\s*$" % len(fence), lines[k]):
            k += 1
        if k >= len(lines):
            refuse("%s:%d: a fenced block that does not close" % (path, start + 1))
            return out
        out.append((info, "\n".join(lines[start + 1:k]), start + 2))
        k += 1
    return out


def judge_docs(root, path, refuse):
    try:
        text = open(os.path.join(root, path), encoding="utf-8").read()
    except FileNotFoundError:
        return
    for info, body, first in fenced_blocks(text, path, refuse):
        if info not in SHELL_INFO:
            continue
        if info == "console":
            body = "\n".join(line[2:] if line.startswith("$ ") else "" for line in body.split("\n"))
        judge_script(body, line_index(body, first), path, refuse, docs=True)


def read_root(root, config=None):
    """(what the configuration sets, how many workflow commands need the
    exemption, refusals). `config`: the cargo configuration to read in place
    of the root's own."""
    refusals = []
    refuse = refusals.append
    try:
        age = cooldown(config or os.path.join(root, ".cargo", "config.toml"))
    except Refused as error:
        return None, 0, [str(error)]
    if age is None:
        return None, 0, []
    count = sum(judge_yaml(root, path, refuse) for path in yaml_files(root))
    for path in DOCS:
        judge_docs(root, path, refuse)
    if count == 0:
        refuse("no workflow publishes a crate, so the check held nothing")
    return age, count, refusals


# The probe's judges.

def members(metadata):
    """(name, version) of each workspace member that is published."""
    data = json.loads(metadata)
    out = []
    for package in data.get("packages", []):
        if package.get("id") in data.get("workspace_members", []) and package.get("publish") != []:
            out.append((package["name"], package["version"]))
    return out


def too_new(log, names):
    """The member of `names` cargo refused as too new in `log`, or None."""
    for m in TOO_NEW.finditer(COLOUR.sub("", log)):
        if m.group(1) in names:
            return m.group(1)
    return None


def lock_entries(text):
    lock = tomllib.loads(text)
    return [(p.get("name"), p.get("version"), p.get("source"), p.get("checksum")) for p in lock.get("package", [])]


def packaged_lock(crate_file, crate, version):
    """The Cargo.lock packaged into a .crate file."""
    with tarfile.open(crate_file, "r:gz") as archive:
        member = archive.extractfile("%s-%s/Cargo.lock" % (crate, version))
        if member is None:
            raise Refused("%s holds no Cargo.lock" % crate_file)
        return member.read().decode("utf-8")


def lock_subset(packaged, workspace, crate, version, names):
    """Refusals: entries of a packaged lock that are neither the crate, a
    member at `version` from crates.io, nor an entry of the workspace lock."""
    held = set(lock_entries(workspace))
    out = []
    for name, vers, source, checksum in lock_entries(packaged):
        if name == crate and source is None and vers == version:
            continue
        if name in names:
            if vers != version or source != REGISTRY:
                out.append("%s %s from %s: a workspace crate at another version or from another source"
                           % (name, vers, source))
            continue
        if (name, vers, source, checksum) not in held:
            out.append("%s %s from %s: not an entry of the workspace's Cargo.lock" % (name, vers, source))
    return out


def main(argv):
    if len(argv) in (2, 3) and argv[0] == "static":
        age, count, refusals = read_root(argv[1], argv[2] if len(argv) == 3 else None)
        for refusal in refusals:
            print("REFUSED: " + refusal, file=sys.stderr)
        if refusals:
            return 1
        if age is None:
            print("OK: .cargo/config.toml sets no minimum publish age, so no command needs the exemption.")
        else:
            print("OK: %s, and each of the %d crate-by-crate cargo package and cargo publish commands of the "
                  "workflows carries %s and --locked, which stands nowhere else." % (age, count, EXEMPTION))
        return 0
    if len(argv) == 2 and argv[0] == "members":
        for name, version in members(open(argv[1], encoding="utf-8").read()):
            print(name, version)
        return 0
    if len(argv) >= 3 and argv[0] == "too-new":
        found = too_new(open(argv[1], encoding="utf-8", errors="replace").read(), argv[2:])
        if found:
            print(found)
        return 0 if found else 1
    if len(argv) >= 4 and argv[0] == "held":
        try:
            entries = lock_entries(packaged_lock(argv[1], argv[2], argv[3]))
        except (OSError, KeyError, tarfile.TarError, tomllib.TOMLDecodeError, Refused) as error:
            print("the packaged lock cannot be read: %s" % printable(error), file=sys.stderr)
            return 1
        print(" ".join(sorted({n for n, _, _, _ in entries if n in argv[4:] and n != argv[2]})))
        return 0
    if len(argv) >= 5 and argv[0] == "lock-subset":
        try:
            packaged = packaged_lock(argv[1], argv[3], argv[4])
            refusals = lock_subset(packaged, open(argv[2], encoding="utf-8").read(), argv[3], argv[4], set(argv[5:]))
        except (OSError, KeyError, tarfile.TarError, tomllib.TOMLDecodeError, Refused) as error:
            refusals = ["the packaged lock cannot be read: %s" % printable(error)]
        for refusal in refusals:
            print(refusal)
        return 1 if refusals else 0
    print("usage: publish_age.py static ROOT [CONFIG] | members METADATA | held CRATE_FILE CRATE VERSION MEMBER... | "
          "too-new LOG NAME... | lock-subset CRATE_FILE WORKSPACE_LOCK CRATE VERSION MEMBER...", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
