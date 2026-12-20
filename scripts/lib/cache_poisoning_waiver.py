"""What zizmor.yml's cache-poisoning waiver rests on, held as rules.

Used by scripts/check-cache-poisoning-waiver.sh, whose header says why the
waiver stands and what each rule holds. `findings(root)` reads the tree at
`root` and returns (path, line, message) for each rule that does not hold,
with `line` None where the finding is about a file as a whole, and a
summary of what it read.
"""

import os
import re

import shell_scripts
import shell_words
import workflow_cargo
import workflow_expressions as expressions
import workflow_release
import workflow_yaml as yaml

WORKFLOWS = ".github/workflows"
WAIVABLE = ("ci.yml", "mutants.yml", "hardening.yml")
RELEASE = "release.yml"
# The job of release.yml that refuses a run for any ref but a release tag.
TAG_CHECK_JOB = "verify"
TAG_GUARD = "!startsWith(github.ref,'refs/tags/')"
ENTRY = re.compile(r"(?P<file>[^:]+)(:[0-9]+(:[0-9]+)?)?")
ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
# Words that run the command after them.
WRAPPERS = {"env", "sudo", "command", "exec", "nice", "time"}
# The subcommands that publish or release, by program.
PUBLISHING = {
    "cargo": {"publish", "login", "owner", "yank"},
    "git": {"push", "tag"},
    "gh": {"release"},
    "npm": {"publish"}, "pnpm": {"publish"}, "yarn": {"publish"},
    "docker": {"push"}, "podman": {"push"},
    "twine": {"upload"},
}
# Flags of those programs, before the subcommand, that take the next word.
VALUE_FLAGS = {
    "cargo": workflow_cargo.CARGO_VALUE_FLAGS,
    "git": {"-C", "-c", "--git-dir", "--work-tree", "--namespace"},
    "gh": {"-R", "--repo"},
}
PUBLISH_ACTIONS = {"rust-lang/crates-io-auth-action"}
# Actions that restore a cache whatever their inputs say. With the two sets
# below they hold every action zizmor 1.33.1's cache-poisoning audit knows
# to cache by default or with no way to turn it off; one it knows to cache
# only when an input other than `cache` asks is in none of them, and is
# refused as an action the check does not know.
CACHE_ACTIONS = {
    "actions/cache", "swatinem/rust-cache", "mozilla-actions/sccache-action",
    "nix-community/cache-nix-action", "awalsh128/cache-apt-pkgs-action",
    "oven-sh/setup-bun", "gradle/actions/setup-gradle", "ramsey/composer-install",
}
# Actions that restore a cache unless their `cache` input says not to.
CACHE_BY_DEFAULT = {"actions/setup-go", "actions-rust-lang/setup-rust-toolchain", "jdx/mise-action"}
# The actions of scripts/lib/workflow_actions.txt that restore no cache.
# Any other action where release.yml reaches is refused, so an action added
# to that list and used there is read for a cache before it passes.
NO_CACHE = {
    "actions/checkout", "actions/upload-artifact", "actions/download-artifact",
    "actions/attest-build-provenance", "actions/configure-pages",
    "actions/upload-pages-artifact", "actions/deploy-pages", "dtolnay/rust-toolchain",
}


class Findings:
    def __init__(self, root):
        self.root = root
        self.out = []
        self.read = {}
        self.visited = set()

    def add(self, path, line, message):
        self.out.append((path, line, message))

    def resolve(self, path):
        """A local action's metadata file as it is written: action.yml, or
        action.yaml when only that is there."""
        if path.endswith("/action.yml") and not os.path.isfile(os.path.join(self.root, path)):
            other = path[:-len("yml")] + "yaml"
            if os.path.isfile(os.path.join(self.root, other)):
                return other
        return path

    def doc(self, path, missing):
        """The document at `path`, read once; None, with a finding, when it
        is not there or the reader refuses it."""
        if path in self.read:
            return self.read[path]
        self.read[path] = None
        full = os.path.join(self.root, path)
        if not os.path.isfile(full):
            self.add(path, None, missing)
            return None
        try:
            with open(full, encoding="utf-8") as f:
                self.read[path] = yaml.read(f.read())
        except yaml.Refusal as err:
            self.add(path, err.line, f"the YAML cannot be read: {err.message}")
        except (OSError, UnicodeDecodeError) as err:
            self.add(path, None, f"cannot be read: {err}")
        return self.read[path]


def scalar(node):
    return node.value if isinstance(node, yaml.Scalar) else None


def jobs_of(doc):
    jobs = doc.get("jobs") if isinstance(doc, yaml.Mapping) else None
    return [(key.value, job) for key, job in jobs.pairs if isinstance(job, yaml.Mapping)] \
        if isinstance(jobs, yaml.Mapping) else []


def steps_of(node):
    steps = node.get("steps") if isinstance(node, yaml.Mapping) else None
    return [s for s in steps.items if isinstance(s, yaml.Mapping)] if isinstance(steps, yaml.Sequence) else []


def action_name(uses):
    """`owner/repo[/path]` of a `uses:` value, lower case, its ref dropped."""
    return uses.split("@", 1)[0].strip().lower()


def local_target(uses):
    """The path from the root a local `uses:` names, the action's metadata
    file for an action; None for a remote one."""
    if not uses.startswith("./"):
        return None
    path = os.path.normpath(uses[2:]).replace(os.sep, "/")
    if path.endswith((".yml", ".yaml")):
        return path
    return path + "/action.yml"


# ── The waiver ─────────────────────────────────────────────────────

def waived(f):
    """The workflows zizmor.yml waives cache-poisoning for."""
    doc = f.doc("zizmor.yml", "no zizmor.yml at the root")
    if doc is None:
        return []
    rules = doc.get("rules") if isinstance(doc, yaml.Mapping) else None
    rule = rules.get("cache-poisoning") if isinstance(rules, yaml.Mapping) else None
    if rule is None:
        return []
    if not isinstance(rule, yaml.Mapping):
        f.add("zizmor.yml", rule.line, "the cache-poisoning rule is not a mapping")
        return []
    files = []
    for key, value in rule.pairs:
        if key.value == "disable":
            if scalar(value) != "false":
                f.add("zizmor.yml", key.line, "the cache-poisoning rule disables the audit in every workflow, release.yml included")
            continue
        if key.value != "ignore":
            f.add("zizmor.yml", key.line, f"the cache-poisoning rule holds `{key.value}`; the waiver is an `ignore` list alone")
            continue
        if not isinstance(value, yaml.Sequence):
            f.add("zizmor.yml", value.line, "the cache-poisoning `ignore` is not a list")
            continue
        for item in value.items:
            m = ENTRY.fullmatch(scalar(item) or "")
            name = m.group("file") if m else scalar(item) or "a value that is not text"
            if not m or name not in WAIVABLE:
                f.add("zizmor.yml", item.line,
                      f"the cache-poisoning waiver covers {', '.join(WAIVABLE[:-1])} and {WAIVABLE[-1]} alone, not {name}")
            elif name not in files:
                files.append(name)
    return files


# ── A waived workflow ──────────────────────────────────────────────

def foreign_secret(expression):
    """Whether one expression names a secret other than GITHUB_TOKEN."""
    toks = expressions.tokens(expression)
    for k, (kind, text) in enumerate(toks):
        if kind != "name" or text.lower() != "secrets":
            continue
        if k > 0 and toks[k - 1] == ("op", "."):
            continue
        if k + 1 < len(toks) and toks[k + 1] == ("op", "("):
            continue
        after = [(a, b.upper()) for a, b in toks[k + 1:k + 4]]
        if after[:2] == [("op", "."), ("name", "GITHUB_TOKEN")]:
            continue
        if after == [("op", "["), ("string", "'GITHUB_TOKEN'"), ("op", "]")]:
            continue
        return True
    return False


def permission_problem(node):
    """What lets the GITHUB_TOKEN write under one `permissions:`, or None."""
    if isinstance(node, yaml.Scalar):
        if node.value == "read-all" and node.style != "null":
            return None
        return node.value if node.style != "null" else "no value, which leaves the default"
    if isinstance(node, yaml.Mapping):
        for key, value in node.pairs:
            if scalar(value) not in ("read", "none"):
                return f"{key.value}: {scalar(value) or 'a value that is not text'}"
        return None
    return "a value that is not text or a mapping"


def subcommand(program, words):
    """The first word after the program that is not one of its flags."""
    flags = VALUE_FLAGS.get(program, set())
    skip = False
    for word in words:
        text = word.literal()
        if skip:
            skip = False
            continue
        if text is None:
            return None
        if text in flags:
            skip = True
            continue
        if text.startswith(("-", "+")):
            continue
        return text
    return None


def publish_steps(script):
    """(line, what) of each publish or release command of a script."""
    out = []
    for command in script.commands:
        words = list(command.words)
        for word in words:
            if workflow_release.names_tag_script(word):
                out.append((word.line, workflow_release.TAG_SCRIPT))
        while words and (ASSIGNMENT.match(words[0].literal() or "") or (words[0].literal() or "") in WRAPPERS):
            words.pop(0)
        if not words or words[0].literal() is None:
            continue
        program = os.path.basename(words[0].literal())
        rest = words[1:]
        sub = subcommand(program, rest)
        if sub is None or sub not in PUBLISHING.get(program, set()):
            continue
        if program == "cargo" and sub == "publish" and any(w.literal() in ("--dry-run", "-n") for w in rest):
            continue
        out.append((words[0].line, f"{program} {sub}"))
    return out


def publish_action(uses):
    name = action_name(uses)
    return name in PUBLISH_ACTIONS or "release" in name or "publish" in name


def waived_rules(f, path, doc, top):
    """The rules for a waived workflow, or for a local workflow or action it
    reaches, at `path`; `top` for the waived workflow itself."""
    if path in f.visited:
        return
    f.visited.add(path)
    if top and isinstance(doc, yaml.Mapping):
        perms = doc.get("permissions")
        if perms is None:
            f.add(path, None, "sets no top-level permissions, so its GITHUB_TOKEN takes the repository's default, which may write")
        elif permission_problem(perms):
            f.add(path, perms.line, f"the GITHUB_TOKEN may write ({permission_problem(perms)})")
    on = doc.get("on") if isinstance(doc, yaml.Mapping) else None
    call = on.get("workflow_call") if isinstance(on, yaml.Mapping) else None
    if isinstance(call, yaml.Mapping) and call.key("secrets") is not None:
        f.add(path, call.key("secrets").line, "declares secrets a calling workflow hands it")
    for _, job in jobs_of(doc):
        perms = job.get("permissions")
        if perms is not None and permission_problem(perms):
            f.add(path, perms.line, f"the GITHUB_TOKEN may write ({permission_problem(perms)})")
        if job.key("secrets") is not None:
            f.add(path, job.key("secrets").line, "hands secrets to the workflow it calls")
    for node in yaml.walk(doc):
        if isinstance(node, yaml.Scalar):
            try:
                for start, inner in expressions.spans(node.value):
                    if foreign_secret(inner):
                        f.add(path, node.line_at(start), "names a secret other than GITHUB_TOKEN")
            except expressions.Unreadable as err:
                f.add(path, node.line, f"an expression the check cannot read: {err}")
        if not isinstance(node, yaml.Mapping):
            continue
        uses = scalar(node.get("uses"))
        if uses is None:
            continue
        if publish_action(uses):
            f.add(path, node.get("uses").line, f"uses a publish or release action ({action_name(uses)})")
            continue
        target = local_target(uses)
        if target is not None:
            target = f.resolve(target)
            reached = f.doc(target, f"used from {path}, and not there")
            if reached is not None:
                waived_rules(f, target, reached, top=False)
    for run in shell_scripts.run_steps(doc):
        script = shell_words.lex(run.value, run.line_at)
        for line, message in script.problems:
            f.add(path, line, f"a script the check cannot read: {message}")
        for line, what in publish_steps(script):
            f.add(path, line, f"runs a publish or release step ({what})")


# ── release.yml ────────────────────────────────────────────────────

def cache_step(step):
    """What restores a cache in one step, or None."""
    uses = scalar(step.get("uses"))
    if uses is None:
        return None
    name = action_name(uses)
    if name in CACHE_ACTIONS or any(name.startswith(a + "/") for a in CACHE_ACTIONS):
        return name
    inputs = step.get("with")
    cache = scalar(inputs.get("cache")) if isinstance(inputs, yaml.Mapping) else None
    if name in CACHE_BY_DEFAULT and cache != "false":
        return f"{name}, which caches unless told not to"
    if cache is not None and cache.strip() not in ("", "false"):
        return f"{name} with cache"
    return None


def unknown_action(step):
    """The remote action of one step that the check does not know to
    restore no cache, or None. Read after `cache_step`, so an action that
    caches by default reaches here only told not to."""
    uses = scalar(step.get("uses"))
    if uses is None or local_target(uses) is not None:
        return None
    name = action_name(uses)
    return None if name in NO_CACHE or name in CACHE_BY_DEFAULT else name


def tag_guarded(step):
    return "".join(workflow_release.guard_text(step).split()) == TAG_GUARD


def release_steps(f, path, steps, job, guard_admitted, seen):
    """Each cache restored by `steps`, run in release.yml's job `job`, or by
    a local action they use. In a workflow release.yml calls, a step under
    the tag guard is skipped when `guard_admitted` says the guard holds."""
    for step in steps:
        if guard_admitted is not None and tag_guarded(step):
            if guard_admitted is not True:
                f.add(*guard_admitted)
            continue
        what = cache_step(step)
        if what:
            f.add(path, step.get("uses").line, f"restores a cache in release.yml's job {job} ({what})")
            continue
        unknown = unknown_action(step)
        if unknown:
            f.add(path, step.get("uses").line,
                  f"uses {unknown}, which the check does not know to restore no cache, in release.yml's job {job}")
            continue
        target = local_target(scalar(step.get("uses")) or "")
        target = f.resolve(target) if target is not None else None
        if target is not None and target not in seen:
            action = f.doc(target, f"used from {path}, and not there")
            runs = action.get("runs") if isinstance(action, yaml.Mapping) else None
            release_steps(f, target, steps_of(runs), job, guard_admitted, seen | {target})


def guard_holds(doc, key, job, path):
    """True when a run of release.yml's job `key` is always for a tag;
    otherwise the finding a tag guard under it meets."""
    on = doc.get("on")
    push = on.get("push") if isinstance(on, yaml.Mapping) else None
    triggers = {k.value for k, _ in on.pairs} if isinstance(on, yaml.Mapping) else set()
    push_keys = {k.value for k, _ in push.pairs} if isinstance(push, yaml.Mapping) else set()
    if triggers - {"push", "workflow_dispatch"} or push_keys != {"tags"}:
        return (path, on.line if on is not None else None,
                "release.yml is started by more than a tag push and a dispatch, so a run of it may be for a branch and the tag guard on a cache in what it calls does not hold")
    needs = job.get("needs")
    names = [scalar(needs)] if isinstance(needs, yaml.Scalar) else \
        [scalar(n) for n in needs.items] if isinstance(needs, yaml.Sequence) else []
    if TAG_CHECK_JOB not in names or doc.get("jobs").get(TAG_CHECK_JOB) is None:
        return (path, job.line, f"the job {key} runs before the tag check, so the tag guard on a cache in what it calls does not hold")
    return True


def release_calls(f, path, jobs, key, admitted, seen):
    """Each cache restored by `jobs`, of the workflow at `path` that
    release.yml's job `key` calls, or by a local workflow one of them calls
    in turn, to any depth. `seen` holds the workflows of this call chain, so
    a workflow that calls one above it is read once."""
    for _, inner in jobs:
        release_steps(f, path, steps_of(inner), key, admitted, frozenset())
        uses = scalar(inner.get("uses"))
        if uses is None:
            continue
        target = local_target(uses)
        if target is None:
            f.add(path, inner.get("uses").line,
                  f"calls a workflow of another repository, which the check cannot read, in release.yml's job {key}")
            continue
        if target in seen:
            continue
        release_calls(f, target, jobs_of(f.doc(target, f"called from {path}, and not there")),
                      key, admitted, seen | {target})


def release_rules(f):
    path = f"{WORKFLOWS}/{RELEASE}"
    doc = f.doc(path, "not there")
    if doc is None:
        return 0
    jobs = jobs_of(doc)
    for key, job in jobs:
        release_steps(f, path, steps_of(job), key, None, frozenset())
        uses = scalar(job.get("uses"))
        if uses is None:
            continue
        target = local_target(uses)
        if target is None:
            f.add(path, job.get("uses").line, f"the job {key} calls a workflow of another repository, which the check cannot read")
            continue
        release_calls(f, target, jobs_of(f.doc(target, f"called from {path}, and not there")),
                      key, guard_holds(doc, key, job, path), frozenset({target}))
    return len(jobs)


def findings(root):
    f = Findings(root)
    files = waived(f)
    for name in files:
        path = f"{WORKFLOWS}/{name}"
        if not os.path.isfile(os.path.join(root, path)):
            f.add(path, None, "the waiver names a workflow that is not there")
            continue
        doc = f.doc(path, "not there")
        if doc is not None:
            waived_rules(f, path, doc, top=True)
    jobs = release_rules(f)
    seen = set()
    unique = []
    for item in f.out:
        if item not in seen:
            seen.add(item)
            unique.append(item)
    return unique, files, jobs
