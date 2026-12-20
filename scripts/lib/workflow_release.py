"""The workflow that creates the release tag runs for main alone.

The header of scripts/check-workflow-pins.sh says what this holds and why
("The release tag"). A job runs scripts/tag-release.sh when a word of one of
its run steps names that file: by its path from the root, or by the path
after an expansion (`"$GITHUB_WORKSPACE/scripts/tag-release.sh"`). Such a
job carries `if: github.ref == 'refs/heads/main'`, written bare or as one
`${{ }}` expression, and its workflow's one trigger is a push to main.
"""

import os
import re

import shell_words
import workflow_yaml as yaml

TAG_SCRIPT = "scripts/tag-release.sh"
GUARD = "github.ref == 'refs/heads/main'"
ONLY = "a push to main is the only trigger, and the job runs for main alone (a failed run is re-run from the Actions page)"


def names_tag_script(word):
    """Whether a word names scripts/tag-release.sh."""
    text = word.literal()
    if text is None:
        text = word.tail()
        if not text.startswith("/"):
            return False
    path = os.path.normpath(text).replace(os.sep, "/")
    return path == TAG_SCRIPT or path.endswith("/" + TAG_SCRIPT)


def tag_script_line(job):
    """The first line of the job's run steps at which a word names the
    script, or None when none does."""
    steps = job.get("steps")
    for step in steps.items if isinstance(steps, yaml.Sequence) else []:
        run = step.get("run") if isinstance(step, yaml.Mapping) else None
        if not isinstance(run, yaml.Scalar):
            continue
        for command in shell_words.lex(run.value, run.line_at).commands:
            for word in command.words:
                if names_tag_script(word):
                    return word.line
    return None


def guard_text(job):
    """The job's `if:` as one line with its `${{ }}` taken off, or "none"."""
    guard = job.get("if")
    if guard is None:
        return "none"
    if not isinstance(guard, yaml.Scalar):
        return "not a single value"
    text = " ".join(guard.value.split())
    m = re.fullmatch(r"\$\{\{\s*(.*?)\s*\}\}", text)
    return m.group(1) if m else text


def trigger_problem(doc):
    """What the workflow runs on, when that is not a push to main alone."""
    on = doc.get("on")
    if isinstance(on, yaml.Scalar):
        names = [on.value]
    elif isinstance(on, yaml.Sequence):
        names = [n.value if isinstance(n, yaml.Scalar) else "a trigger that is not a name" for n in on.items]
    elif isinstance(on, yaml.Mapping):
        names = [k.value for k, _ in on.pairs]
    else:
        return "no trigger it names"
    if names != ["push"]:
        return ", ".join(names)
    push = on.get("push") if isinstance(on, yaml.Mapping) else None
    extra = sorted(k.value for k, _ in push.pairs if k.value != "branches") if isinstance(push, yaml.Mapping) else []
    if extra:
        return "a push with %s" % ", ".join(extra)
    branches = push.get("branches") if isinstance(push, yaml.Mapping) else None
    if branches is None:
        return "a push to any branch"
    if isinstance(branches, yaml.Scalar):
        listed = [branches.value]
    elif isinstance(branches, yaml.Sequence):
        listed = [b.value if isinstance(b, yaml.Scalar) else "a branch that is not a name" for b in branches.items]
    else:
        listed = ["branches that are not a list"]
    if listed != ["main"]:
        return "a push to %s" % ", ".join(listed)
    return None


def judge(path, doc, key, job, refuse):
    """Refuse a job that runs the tag script without the guard, or in a
    workflow that runs on anything but a push to main."""
    line = tag_script_line(job)
    if line is None:
        return
    what = "line %d: the job %s runs %s, which creates the release tag" % (line, key.value, TAG_SCRIPT)
    guard = guard_text(job)
    if guard != GUARD:
        refuse(path, "%s, and its if: is %s, not %s: %s" % (what, guard, GUARD, ONLY))
    problem = trigger_problem(doc)
    if problem is not None:
        refuse(path, "%s, and its workflow runs on %s: %s" % (what, problem, ONLY))
