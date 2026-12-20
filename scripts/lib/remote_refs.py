"""Git commands that name a branch of origin by its short name.

Used by scripts/check-remote-refs.sh. git reads a revision such as
`origin/main` by trying `refs/origin/main`, `refs/tags/origin/main` and
`refs/heads/origin/main` before `refs/remotes/origin/main`
(gitrevisions(7)), so a tag or a local branch named origin/main stands for
the branch, and a CI checkout holds every tag of the repository. A script
names the branch by its full name, refs/remotes/origin/main.

A word is refused when it is an argument of a git command and holds
`origin/` with no letter, digit, `_`, `-` or `/` before it: at its start or
after `..`, `...`, `^`, `:` or `=`, as in `origin/main`, `HEAD...origin/main`,
`^origin/main` and `origin/main:Cargo.lock`. The text an expansion fills in
is not known, so `"origin/$BASE"` is refused and `"$REMOTE/main"` is not
seen. `--remotes=origin/...` passes: git matches that pattern under
refs/remotes/ alone. A tag or a branch created with such a name is refused
too, as it is the name that would stand for the branch.

A git command is a simple command whose program is git, or the first git
after a program that runs the command it is given (`command`, `exec`,
`env`, `nice`, `nohup`, `setsid`, `stdbuf`, `sudo`, `timeout`, `xargs`),
wherever it stands: in a substitution, a condition, a function, or a script
handed to a shell (`bash -c`, `eval`, a here-document a shell reads). A
program a variable names (`"$GIT"`) may be git, so it is read as git, there
or behind such a program when no git is written out. Echoed text, messages
and comments are not git commands, so a line that shows a short name to a
person is not refused.

Every argument of a git command counts, but for text git never reads as a
revision: the message or message file of `commit`, `commit-tree`, `merge`,
`notes` and `tag` (`-m`, `-F`, `--message`, `--file`, and `-am` where the
letters before the m take no value), the value of `--grep`, `--author` and
`--committer`, and the pattern of `git grep`, which is the value of an
exact `-e` or `-f`, or else its first operand. A grep word with an attached
or clustered e or f reads every operand as a revision, since which one is
the pattern is not known.

In a Python file every string literal that is not a docstring is held to
the same rule, as the program handed to subprocess is a list of such
strings. The crafted cases (`*_tests.py`) hold such text as their input and
are not read.
"""

import io
import re
import tokenize

import pipe_readers
import shell_words
import workflow_programs

SHORT = re.compile(r"(?<![A-Za-z0-9_/-])origin[/]")
WRAPPERS = ("command", "exec", "env", "nice", "nohup", "setsid", "stdbuf", "sudo", "timeout", "xargs")
WHY = ("names a branch of origin by its short name, which a tag or a local branch "
       "of that name stands for: write refs/remotes/origin/...")


def text_of(word):
    """The word's literal text, each expansion standing as one NUL."""
    return "".join(text if kind == "lit" else "\x00" for kind, text in word.parts)


def short(word):
    text = text_of(word)
    return not text.startswith("--remotes=") and bool(SHORT.search(text))


GLOBAL_VALUES = workflow_programs.GIT_GLOBAL_VALUES | {"-c"}
# The short flags that take no value, per command whose -m and -F take a
# message or its file: `-am` is -a and -m, while merge's `-sm` is the
# strategy m.
MESSAGE_FLAGS = {"commit": "anqsv", "commit-tree": "", "merge": "nqv", "notes": "f", "tag": "afs"}
MESSAGE_LONG = ("--message", "--file")
PATTERN_LONG = ("--grep", "--author", "--committer")
GREP_VALUES = {"-A", "-B", "-C", "-m", "--max-depth", "--threads", "--max-count",
               "--after-context", "--before-context", "--context"}


def text_arguments(args):
    """The indexes of the arguments of a git command that git reads as text,
    never as a revision: a message, a message file, a search pattern."""
    k = 0
    while k < len(args):
        t = args[k].literal()
        if t is None or not t.startswith("-"):
            break
        k += 2 if t in GLOBAL_VALUES else 1
    if k >= len(args):
        return set()
    sub = args[k].literal()
    flags = MESSAGE_FLAGS.get(sub)
    message = re.compile(r"-[%s]*[mF]" % flags) if flags else re.compile(r"-[mF]")
    text = set()
    pattern_given = pattern_seen = False
    j = k + 1
    while j < len(args):
        head = args[j].head()
        if args[j].literal() == "--":
            break
        if head in PATTERN_LONG or (flags is not None and head in MESSAGE_LONG):
            text.add(j + 1)
            j += 2
            continue
        if head.startswith(tuple(o + "=" for o in PATTERN_LONG)) or (
                flags is not None and head.startswith(tuple(o + "=" for o in MESSAGE_LONG))):
            text.add(j)
        elif flags is not None and not head.startswith("--") and message.match(head):
            if message.fullmatch(head):
                text.add(j + 1)
                j += 1
            else:
                text.add(j)
        elif sub == "grep":
            if head in ("-e", "-f"):
                text.add(j + 1)
                pattern_given = True
                j += 1
            elif head in GREP_VALUES:
                j += 1
            elif head.startswith("-") and not head.startswith("--") and ("e" in head or "f" in head):
                pattern_given = True
            elif not head.startswith("-") and not pattern_given and not pattern_seen:
                text.add(j)
                pattern_seen = True
        j += 1
    return text


def git_arguments(words):
    """The arguments of a git command that git may read as a revision or a
    ref name, or [] for any other command."""
    words = shell_words.opened(words)
    k, name = pipe_readers.program(words)
    if name in WRAPPERS:
        rest = range(k + 1, len(words))
        later = [j for j in rest if pipe_readers.name_of(words[j]) == "git"] or [
            j for j in rest if words[j].literal() is None and not pipe_readers.ASSIGNMENT.match(words[j].raw)]
        if not later:
            return []
        k, name = later[0], "git"
    elif name is None and k < len(words):
        name = "git"
    if name != "git":
        return []
    args = words[k + 1:]
    text = text_arguments(args)
    return [word for j, word in enumerate(args) if j not in text]


def line_counter(text, first_line):
    starts = [0] + [i + 1 for i, c in enumerate(text) if c == "\n"]

    def line_of(offset):
        lo, hi = 0, len(starts)
        while lo + 1 < hi:
            mid = (lo + hi) // 2
            if starts[mid] <= offset:
                lo = mid
            else:
                hi = mid
        return first_line + lo
    return line_of


def shell_findings(text, first_line=1, line_of=None):
    """(line, the word as written, why) of every short name a git command of
    a shell script reads, in its substitutions and the scripts it hands to a
    shell."""
    lexed = shell_words.lex(text, line_of or line_counter(text, first_line))
    out = [(line, "", "a script the check cannot read: %s" % message) for line, message in lexed.problems]
    for command in lexed.commands:
        for word in git_arguments(command.words):
            if short(word):
                out.append((word.line or command.line, word.raw, WHY))
    inner, _ = pipe_readers.nested_scripts(lexed)
    for body, line in inner:
        out.extend(shell_findings(body, line))
    return sorted(set(out))


def python_findings(text):
    """(line, the literal, why) of every string literal of a Python file,
    docstrings left out, that holds a short name of a branch of origin."""
    try:
        tokens = [t for t in tokenize.generate_tokens(io.StringIO(text).readline)
                  if t.type not in (tokenize.NL, tokenize.COMMENT)]
    except (tokenize.TokenError, SyntaxError) as err:
        return [(1, "", "a Python file the check cannot read: %s" % err)]
    middle = getattr(tokenize, "FSTRING_MIDDLE", None)
    starts = (tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT, tokenize.ENCODING)
    out = []
    for k, token in enumerate(tokens):
        if token.type == tokenize.STRING:
            first = k == 0 or tokens[k - 1].type in starts
            alone = k + 1 < len(tokens) and tokens[k + 1].type in (tokenize.NEWLINE, tokenize.ENDMARKER)
            if first and alone:
                continue
        elif middle is None or token.type != middle:
            continue
        if SHORT.search(token.string):
            out.append((token.start[0], token.string, WHY))
    return out
