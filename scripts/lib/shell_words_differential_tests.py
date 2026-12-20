"""Differential cases for scripts/lib/shell_words.py: the lexer against bash
on the same script, run by scripts/check-workflow-pins-tests.sh.

Each case is a script whose commands are a recording function, `rec`, or
`recin`, which also records what it reads on its input. bash runs the
script, after the two functions are defined, with no startup file and an
environment of PATH and LC_ALL alone; each call prints its arguments, as
bash hands them over once it has removed the quotes, joined escapes and
dropped the redirections, and, for `recin`, the text of its input. The
lexer reads the same script, and for every command it finds whose word is
`rec` or `recin` the words after it, with their quotes removed (a word's
`literal()`), and the here-document bodies or the here-string it reads.
Both lists must be the same, in order: a word split where bash does not
split it, a quote removed as bash does not remove it, a command found in a
here-document body or a comment, or a command missed, fails here.

The scripts hold no expansion, glob, tilde or brace that bash would fill
in from the host, every branch of a compound command runs once and no
function body is defined, so what bash prints is what its parser read,
and nothing a case runs reaches outside the process. Run with
`python3 -I -B`; needs bash on the path.
"""

import os
import re
import subprocess
import sys

if __name__ == "__main__":
    # Run as a script under -I, which puts no directory on the path: the
    # modules beside this one are found here.
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import shell_words as S

PRELUDE = (
    "rec() { for a in \"$@\"; do printf '%s\\037' \"$a\"; done; printf '\\036'; }\n"
    "recin() { for a in \"$@\"; do printf '%s\\037' \"$a\"; done; printf '\\035'; cat; printf '\\036'; }\n"
)

CASES = [
    ("plain words", "rec a b  c"),
    ("single quotes", "rec 'a b' 'c\\d' ''"),
    ("double quotes and their escapes", 'rec "a b" "c\\$d" "e\\"f" "g\\\\h" "i\\j" "\\`k"'),
    ("ANSI-C quotes", "rec $'a\\tb' $'c\\'d' $'e\\x41f' $'\\101' $'\\\\'"),
    ("adjacent quoting", "rec a'b'\"c\"d $'e'f"),
    ("escaped characters", "rec a\\ b \\'c \\\"d \\\\e \\;f \\#g \\$h"),
    ("a continued line", "rec a \\\n  b\\\nc"),
    ("a continued line in double quotes", 'rec "a\\\nb"'),
    ("a backslash before a line break in single quotes", "rec 'a\\\nb'"),
    ("line breaks in quotes", "rec 'a\nb' \"c\nd\""),
    ("comments", "rec a # b c\nrec d#e\n# rec f\n  # rec g"),
    ("operators between commands", "rec a;rec b&&rec c\nrec d ; rec e"),
    ("operator characters quoted or escaped", "rec 'a;b' \"c&&d\" e\\|f '#g' \"(h)\""),
    ("a pipeline", "rec a | cat; rec b"),
    ("redirections are not arguments", "rec a 2>/dev/null b 2>>/dev/null c 1>&1 3>&- d"),
    ("a redirection with no space before it", "rec a 2>/dev/null; rec b</dev/null c"),
    ("a here-string", "recin a <<<'x y' b"),
    ("a here-document", "recin a <<EOF\nrec b\n  two\nEOF\nrec c"),
    ("a here-document with a quoted delimiter", "recin a <<'EOF'\nrec $(b) `c` ${d}\nEOF\nrec e"),
    ("a here-document with an escaped delimiter", "recin a <<\\EOF\n$x\nEOF\nrec b"),
    ("a here-document whose tabs are stripped", "recin a <<-EOF\n\trec b\n\t\tc\n\tEOF\nrec d"),
    ("two here-documents on one command", "recin a <<A 3<<B\nx\nA\ny\nB\nrec c"),
    ("the last of two here-documents on the input", "recin a <<A <<B\nx\nA\ny\nB\nrec c"),
    ("a here-document after an operator", "recin a <<EOF && rec b\nbody\nEOF\nrec c"),
    ("a here-document whose delimiter appears inside a line", "recin a <<EOF\nx EOF\n EOF\nEOF\nrec b"),
    ("assignments before a command", "X=1 Y='a b' rec a"),
    ("if, else and elif", "if rec a; then rec b; fi\nif ! rec c; then :; elif rec d; then rec e; fi"),
    ("braces and subshells", "{ rec a; }\n( rec b )\n(rec c)"),
    ("a case statement", "case x in x) rec a ;; esac\ncase y in x) : ;; *) rec b ;; esac"),
    ("a conditional expression", "[[ a == a ]] && rec a\n[[ 'a b' != c ]] && rec b"),
    ("negation", "! rec a; :"),
    ("reserved words as arguments", "rec if then fi do done case esac in"),
    ("a quoted reserved word", "rec 'if' \"then\""),
    ("an empty argument", 'rec "" a \'\''),
    ("a hash inside a word", "rec a#b 'c'#d e\\ #f"),
    ("a dollar sign that expands nothing", "rec $ a$ '$b' \"c$\""),
    ("a quoted dollar-single-quote inside double quotes", "rec \"$'a'\""),
    ("blank lines", "\n\nrec a\n\n\nrec b\n"),
    ("equals signs and colons", "rec a=b c:d --e=f -g=h=i"),
    ("the time keyword", "{ time rec a; } 2>/dev/null"),
    ("a semicolon after a quote", "rec 'a';rec \"b\";rec c\\;"),
    ("a background command", "rec a & wait; rec b"),
    ("an or-list whose right side does not run", "rec a || :"),
    ("a command over several lines with quotes", "rec \\\n  'a' \\\n  \"b c\" \\\n  d"),
    ("a here-document body with quotes", "recin a <<EOF\n'x' \"y\" \\z\nEOF"),
    ("two subshells that open with two parentheses", "((rec a); rec b)"),
    ("a command substitution that opens with a subshell", "x=\"$((rec a) )\"; printf '%s' \"$x\""),
    ("a here-document line continued past its delimiter", "recin a <<EOF\nx\\\nEOF\ny\nEOF\nrec b"),
    ("a here-document delimiter joined from a continued line", "recin a <<EOF\nEO\\\nF\nrec b"),
    ("a here-document line that ends in an escaped backslash", "recin a <<EOF\nx\\\\\nEOF\nrec b"),
]


def run_bash(text):
    """[(arguments, input or None)] of each recorded call, as bash runs `text`."""
    done = subprocess.run(["bash", "--norc", "--noprofile", "-c", PRELUDE + text], capture_output=True,
                          text=True, env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C"},
                          stdin=subprocess.DEVNULL, timeout=20)
    calls = []
    for record in done.stdout.split("\036")[:-1]:
        args, sep, stdin = record.partition("\035")
        calls.append((args.split("\037")[:-1], stdin if sep else None))
    return calls, done.returncode, done.stderr


def run_lexer(text):
    """The same list as the lexer reads `text`, and its problems."""
    starts = [0] + [i + 1 for i, c in enumerate(text) if c == "\n"]
    lexed = S.lex(text, lambda offset: sum(1 for s in starts if s <= offset))
    calls = []
    for command in lexed.commands:
        literals = [w.literal() for w in command.words]
        bare = [w.bare() for w in command.words]
        for name in ("rec", "recin"):
            if name in bare:
                at = bare.index(name)
                calls.append((literals[at + 1:], standard_input(command, lexed) if name == "recin" else None))
                break
    return calls, lexed.problems


def standard_input(command, lexed):
    """What a command reads on file descriptor 0: the last here-document or
    here-string the lexer gives it there. The lexer keeps the body of a
    `<<-` here-document with the tabs that open its lines, which bash
    removes, and the body of a delimiter that is not quoted as it is
    written, where bash joins a line that ends in a backslash to the next
    and removes the backslash before `$`, a backtick or a backslash; so an
    offset into the body is an offset into the script and maps to its
    line. Both are text the lexer keeps as written, so both are done here
    before the two are compared."""
    bodies = iter(body for body, _ in lexed.bodies_of(command))
    stdin = ""
    for (op, target), fd in zip(command.redirects, command.fds):
        if op in ("<<", "<<-"):
            body = next(bodies, "")
            if not any(ch in target.raw for ch in "'\"\\"):
                body = re.sub(r"\\(\n|[$`\\])", lambda m: "" if m.group(1) == "\n" else m.group(1), body)
            if op == "<<-":
                body = "".join(line.lstrip("\t") for line in body.splitlines(True))
            if fd in (None, "0"):
                stdin = body
        elif op == "<<<" and target is not None and fd in (None, "0"):
            stdin = (target.literal() or "") + "\n"
    return stdin


def main():
    failures = []
    for name, text in CASES:
        want, status, err = run_bash(text)
        if status != 0 or err:
            failures.append("%s: bash did not run the case cleanly (exit %d): %s" % (name, status, err.strip()))
            continue
        got, problems = run_lexer(text)
        if problems:
            failures.append("%s: the lexer could not read it: %r" % (name, problems))
        elif got != want:
            failures.append("%s: the lexer read %r, bash ran %r" % (name, got, want))
    for failure in failures:
        print("FAIL: shell_words differential: " + failure, file=sys.stderr)
    print("shell_words differential tests: %d passed, %d failed" % (len(CASES) - len(failures), len(failures)))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
