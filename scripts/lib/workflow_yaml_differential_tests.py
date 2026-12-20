"""Differential cases for scripts/lib/workflow_yaml.py: the reader against a
reference YAML parser, PyYAML, on the same text.

Each text is read by both, and the trees they return must be the same:
mappings as their keys and values in order, sequences as their items,
scalars as their text. PyYAML reads every scalar as text here (its
BaseLoader), so the typing of YAML 1.1 (`on` and `yes` as booleans, `010`
as a number) plays no part, and neither reader resolves a tag the other
does not. The texts are every workflow and local action of the
repository, every text the reader's own cases read
(scripts/lib/workflow_yaml_tests.py), and the cases below, which hold the
forms a workflow is written in: block scalars with each chomping and
indentation indicator, plain and quoted scalars over several lines,
escapes, flow collections, anchors and aliases, comments and the end of
the file.

A text both refuse agrees. A text the reader refuses is held by its own
cases (REFUSALS there): refusing a form it does not take is the reader's
contract, and a refusal never reads a workflow some other way. Where
PyYAML departs from YAML 1.2, the text and the reason stand in DEPARTURES
and the reader is held to YAML 1.2. The reader's empty document is an
empty mapping, PyYAML's is None; the two are the same document.

Needs PyYAML: `--pyyaml DIR` reads it from DIR, which
scripts/install-pyyaml.sh fills with the pinned version, as the Hardening
workflow does; without the option, the PyYAML of the Python that runs
this. Without either it fails by name: a comparison with nothing says
nothing. Run with `python3 -I -B`.
"""

import glob
import os
import sys

if __name__ == "__main__":
    # Run as a script under -I, which puts no directory on the path: the
    # modules beside this one are found here.
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import workflow_yaml as Y
import workflow_yaml_tests

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

CORPUS = [
  # Block scalars: chomping, indentation indicators, comments and the end of the file.
  ("literal keep", "a: |+\n  x\n\n\nb: c\n"),
  ("literal strip", "a: |-\n  x\n\n"),
  ("literal clip", "a: |\n  x\n\n\n"),
  ("folded keep", "a: >+\n  x\n  y\n\n"),
  ("folded strip", "a: >-\n  x\n  y\n"),
  ("folded more-indented", "a: >\n  x\n    y\n  z\n"),
  ("folded blank lines", "a: >\n  x\n\n  y\n\n\n  z\n"),
  ("indentation indicator", "a: |2\n    x\n  y\n"),
  ("indicator then chomp", "a: |2-\n    x\n"),
  ("chomp then indicator", "a: >-2\n    x\n   y\n"),
  ("block scalar comment", "a: | # note\n  x\n"),
  ("block scalar leading blank", "a: |\n\n  x\n"),
  ("block scalar with hash", "a: |\n  # not a comment\n  x\n"),
  ("block scalar at end without newline", "a: |\n  x"),
  ("plain multi-line", "a: one\n  two\n  three\n"),
  ("plain multi-line blank", "a: one\n\n  two\n"),
  ("plain with colon inside", "a: b:c\n"),
  ("plain with url", "a: https://example.com/x?y=1#z\n"),
  ("plain with hash inside", "a: b#c\n"),
  ("plain trailing spaces", "a: b   \n"),
  ("single quoted escape", "a: 'it''s'\n"),
  ("single quoted multi-line", "a: 'one\n  two\n\n  three'\n"),
  ("double quoted escapes", 'a: "\\x41\\u00e9\\t\\n\\\\\\""\n'),
  ("double quoted multi-line", 'a: "one\n  two\n\n  three"\n'),
  ("double quoted escaped space", 'a: "a\\ b"\n'),
  ("double quoted slash", 'a: "a\\/b"\n'),
  ("quoted key", '"a b": c\n\'d\': e\n'),
  ("space before colon", "a  : b\n"),
  ("nested mappings", "a:\n  b:\n    c: d\n  e: f\n"),
  ("sequence of mappings", "a:\n  - b: c\n    d: e\n  - f\n"),
  ("compact sequence", "a:\n- b\n- c\n"),
  ("nested sequences", "- - a\n  - b\n- c\n"),
  ("flow sequence", "a: [b, 'c d', \"e\", [f, g]]\n"),
  ("flow mapping", "a: {b: c, 'd': [e], f: {g: h}}\n"),
  ("flow over lines", "a: [b,\n  c,\n  d]\n"),
  ("flow trailing comma", "a: [b, c,]\n"),
  ("flow empty", "a: []\nb: {}\n"),
  ("flow plain with spaces", "a: [b c, d]\n"),
  ("flow mapping in sequence", "a: [{b: c}, {d: e}]\n"),
  ("anchor and alias", "a: &x b\nc: *x\n"),
  ("anchor on mapping", "a: &x\n  b: c\nd: *x\n"),
  ("anchor on sequence item", "- &x a\n- *x\n"),
  ("document start", "---\na: b\n"),
  ("comment lines between", "a: b\n# c\n\n  # d\ne: f\n"),
  ("value on next line", "a:\n  b\n"),
  ("empty values", "a:\nb: ''\nc: \"\"\n"),
  ("tilde and null words", "a: ~\nb: null\nc: Null\n"),
  ("booleans as text", "on:\n  push:\nyes: no\n"),
  ("numbers as text", "a: 010\nb: 1.10\nc: 0x1F\nd: 1e3\n"),
  ("expression", "a: ${{ github.ref == 'refs/heads/main' }}\n"),
  ("expression quoted", "a: \"${{ x }}\"\n"),
  ("step list", "steps:\n  - uses: a/b@c # v1\n    with:\n      d: e\n  - run: |\n      echo 1\n      echo 2\n"),
  ("indented sequence under key", "a:\n    - b\n    - c\n"),
  ("dash with nested mapping", "-\n  a: b\n"),
  ("plain scalar with dash", "a: -b\n"),
  ("plain scalar with question", "a: ?b\n"),
  ("plain scalar with brackets", "a: b[c]\n"),
  ("unicode", "a: \u00e9t\u00e9\n"),
  ("CRLF", "a: b\r\nc: d\r\n"),
  ("key with trailing spaces before value", "a:    b\n"),
  ("literal with trailing spaces", "a: |\n  x  \n  y\n"),
  ("literal more-indented first", "a: |\n    x\n  y\n"),
  ("folded with tab content", "a: >\n  x\ty\n"),
  ("double quoted line break escape", 'a: "x\\\n  y"\n'),
  ("double quoted leading spaces on continuation", 'a: "x\n     y"\n'),
  ("single quoted empty line", "a: 'x\n\n\n  y'\n"),
  ("multi-line plain in sequence", "- one\n  two\n- three\n"),
  ("multi-line plain key value", "a: b\n   c\nd: e\n"),
  ("literal keep at the end of the file", "a: |+\n  x\n\n"),
  ("literal keep with no blank line", "a: |+\n  x\nb: c\n"),
  ("folded keep before a key", "a: >+\n  x\n\nb: c\n"),
  ("literal strip at the end of the file without a newline", "a: |-\n  x"),
  ("literal keep at the end of the file without a newline", "a: |+\n  x"),
  ("literal clip with a blank line at the end without a newline", "a: |\n  x\n  "),
  ("folded clip at the end of the file without a newline", "a: >\n  x\n  y"),
  ("empty literal keep", "a: |+\n\nb: c\n"),
  ("empty literal clip", "a: |\n\nb: c\n"),
  ("empty literal strip", "a: |-\n\nb: c\n"),
  ("empty literal at the end of the file", "a: |\n"),
  ("empty folded keep at the end of the file", "a: >+\n\n"),
  ("double quoted escaped line break before empty lines", 'a: "x\\\n\n\n  y"\n'),
  ("single quoted line break before empty lines", "a: 'x\n\n\n  y'\n"),
]


# Texts on which PyYAML departs from YAML 1.2, with the value YAML 1.2 gives.
DEPARTURES = {
    # YAML 1.2 takes a tab as white space inside a plain scalar; PyYAML's
    # scanner stops at it.
    "a: b\tc\n": {"a": "b\tc"},
}


def plain(node):
    """A tree of the reader as Python values: dicts, lists and strings."""
    if isinstance(node, Y.Scalar):
        return node.value
    if isinstance(node, Y.Mapping):
        return {plain(k): plain(v) for k, v in node.pairs}
    return [plain(i) for i in node.items]


def texts():
    """(name, text) of every text compared."""
    found = []
    pattern = (os.path.join(ROOT, ".github", "workflows", "*.y*ml"), os.path.join(ROOT, ".github", "actions", "*", "action.y*ml"))
    for path in sorted(p for g in pattern for p in glob.glob(g)):
        with open(path, encoding="utf-8") as f:
            found.append((os.path.relpath(path, ROOT), f.read()))
    found.extend((name, text) for name, text, want in workflow_yaml_tests.READS if want[0] != "refused")
    found.extend(CORPUS)
    return found


def ours(text):
    try:
        return plain(Y.read(text))
    except Y.Refusal as e:
        return ("refused", e.line, e.message)


def reference(yaml, text):
    if text in DEPARTURES:
        return DEPARTURES[text]
    try:
        value = yaml.load(text, Loader=yaml.BaseLoader)
    except yaml.YAMLError as e:
        return ("refused", str(e).splitlines()[0])
    return {} if value is None else value


def main(argv):
    if argv[:1] == ["--pyyaml"] and len(argv) == 2:
        sys.path.insert(0, argv[1])
    elif argv:
        print("usage: workflow_yaml_differential_tests.py [--pyyaml DIR]", file=sys.stderr)
        return 2
    try:
        import yaml
    except ImportError:
        print("FAIL: workflow_yaml differential: PyYAML is not importable by %s, so there is no reference to compare with" % sys.executable, file=sys.stderr)
        return 1
    failures = []
    cases = texts()
    workflows = sum(1 for name, _ in cases if name.startswith(".github"))
    if workflows == 0:
        failures.append("no workflow of the repository was found under %s" % ROOT)
    for name, text in cases:
        got, want = ours(text), reference(yaml, text)
        if isinstance(got, tuple) and isinstance(want, tuple):
            continue
        if got != want:
            failures.append("%s: the reader read %r, YAML reads %r" % (name, got, want))
    for failure in failures:
        print("FAIL: workflow_yaml differential: " + failure, file=sys.stderr)
    print("workflow_yaml differential tests: %d passed, %d failed (%d texts, %d of them workflows and local actions, PyYAML %s from %s)"
          % (len(cases) - len(failures), len(failures), len(cases), workflows, yaml.__version__, os.path.dirname(yaml.__file__)))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
