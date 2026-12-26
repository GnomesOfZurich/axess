"""The Rust blocks nothing compiles, in the book and in the doc comments.

scripts/check-uncompiled-examples.sh says what is refused. A block is a
fenced code block rustdoc takes for Rust: no word after the fence, `rust`
among the words, or one rustdoc knows (`ignore`, `no_run`, an edition, an
error code) as the first. It is skipped when one of them is `ignore` or
`ignore-<target>`. A block marked `rs` counts as skipped: the book colours it
as Rust and rustdoc does not compile it.

A skipped block gives its reason in an HTML comment on the line before its
fence, which neither rustdoc nor the book shows:

    <!-- not compiled: the reader's own middleware, sketched -->
    ```rust,ignore

A block that holds nothing but `{{#include ../examples/..}}` needs none: its
code is compiled where it lies, in the example.

A fence can also stand in a `doc` attribute. An example that needs a feature
opens with two, one compiled and one ignored, each under its `cfg_attr`:
together they are one block, which is compiled where the feature is on.

Run with `python3 -I`; the caller puts this directory on sys.path.
"""

import re

KNOWN = re.compile(r"rust|ignore(-\w+)?|no_run|should_panic|compile_fail|test_harness|"
                   r"standalone_crate|edition\d{4}|E\d{4}")
FENCE = re.compile(r"\s*(?:>\s*)*(`{3,}|~{3,})(.*)$")
REASON = re.compile(r"\s*(?:>\s*)*<!-- not compiled: (.*?) -->\s*$")
DOC = re.compile(r"\s*//[/!] ?(.*)$")
BLOCK_DOC = re.compile(r"\s*/\*[*!](?![*/])(.*)$")
ATTRIBUTE = re.compile(r"\s*#!?\s*\[")
STRING = re.compile(r"\"(?:[^\"\\]|\\.)*\"")
DOC_VALUE = re.compile(r"\bdoc\s*=\s*\"((?:[^\"\\]|\\.)*)\"")
INCLUDE = re.compile(r"\s*\{\{#include (?:\.\./)+examples/[^}]+\}\}\s*$")


def words(info):
    return [w for w in re.split(r"[\s,]+", info.strip().strip("{}")) if w]


def is_rust(info):
    return not info or "rust" in info or info[0] == "rs" or bool(KNOWN.fullmatch(info[0]))


def is_skipped(info):
    return info[:1] == ["rs"] or any(re.fullmatch(r"ignore(-\w+)?", w) for w in info)


def blocks(lines):
    """(line, info words, the line before the fence, body) of each fenced block
    of `lines`, which are (number, text, conditional) triples. Of the fences a
    block opens with under conditions, the one that is compiled counts."""
    opened, before = None, ""
    for number, text, conditional in lines:
        m = FENCE.match(text)
        if opened is None:
            if m:
                opened = [number, words(m.group(2)), before, m.group(1), [], conditional]
            before = text
        elif m and conditional and opened[5] and not opened[4]:
            if is_skipped(opened[1]):
                opened[1] = words(m.group(2))
        elif m and m.group(1).startswith(opened[3]) and not m.group(2).strip():
            yield opened[0], opened[1], opened[2], opened[4]
            opened, before = None, ""
        else:
            opened[4].append(text)


def attribute(lines, at):
    """The attribute that begins on line `at`: its text, the index of the line
    after it, and whether an item follows it on its last line."""
    text = ""
    for end in range(at, len(lines)):
        text += lines[end] + "\n"
        bare = STRING.sub("", text)
        if bare.count("[") <= bare.count("]"):
            return text, end + 1, bool(bare[bare.rindex("]") + 1:].strip())
    return text, len(lines), True


def doc_lines(text):
    """The documentation of a Rust file, one list of (line, text, conditional)
    for each run of comments and attributes, so that a fence in one item's
    documentation ends with it."""
    lines, run, at = text.split("\n"), [], 0
    while at < len(lines):
        line, ended = lines[at], False
        if (m := DOC.match(line)) and not line.lstrip().startswith("////"):
            run.append((at + 1, m.group(1), False))
            at += 1
        elif m := BLOCK_DOC.match(line):
            inner = m.group(1)
            while True:
                run.append((at + 1, inner.split("*/")[0], False))
                at += 1
                if "*/" in inner or at == len(lines):
                    break
                inner = re.sub(r"^\s*\*(?!/) ?", "", lines[at])
        elif ATTRIBUTE.match(line):
            whole, after, ended = attribute(lines, at)
            conditional = re.match(r"\s*#!?\s*\[\s*cfg_attr\b", whole) is not None
            for value in DOC_VALUE.findall(whole):
                run.append((at + 1, value, conditional))
            at = after
        else:
            at, ended = at + 1, True
        if ended and run:
            yield run
            run = []
    if run:
        yield run


def skipped(path, text):
    """(line, reason or None) of each Rust block of a file nothing compiles,
    and the number of its Rust blocks."""
    if path.endswith(".rs"):
        runs = doc_lines(text)
    else:
        runs = [[(number, line, False) for number, line in enumerate(text.split("\n"), 1)]]
    found, total = [], 0
    for run in runs:
        for line, info, before, body in blocks(run):
            if not is_rust(info):
                continue
            total += 1
            if not is_skipped(info):
                continue
            code = [b for b in body if b.strip()]
            if len(code) == 1 and INCLUDE.match(code[0]):
                continue
            m = REASON.match(before)
            reason = m.group(1).strip() if m else ""
            found.append((line, reason if re.search(r"[^\W\d_]{3}", reason) else None))
    return found, total
