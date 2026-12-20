# Hand-written validators

## The validators

`axess-core` validates four formats with hand-written helpers in
`axess-core/src/validation.rs`: `is_valid_email`, `is_valid_language_code`,
`is_valid_url_format` and `is_valid_name`, each held to a regular
expression. `regex` is a dev-dependency of `axess-core` and a dependency of
the fuzz crate, where those patterns are the oracle the helpers are held
to. `regex` reaches a build of `axess-core` only through `cedar-policy`
(the `authz` feature), never through the validators.

- `is_valid_email`: at most 254 bytes; a local part of ASCII letters,
  digits and the permitted punctuation; one `@`; a domain of labels split on
  `.`, each 1 to 63 ASCII letters, digits and hyphens with no hyphen at
  either end. Letters in either case.
- `is_valid_language_code`: two lowercase ASCII letters, optionally `-` and
  two uppercase ASCII letters.
- `is_valid_url_format`: at most 2048 bytes with any surrounding
  whitespace, which is then trimmed; `http://` or `https://`; a host of at least two such labels; a port of 1 to 5 digits;
  then nothing, or a path, query or fragment with no whitespace.
- `is_valid_name`: 2 to 128 characters, each a letter, a mark or a number by
  general category, a space, or one of `.`, `_`, `'` and `-`.

## Where the answers differ from the patterns

Two rules are stated in the module's documentation, and every other input
gets the pattern's answer:

- An email address is ASCII. The pattern's `(?i)` folded case through
  Unicode's tables, so its `[a-z]` also matched the long s (`U+017F`) and
  the Kelvin sign (`U+212A`); the helper refuses both.
- A name's letters, marks and numbers are read from the Rust standard
  library (`char::is_alphabetic`, `char::is_numeric`) and from
  `unicode-normalization` (`is_combining_mark`), so a character assigned
  after the Unicode release of `regex`'s tables is judged by the later
  release. The standard library also counts the circled and squared Latin
  letters (general category So) as alphabetic; the helper does not take
  them, as the pattern did not.

## Checks

- `validation/validation_tests.rs` holds each helper to its pattern on a
  seeded corpus (case folding, label lengths and ends, ports, every kind of
  whitespace, names spelled with combining marks and in other scripts), and
  on every character in the classes the patterns are built from: the local
  part, a domain label, a URL path and a name.
- `fuzz/fuzz_targets/validation_predicates.rs` holds them to the patterns
  on generated input, in the shapes that reach each pattern's deeper parts.
- `checks/validation-no-dev-deps` runs every helper in a build of
  `axess-core` with no feature on and no dev-dependency beside it.
