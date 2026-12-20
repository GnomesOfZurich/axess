# axess documentation source

This folder is the source for the axess book, rendered to HTML by
[mdBook](https://rust-lang.github.io/mdBook/) and published at
<https://gnomesofzurich.github.io/axess/>.

The rendered book has search and sidebar navigation. The table of
contents is [`SUMMARY.md`](SUMMARY.md).

## Working on the docs

Local preview with live reload:

```bash
cargo install mdbook
mdbook serve docs/
# open http://localhost:3000
```

The build output (`docs/book/`) is gitignored. GitHub Actions
([`.github/workflows/docs.yml`](https://github.com/GnomesOfZurich/axess/blob/main/.github/workflows/docs.yml))
rebuilds and deploys to GitHub Pages on every push to `main` that
touches `docs/**`.

## Layout

- [`SUMMARY.md`](SUMMARY.md): the table of contents
- [`book.toml`](book.toml): mdBook configuration
- `intro/`, `authentication/`, `authorization/`, `sessions/`,
  `identity/`, `workload-identity/`, `production/`, `project/`,
  `factors/`: chapter source directories grouped by subsystem

The book is organized by subsystem, not by crate: `authn`, `authz`,
session, identity and device, workload, delegated, production. When code
moves between crates, the chapter stays with its subsystem.

Three chapters include files from the repository root with mdBook's
`{{#include}}` directive: [`SECURITY.md`](https://github.com/GnomesOfZurich/axess/blob/main/SECURITY.md),
[`OPERATIONS.md`](https://github.com/GnomesOfZurich/axess/blob/main/OPERATIONS.md),
and [`CONTRIBUTING.md`](https://github.com/GnomesOfZurich/axess/blob/main/CONTRIBUTING.md).
Edit those files at the root; the next build picks up the change.

## Contributing to the docs

Same workflow as code: branch, edit, open a pull request, as
[`CONTRIBUTING.md`](https://github.com/GnomesOfZurich/axess/blob/main/CONTRIBUTING.md)
describes. Open an issue first for a change to the book's structure.
