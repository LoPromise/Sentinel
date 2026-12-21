# About These Docs

The docs are an [mdBook](https://rust-lang.github.io/mdBook/) site —
markdown sources in `docs/src/`, navigation in `docs/src/SUMMARY.md`,
all framework settings in `docs/book.toml`.

## Build & serve

    mdbook build docs     # output: docs/book/ (gitignored)
    mdbook serve docs     # live-reload at http://localhost:3000

mdBook 0.5.4 (pacman `mdbook`, or the prebuilt musl binary from the
rust-lang/mdBook releases — no sudo needed).

## book.toml knobs

| Key | Meaning |
|-----|---------|
| `[book] title/description/authors` | site metadata (also `<title>` + search) |
| `[book] src` | source directory (`src` = `docs/src/`) |
| `[build] build-dir` | output directory (`book` = `docs/book/`) |
| `[build] create-missing` | whether SUMMARY entries without files warn/fail |
| `[output.html] default-theme` | `light` / `rust` / `navy` |
| `[output.html] preferred-dark-theme` | theme when the OS prefers dark |
| `[output.html] git-repository-url` | "edit this page" link (set once the repo has a remote) |
| `[output.html.search] limit-results` | search result cap |

## Adding a page

1. Create `docs/src/<name>.md`.
2. Add `- [Title](./<name>.md)` under the right part in `SUMMARY.md`
   (parts are `#` headings; `---` lines are separators only).
3. `mdbook build docs` — broken internal links fail the build, so a
   clean build means the nav and links are consistent.

## House rules

- Claims are validated against code: route lists come from the axum
  router, config tables from the `*Config` structs, counts from
  `grep -c` on the shipped TOML, test counts from `cargo test`.
- The root `README.md` is the quick overview; the book is the long form.
  When a feature changes, update both (the feature log in the
  `sentinel-hids` skill tracks what changed per commit).
- Version-specific facts (row counts, RSS numbers, soak results) are
  dated snapshots — re-verify before trusting them after a big release.