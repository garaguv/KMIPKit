# The website

The documentation is published at
<https://garaguv.github.io/KMIPKit/>: every Markdown file of the
repository, with a sidebar by language and topic, a search box, and the
diagrams drawn. The site is made from the same files GitHub shows, as they
are: nothing is written for the site only, and a link that works on one
works on the other. Why this way, and why mdBook:
[decision 0030](../decisions/0030-the-documentation-website.md).

It is versioned by `MAJOR.MINOR` line from `2.0.0` onwards:
<https://garaguv.github.io/KMIPKit/> serves the latest stable line, each
released line stays available permanently at `/KMIPKit/vX.Y/` (built from its
highest `vX.Y.Z` tag, with every patch documented under
[release notes](../release-notes/README.md)), and `main` is published at
`/KMIPKit/dev/`. A menu in the bar of every page switches between versions
(reading `/KMIPKit/versions.json`), beside the menu of languages (`/KMIPKit/es/`,
`/KMIPKit/v2.0/es/`). English is the source: no native reader has reviewed the
translations yet. They are kept apart from the pages:
[translating the documentation](../translating.md),
[decision 0091](../decisions/0091-the-documentation-in-several-languages.md).

## What it is made of

| File | What it is |
|---|---|
| [`SUMMARY.md`](SUMMARY.md) | The sidebar: every page, once, in the order a reader looks for it. Its links are relative to itself, as on GitHub. |
| [`book.toml`](book.toml) | mdBook's settings: the title, the address, the link to edit a page on GitHub, the search. |
| [`mermaid-init.js`](mermaid-init.js) | Draws the ```` ```mermaid ```` blocks with Mermaid, in the colours of the theme the reader chose. |
| [`languages.js`](languages.js), [`languages.css`](languages.css) | The menu of the languages: remembers the one that was chosen, and how the menus and notices look. |
| [`versions.js`](versions.js) | The menu of the versions, and the notice shown on `dev` or on an older `vX.Y` line, driven by `/KMIPKit/versions.json`. |
| [`docs/translations/`](../translations) | The catalogues of each language, and its glossary. |
| [`crates/xtask/src/site.rs`](../../crates/xtask/src/site.rs) | `cargo xtask site`: copies the pages, builds them, checks every link. It holds the versions of mdBook and of Mermaid. |
| [`.github/workflows/docs.yml`](../../.github/workflows/docs.yml) | Builds the site on every change and publishes it from `main`. |

## Building and previewing it

With Rust, [mdBook](https://rust-lang.github.io/mdBook/) at the version
the site is built with, and `curl` (to download Mermaid the first time):

```bash
cargo install --locked mdbook@0.5.4
cargo xtask site
python3 -m http.server --directory target/site/book 8000
```

That builds every language. `cargo xtask site en` builds the pages in English
alone, and `cargo xtask site es`, those and the ones in Spanish.

Then open <http://localhost:8000/>. Opening
`target/site/book/index.html` as a file works too. After a change to a
page, run `cargo xtask site` again and reload: the site is built from a
copy of the pages, so `mdbook serve` would not see the change.

`cargo xtask site`:

1. lists the Markdown files of the repository (those git tracks, and new
   ones it would add; not the templates of `.github/`), and fails if one
   is not in `SUMMARY.md`, or if `SUMMARY.md` names a file that is not one
   of them, or names one twice;
2. copies them to `target/site/build/en/src`, at the same paths, so that the
   root of the site is the root of the repository: `README.md` is the home
   page, `docs/README.md` is `/docs/`; and, for each other language, writes
   them in `target/site/build/<language>/src` with the translations of its
   catalogues;
3. downloads Mermaid into `target/site-cache` at the version of
   `site.rs`, once, and refuses it if its SHA-256 is not the one written
   there;
4. builds each language with mdBook, two at a time, after checking that mdBook
   is the version of `site.rs`, and joins them in `target/site/book`: English
   at the root, and each other one in its directory, without the pages that
   are only in English nor the scripts and fonts that are already at the root;
5. puts in every page the menu of the languages and the links that tell
   search engines its other addresses, and in a translated one the notice
   that the page in English is the one that counts;
6. goes over every link of every page built: a link to a `README.md` or
   to a directory becomes a link to its page (mdBook names a README's page
   `index.html`); a link to a file of the repository that is not a page (a
   source file, a workflow, a directory without a README) becomes a link
   to that file on GitHub, on `main`; and it fails on any other link that
   leads nowhere, and on an `#anchor` that is not an `id` of the page it
   points to (a heading's, or one an HTML element of the page has). In another
   language, a link to a page that is only in English leads to it, and the
   anchors of a page have to be those it has in English.

It prints each broken link with the Markdown file it is in, and the count
of links checked.

## Writing a page for it

A new Markdown file needs a line in [`SUMMARY.md`](SUMMARY.md), where a
reader would look for it; `cargo xtask site` says so when one is missing.
Everything else is what [CONTRIBUTING](../../CONTRIBUTING.md#documentation)
asks of any document: relative links, to the `.md` file, with the anchor
GitHub gives the heading (lower case, punctuation dropped, spaces as
hyphens, `-1` after a heading's second use). mdBook gives headings the same
anchors, so a link that works on GitHub works on the site, and the check
of the site finds an anchor that works on neither.

The search leaves out the page of each verified server
(`docs/interop/<server>.md`, each named in `book.toml`): thousands
of lines that would fill every search with hits, read by browsing from
[the servers verified](../interop/README.md). A new server's page gets
its own line there. Everything else is searched.

## The order of the menu

| Part | What goes there |
|---|---|
| Introduction | What KMIP is, the words, the platforms: what everybody reads first. |
| Programming with it | A guide for each language, always in the same four groups: *Introduction* (install, first program), *Basic* (what almost every program does), *Operations* (a page for each one, written by `cargo xtask operation-pages`) and *Advanced* (what a program needs when it grows, or when its server is particular), and a fifth, *Guarantees and internals* (what is safe, what is stable, how the binding is made). |
| Advanced, in every language | What a program can do with the library beyond the basic, the same in the eight: settings, connections, diagnostics, vendor extensions, profiles, the probe, verifying a server. Features only: how the library is made is in *Others*. |
| Tested KMS servers | A page for each server the library has been run against, with its compatibility tables (copied from its report by `cargo xtask server-pages`), its profile, and under it the report and the analysis. |
| Others | Evaluating; performance; *Security* (the threat model, secrets in memory, the supply chain); *How it is made* (architecture, KMIP versions, code generation); releases, contributing, and the decision records. |

A group without a page of its own is written `- [Basic]()`. Why this order:
[decision 0035](../decisions/0035-the-documentation-by-language-and-level.md).

## Publishing it

[`docs.yml`](../../.github/workflows/docs.yml) runs on every pull request
and every push to `main`, `release/*` and `hotfix/*`, and by hand
(`gh workflow run docs.yml`). Its job `build` installs mdBook with
`--locked` at the version above and runs `cargo xtask site`: a broken link
fails it. A pull request builds only what it can break: nothing if it changes no
page and takes no file away, English if it changes a page, a language if
it changes its catalogues, and all if it changes how the site is made. On `main`, not on a pull request, it builds `dev` from `main` and assembles
each released `vX.Y` line (`2.0` and later, from its highest `vX.Y.Z` tag) together with
`versions.json` as the artifact of GitHub Pages, and the job `deploy` publishes
it, in the environment `github-pages` (serving the latest stable line at both
`/KMIPKit/` and `/KMIPKit/vX.Y/`, and `main` at `/KMIPKit/dev/`). Only `deploy` may write anything: `pages:
write` to publish, and `id-token: write`, which GitHub Pages requires to
know which run publishes. The repository's Pages are set to be published
by GitHub Actions; nothing is pushed to a branch.

## The API references

The site has the guides. The reference of every type and function is
where each language keeps it: the [table of the documentation's
index](../README.md#api-references) links each.

## The versions of its tools

| Tool | Version | Where it is pinned |
|---|---|---|
| mdBook | 0.5.4, installed with `cargo install --locked` (its own `Cargo.lock`) | `MDBOOK_VERSION` in `site.rs`, and `docs.yml`: `cargo xtask site` fails with another |
| Mermaid | 11.17.2, `dist/mermaid.min.js` of the npm package, from jsDelivr | `MERMAID_VERSION` and `MERMAID_SHA256` in `site.rs` |
| The actions that publish | `upload-pages-artifact`, `deploy-pages` | By commit, in `docs.yml`, as every action ([testing](../testing.md#continuous-integration)) |

Dependabot moves the actions; it does not see mdBook or Mermaid, which
are raised by hand: change the version in `site.rs` (and, for Mermaid, the
SHA-256 of the new file, which `cargo xtask site` prints when it refuses
one) and in `docs.yml`, run `cargo xtask site`, and look at the pages with
diagrams ([architecture](../architecture.md), [kmip](../kmip.md),
[branching](../branching.md)) in a light and a dark theme.
