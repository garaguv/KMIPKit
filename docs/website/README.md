# Documentation Website

The documentation website is published at <https://garaguv.github.io/KMIPKit/> using [mdBook](https://rust-lang.github.io/mdBook/) via `cargo xtask site`.

## Structure

- [`SUMMARY.md`](SUMMARY.md) — Curated sidebar of pages published to the site. Only files listed here are built into the website; repository-internal Markdown (`CHANGELOG.md`, `CONTRIBUTING.md`, package `README.md`s, raw server reports) remains on GitHub and is linked automatically.
- [`home.md`](home.md) — Landing page rendered as the root `index.html` with the interactive 8-language quickstart switcher and feature cards.
- [`book.toml`](book.toml) — mdBook configuration.
- [`theme.css`](theme.css), [`theme.js`](theme.js), [`favicon.svg`](favicon.svg) — Modern light/dark design system, sticky header, right-side "On this page" TOC with scroll-spy, synced multi-language code tabs, and prev/next footer cards.
- [`mermaid-init.js`](mermaid-init.js), [`languages.js`](languages.js), [`languages.css`](languages.css) — Mermaid diagram theming and multi-language switcher.
- [`docs/guide/`](../guide/) — Curated English user documentation.

## Building & Previewing Locally

```bash
cargo install --locked mdbook@0.5.4
cargo xtask site en           # English only (fast)
cargo xtask site              # All languages
python3 -m http.server --directory target/site/book 8000
```

Open <http://localhost:8000/>. `cargo xtask site` verifies every internal link and heading anchor across all built languages.
