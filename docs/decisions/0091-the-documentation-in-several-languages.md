# 0091. The documentation in several languages: English counts, the others are catalogues

**Status:** Accepted · 2026-12-27, for KMIPKit 1.6.0. It adds to
[0030](0030-the-documentation-website.md) the languages of the website.

## Context

The documentation was only in English. The owner asked for it in several languages,
with English always the main one, and with a simple way to change from one to another
on the website.

What the documentation is decides how:

- 1 040 Markdown files, 552 of them the pages of the operations, written by a
  generator. Without the changelogs, the decision records, the reports of
  servers and what is for people who change KMIPKit there are 734 000 words, of which
  577 000 are different: a sentence is in up to dozens of pages.
- It changes in almost every pull request.
- The website checks every link and every anchor, and anchors come from the
  words of the headings.

## Decision

### The languages

English, and Spanish, French, Italian, German, Portuguese of Brazil, Russian,
Chinese in simplified characters, Japanese and Korean.

### A translation is a catalogue, not a page

Each language has catalogues of GNU gettext (`.po`) in `docs/translations/<language>/`,
with every text of the pages once, in English and in the language. `cargo xtask site`
puts the translations in the English page and builds it.

- **What changes in English shows in English** until it is translated again. A
  page never says in one language what it no longer says in the other.
- **A sentence is translated once**, however many pages have it.
- **A reviewer reads** the English and the translation one under the other, each in
  one line: a change of a sentence is a change of one line.
- **It is a format of translators**: there are editors for it, and it can be read
  without one.

What was not chosen:

| | Why not |
|---|---|
| A tree of Markdown files for each language | Some 8 000 files more; every repeated sentence translated again in each page; and nothing says that a page is behind its English: the reader of a warning that changed would not know. |
| [mdbook-i18n-helpers](https://github.com/google/mdbook-i18n-helpers) 0.4.0, the usual one with mdBook | It works with mdBook 0.5, and the format here is the same. But bringing a catalogue up to date needs `msgmerge`, of GNU gettext, which is one thing more to install on every system; it takes the comments inside the code as text to translate; it writes the Markdown again from what it understood; and the anchor of a translated heading would be another, so each of the links the website checks would need an anchor written by hand. |
| A crate that reads catalogues (`polib` 0.3.0) | It panics on a line cut short, passes over a line it does not know and joins two entries of the same text, and those are the faults that a check has to report. The part of the format that is used takes two hundred lines. |

### Only the text is replaced

A module of `xtask` finds the texts with pulldown-cmark, the parser mdBook uses, and
replaces those bytes of the page; the rest stays to the byte. **Every
heading keeps the anchor it has in English**, so a link to it is good in every
language, and the check of the links holds for all of them. In a catalogue a link
is `[text](1)`: a page that moves makes no translation stale, and no
translation can break an address. A test does it with every page of the repository:
with an empty catalogue the page is the same to the byte, and with every text
changed its blocks, code, links and anchors are the same.

### What stays in English

In every language, whole: the changelogs, these records, the reports of the servers tested,
the table of what has passed against them (its rows are the names the programs print), and
what is only for people who change KMIPKit (contributing, branches, releases, testing,
code generation, how each library is made). They are long, they change with every version,
and whoever needs them reads the code, which is in English. They stay in the sidebar of
every language and lead to the page in English. With them each language would have some
150 000 words more, a third of them in reports written by a program.

Inside a page: the code with its comments, commands, names of settings, the text of
an error, and the names of KMIP as the specification writes them. A reader looks for them as
the program or the standard has them.

### The change of language

English stays at the address it had, and each other language has the same paths
in a directory: `/KMIPKit/docs/rust.html`, `/KMIPKit/es/docs/rust.html`. In the
bar of every page there is a menu made of plain links to **the same page** in each
language, written when the site is built: it works without JavaScript. A script of
the site remembers the language chosen, and whoever comes back from outside to a
page in English goes to that page in their language; inside the site a link
always leads where it says. Nobody is sent to a language they did not choose.
Each page says its language (`lang`) and its other addresses (`hreflang`).

Every translated page begins by saying, in its language, that it is a translation and
that the page in English is the one that counts, with a link to it. While a text of the
page has no translation, a second sentence says that it is in English.

### The search

mdBook makes an index for each language, but for English: it takes from a word its
English ending and every sign at its ends that is not an English letter, and cuts a text at
its spaces. A word in Cyrillic would not be found, nor most of a sentence in Chinese
or Japanese, which have no spaces, nor a Spanish word written without its accent.

So `xtask` makes the index of each translated site again, in the same format and for the
same script of mdBook: small letters, no accents, and in Chinese and Japanese each two
characters that follow one another as a word. `languages.js` cuts what is looked
for in the same way. It is two hundred lines with their tests, and no dictionary.

What it gives up, against a search made for each language: the forms of a word are
different words (*clave* finds *claves*, because a word is also found by its beginning, but
*abrir* does not find *abre*); and in Chinese and Japanese two characters may match across
two words. A segmenter with a dictionary weighs megabytes for each language, in the
build and in the page.

### How a translation stays right

- Each language has a **glossary**, written before anything else and followed by all.
- `cargo xtask check` fails on a catalogue that cannot be read, and on a
  translation that does not have the code, the links, the HTML, the names of KMIP or
  the numbers of its English.
- Nothing says who translated a page, nor how.

### How it stays up to date

- A change of English never waits for a translation, and does not touch the
  catalogues.
- `cargo xtask translations status` says how many texts of each language are missing or
  stale. `update` brings the catalogues to the English of the day, before each release, and
  the notes of the release say how complete each language is.
- A language that is behind does not fail anything; a broken catalogue does.

### What it costs in the CI

`docs.yml` builds every language on a push, and before it publishes. A pull request
that changes no page and takes no file away builds nothing; one that changes a
page builds English; one that changes a catalogue, its language too; and one that
changes how the site is made, all.

Measured on 2026-12-27 with English and Spanish, a quarter of which was translated, and
from there an estimate for the ten languages:

| | English | Each language more | Ten languages |
|---|---|---|---|
| The published site | 82 MB | 52 MB | 550 MB; GitHub Pages takes 1 GB |
| Building it, in processor time | 15 s | 18 s | 3 minutes, two languages at once |
| Memory while it builds | 1.2 GB | 1.2 GB | 2.4 GB |
| The catalogues in the repository | none | 9 MB, 2.5 MB compressed | 80 MB, 23 MB compressed |

With all of Spanish translated, on 2026-12-29: the two languages are 137 MB, built in 24 s
of processor time, and its catalogues 8 MB, 2.3 MB compressed.

With the ten languages, measured the same day on 20 cores, nine tenths of the words
translated: the site is 594 MB, 54 to 66 MB for each language, built in two and a half
minutes with 3 minutes of processor time and at most 1.6 GB of memory in one process;
the catalogues are 77 MB, 23 MB compressed.

No native reader has reviewed the translations yet.

English files that a language would repeat (fonts, styles, scripts) are kept once.

## A language written from right to left

Arabic, Hebrew or Persian are not in the list. mdBook can turn a book
(`text-direction` of `book.toml`), and the menu of the languages already uses sides that turn.
Before one is published, somebody who reads it has to look at what is
left to right inside a sentence that is not: code, names of KMIP in italics, addresses, version
numbers with a dash or an arrow next to them. Each may need a mark around it, which `xtask`
could put, and the diagrams would need their direction changed. The tables, the code
blocks and the sidebar have to be looked at in both directions.

## Consequences

- The text of the interface that mdBook writes by script stays in English: the panel of
  keyboard shortcuts, the names of the themes and the count of the results of a search.
- `xtask` depends on one crate more, pulldown-cmark, which is in nothing that is
  published.
- The same English text has one translation everywhere. If a language
  needs two, the English has to say it in two ways.
- A page can be in two languages for a while, part in each.
