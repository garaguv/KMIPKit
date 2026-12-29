# Translating the documentation

The documentation is written in English, and the pages in English are the ones
that count. The [website](https://garaguv.github.io/KMIPKit/) also has them in
other languages, each at its own address (`/KMIPKit/es/`), with a menu in the
bar of every page that leads to the same page in another language: Spanish, French,
Italian, German, Portuguese of Brazil, Russian, simplified Chinese, Japanese and Korean.
No native reader has reviewed the translations yet.

This page is for whoever translates: how to do a part of a language, how to
begin a new one, and how to bring one up to date. Why it is made this way:
[decision 0091](decisions/0091-the-documentation-in-several-languages.md).

## What there is of a language

A directory, `docs/translations/<language>/`, with two kinds of files:

| File | What it is |
|---|---|
| `glossary.md` | How each term is said, and what is left in English. It is written first, and every translator follows it. |
| `<area>.po` | A **catalogue**: every text of the pages of that area, in English and in the language, in the format of GNU gettext. |

A **text** is a paragraph, a heading, an item of a list, a cell of a table, a
title of the sidebar or a diagram. A sentence that is in fifty pages is in the
catalogues once, and is translated once.

| Catalogue | Its pages |
|---|---|
| `rust`, `c`, `java`, `csharp`, `cpp`, `python`, `go`, `node` | The guide of that language, and the READMEs of its packages |
| `operations` | The pages of the operations, in the eight languages |
| `agility` | Crypto-agility, in every language |
| `servers` | Profiles, the probe, vendor extensions, verifying a server |
| `evaluating` | Evaluating KMIPKit, and performance |
| `guides` | Every other page: the front page, KMIP, connections, the command line... |
| `common` | The sidebar, the words of the website, and the texts that are in pages of more than one of the others |

### A language that is not finished

It can be published when its glossary and `common` are done, and `guides` is the best to do
next: it is where a reader begins. A change of the English pages never waits for a
translation.

A text without a translation, or whose English changed after it was translated, is
shown in English. So what a reader sees is:

- the sidebar, the buttons and the notice at the top of each page in their language,
  because they are in `common`;
- in a page that is only translated in part, the paragraphs that are done in their language
  and the others in English. The headings and tables that many pages share are in
  `common` too, so a page of an operation has them translated before its own sentences;
- in every page where something is still in English, a second sentence in the notice that
  says so. It goes away by itself when the page is whole.

How complete each language is, by catalogue, is what `cargo xtask translations status` says.

## What stays in English

- **Whole pages**, in every language: the changelogs, the decision records (their titles in
  the sidebar too: `[0010. HTTPS and ...](1)` is the same in every language), the
  reports of the servers tested and the table of what has passed against them, and what
  is only for people who change KMIPKit
  (contributing, branches, releases, testing, code generation, how each library is
  made). They are in the sidebar of every language and lead to the page in English. The
  list is `ENGLISH_ONLY`, in `crates/xtask/src/translations.rs`.
- **Code**: everything between `` ` ``, every block of code with its comments,
  commands, names of settings, and the text of an error, because a reader looks for
  it as the program printed it.
- **The names of KMIP**, which the pages write in italics with a capital:
  *Create*, *Unique Identifier*, *Pre-Active*. The specification has them only in
  English.
- **Names** of products, of people and of documents.

## Translating a part

The unit of work is **a catalogue file**: one translator for each file at a
time. Two people in one file would have to join their changes by hand.

1. Read the glossary of the language, whole. A term that is not in it is added to it
   before it is used.

2. Ask for the texts that have no translation, about as many words as will be done
   in one go. The third argument is a catalogue, or a page, or the beginning of a path:

   ```bash
   cargo xtask translations todo es guides 3000 > /tmp/todo.txt
   ```

   ```text
   ## docs/kmip.md
   [1] What KMIP is
   [2] KMIP is the protocol that [key managers](1) and HSMs speak.
   ```

3. Write the translations in another file, each in one line with the number of
   its text, in any order. `=` says that the text is the same in the language: a
   name, or a link to a file.

   ```text
   [1] Qué es KMIP
   [2] KMIP es el protocolo que hablan los [gestores de claves](1) y los HSM.
   ```

4. Put them in the catalogue:

   ```bash
   cargo xtask translations fill es /tmp/todo.txt /tmp/done.txt
   ```

   A translation that lost something of its English (below) is not put, and the
   command says which and why. The rest is. Correct those and run it again.

5. Read what was done against the English, page by page, before committing it. The
   catalogue has both, one under the other, in the order of the pages.

A catalogue can also be edited directly, in a text editor or in a program for
catalogues such as Poedit: `msgid` is the English, and is never changed;
`msgstr` is the translation. Then `cargo xtask translations update es` writes
the file again as it is kept.

### Several translators of one language

Each one takes a group of catalogue files, and writes in no other. Of the glossary there
is one for all. These are good groups, by size and by their words:

| Group | Catalogues |
|---|---|
| 1 | `common`, `guides`, `evaluating`, `servers`, `operations` |
| 2 | `agility`, `c`, `go`, `rust` |
| 3 | `java`, `python`, `csharp`, `node`, `cpp` |

What each does with its group, for a language `xx`:

1. Read this page and `docs/translations/xx/glossary.md`, whole. If there is no glossary
   yet, whoever has group 1 writes it, and `common`, before the others begin.
2. For each catalogue of the group, again and again until `todo` prints nothing:
   `todo xx CATALOGUE 4000`, translate, `fill`. Give `todo` the name of the catalogue and
   not a page: a page also has texts of `common`.
3. A term that the glossary does not have goes into it at once, in the same words the
   others will use. Do not change a term that is there: ask for it.
4. Read each catalogue again from its beginning, each text against its English. The
   warnings first: they are the texts with *lost*, *destroy*, *undone*, *never*, *clear*
   and *only*.
5. `check` has to say `ok`, and `status` has to say `0` missing and `0` stale for the
   catalogues of the group.
6. Commit those files, and the glossary if it changed. Nothing else.

**Do not run `update` while others translate**: it writes every catalogue of the language.
It is run before the work begins, and by one person.

## The rules for a text

- **It says the same**, with nothing added and nothing left out. *May*, *must* and
  *should* are different words in every language.
- **A warning is translated whole and to the letter.** What follows `> [!WARNING]` is
  what stands between a reader and a key that is lost. If a warning is not
  understood, it is left in English and somebody is asked.
- **It reads as if it had been written in the language.** Short sentences. The order of
  the English is not kept if another is better.
- **What is code stays as it is**, and so do the marks: `**bold**`, `*italics*`,
  `` `code` ``, `<br>`.
- **A link is `[text](1)`**: the text is translated, and the number says where it leads.
  The links of a text can change their order, each with its number.
- **A `|` in a cell of a table is written `\|`**, as in the English.
- **A text that begins with a number and a point is a list for Markdown**: "5696. It is the
  port" is written `5696\. It is the port`, or begins with another word.
- **A diagram** is one text with its lines joined by `⏎`. Its labels are
  translated; its arrows and the names of its boxes are not.
- **Numbers stay**: versions, ports, times, sizes.
- Nothing says who translated a page, nor how: the catalogues have no names.

The check compares the code, the links, the HTML, the names of KMIP in italics and the
numbers of each translation with those of its English, and that it is still one
paragraph or one cell. The names are those of the tables of [`spec/`](../spec/README.md):
other words in italics are translated. It cannot tell whether the sentence is right.

## Seeing it

Build the website in English and in the language, and open the page:

```bash
cargo xtask site es
python3 -m http.server --directory target/site/book 8000
```

Then <http://localhost:8000/es/>. It needs mdBook
([the website](website/README.md#building-and-previewing-it)). Without the name of a
language, `cargo xtask site` builds all of them.

```bash
cargo xtask translations check
```

says whether every catalogue can be read and agrees with its English; it is a part
of `cargo xtask check`, which every pull request has to pass. A language that
is behind passes. How far behind it is, by catalogue:

```bash
cargo xtask translations status
```

## Bringing a language up to date

Pull requests that change the English pages do not touch the catalogues. Before
a release, somebody does, for all the languages at once:

```bash
cargo xtask translations update
```

It adds to each catalogue the texts that are new, takes out those that are no
longer in any page, and marks as **stale** (`#, fuzzy`) the translation of a
text that changed, with the English it was made from. The website shows a stale one
in English. `todo` gives it with what it said before:

```text
## was: The key is made by the server.
## had: La clave la hace el servidor.
[7] The key is made by the server, or by the program.
```

`fill` takes the mark away. The notes of the release say how complete each
language is, from `status`.

## A new language

1. Its code and its own name go in `LANGUAGES`, in `crates/xtask/src/translations.rs`.
   The code is the one browsers use (`es`, `pt-BR`, `zh-Hans`), and it is also the
   directory and the address. The list has the nine there are.
2. Write `docs/translations/<language>/glossary.md`:
   [the one of Spanish](translations/es/glossary.md) shows what it has to say.
3. Make its catalogues, all without translations:

   ```bash
   cargo xtask translations update xx
   ```

4. Translate them, one catalogue after another. `common` is first: it has the
   sidebar and the words of the website. Then `guides`, where a reader
   begins.
5. Add the language to the line of languages at the top of the [README](../README.md).

## What a catalogue may have

`cargo xtask` reads the part of the format that it writes, and refuses
anything else with the number of the line, because what it skipped would be a
translation lost:

```text
# A note between translators, if there is one.
#: docs/kmip.md
#, fuzzy
#| msgid "The English that was translated, if it changed."
msgid "The English."
msgstr "The translation, or nothing."
```

| Refused | Who writes it |
|---|---|
| Entries that are no longer used, `#~` | `msgmerge`, and some editors: delete them |
| `#.`, `msgctxt`, `msgid_plural`, flags other than `fuzzy` | Tools that take the texts out of programs |
| The same text twice, in one file or in two | |
| A header with names, dates or the name of a program | Most editors: `update` writes the header again |

Strings folded in several lines are read, and `update` joins them: a change of a
sentence is a change of one line.

## What is not translated yet

The panel of keyboard shortcuts, the names of the colour themes and the line that
says how many results a search has are written by mdBook, in English.

The search of each language looks in its own pages, and needs nothing from a
translator. It finds a word with or without its accents, and by its beginning, but does
not know that two forms of a word are the same one. The pages that are only in
English are found from the search in English.

Arabic, Hebrew and other languages written from right to left are not in the
list: [what they need](decisions/0091-the-documentation-in-several-languages.md#a-language-written-from-right-to-left).
