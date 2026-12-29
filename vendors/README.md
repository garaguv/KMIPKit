# The file of a vendor

What a vendor's product adds to KMIP is one file, `vendor.yaml`: its tags, the
values it adds to KMIP's enumerations, its operations, the bits it adds to
KMIP's masks and its vendor attributes. This page is its format. From the file
KMIPKit makes the constants of the eight languages; a program can also load it
while it runs.

**To add your product, begin with [the guide](../docs/vendors.md#adding-a-vendor)**:
copy [`example.yaml`](example.yaml), fill it in, check it, send it. Nothing in the
file says where the code goes: each block and each type has its place
([what each becomes](../docs/vendors.md#what-each-block-becomes)).

- [The least there can be](#the-least-there-can-be)
- [The blocks](#the-blocks)
- [The keys](#the-keys)
- [What KMIP leaves to vendors](#what-kmip-leaves-to-vendors)
- [Help while you write](#help-while-you-write)
- [Checking a file](#checking-a-file)
- [What a reader refuses](#what-a-reader-refuses)
- [The versions of the format](#the-versions-of-the-format)

## The least there can be

<!-- generated: minimal -->

```yaml
format: 1
product: Acme KMS
tags:
  rows:
    - { value: "54A001", name: Rack Position, type: Integer }
```

<!-- /generated -->

Everything else is optional. [`example.yaml`](example.yaml) has all of it, with
each key explained where it is used: what it is, what happens without it, and a
common mistake.

## The blocks

| Block | What goes in it | Its numbers |
|---|---|---|
| `tags` | What has a tag of its own: a field of a request or of an answer, an attribute, a structure. | `540000` to `54FFFF` |
| `enumerations` | The values the product adds to an enumeration, in a table under its name in KMIP: a type of object, an algorithm, a reason of a failure. **An operation is a value of `Operation`.** | `80000000` to `8FFFFFFF` |
| | The values of an enumeration of your own, under the name of its tag, which is in `tags` with `type: Enumeration`. | The same |
| `masks` | The bits the product adds to a mask, in a table under its name in KMIP. | Those no version of KMIP uses |
| `attributes` | The *Vendor Attributes*: attributes that have a name in place of a tag. | None |

`tags`, `attributes` and each table of `enumerations` and `masks` have their
things in a list, `rows`. What is said beside `rows` (`since`, `evidence`), or at
the beginning of the file, holds for every row that does not say its own.

A *Message Extension* needs nothing here: it is a structure of KMIP with the
*Vendor Identification* and the fields you want, whose tags go in `tags`.

## The keys

**Every value is a text.** Numbers go between quotes: without them the reader
takes them as well, but an editor marks them. There are no other keys than these,
and one that is not here is an error.

### Of the file

<!-- generated: keys of the file -->

| Key | What it is | If it is left out | Example |
|---|---|---|---|
| `format` | The number of this format, so that it can grow. | **Required** | `format: 1` |
| `product` | The name of the product, as people say it. It is how a program names the product. | **Required** | `product: Acme KMS` |
| `short_name` | What the product is called in code: `acme` gives `Acme.Tag.RACK_POSITION` in Java and Python, `acme::Tag::RackPosition` in Rust and C++. | It is made from `product`: `Acme KMS` gives `acme_kms`, and `AcmeKms.Tag.RACK_POSITION`. | `short_name: acme` |
| `website` | The page of the product, for whoever reads the file or the documentation of the code. | No page is given. | `website: https://example.com/acme-kms` |
| `since` | The first version of the product that has it. Said for the file or for a table, it holds for all its rows, but for those that say their own. | Every version has it, as far as anybody knows. | `since: "2.1.0"` |
| `since_is` | What is known of the versions before `since`: `introduced`, that they do not have it, and a request that uses it is not sent to them; `verified`, nothing, because `since` is only the oldest version that was looked at. | It is `introduced`. | `since_is: introduced` |
| `tags` | What has a tag of its own: a field of a request or of an answer, an attribute, a structure. | The product has none. | `tags:` |
| `enumerations` | The values the product adds to the enumerations of KMIP, a table for each, under the name KMIP gives it (`Object Type`). An operation is a value of `Operation`. The values of an enumeration of your own go under the name of its tag, which is in `tags` with the type `Enumeration`. | The product adds none. | `enumerations:` |
| `masks` | The bits the product adds to the masks of KMIP, a table for each, under the name KMIP gives it (`Cryptographic Usage Mask`). | The product adds none. | `masks:` |
| `attributes` | The Vendor Attributes of the product: attributes that have a name in place of a tag. | The product has none. | `attributes:` |

<!-- /generated -->

### Of a table

`tags`, `attributes`, and each table of `enumerations` and of `masks`.

<!-- generated: keys of a table -->

| Key | Where | What it is | If it is left out | Example |
|---|---|---|---|---|
| `since` | Any | The first version of the product that has it. Said for the file or for a table, it holds for all its rows, but for those that say their own. | Every version has it, as far as anybody knows. | `since: "2.1.0"` |
| `since_is` | Any | What is known of the versions before `since`: `introduced`, that they do not have it, and a request that uses it is not sent to them; `verified`, nothing, because `since` is only the oldest version that was looked at. | It is `introduced`. | `since_is: introduced` |
| `vendor_identification` | `attributes` | The Vendor Identification of these attributes, as it travels: the one of the product when nobody has changed it. | **Required** | `vendor_identification: acme` |
| `evidence` | Any | What shows that it is so: a page of a manual and its date, a file of public sources and its version. Said for a table, it holds for all its rows, but for those that say their own. It helps a reader to check a file that was not written by whoever makes the product. | Nothing is missing if the product is yours: the file is your word. | `evidence: Administration guide, 2026-03, page 12` |
| `rows` | Any | The list, a row for each thing. | **Required** | `rows:` |

<!-- /generated -->

### Of a row

<!-- generated: keys of a row -->

| Key | Where | What it is | If it is left out | Example |
|---|---|---|---|---|
| `since` | Any | The first version of the product that has it. Said for the file or for a table, it holds for all its rows, but for those that say their own. | Every version has it, as far as anybody knows. | `since: "2.1.0"` |
| `since_is` | Any | What is known of the versions before `since`: `introduced`, that they do not have it, and a request that uses it is not sent to them; `verified`, nothing, because `since` is only the oldest version that was looked at. | It is `introduced`. | `since_is: introduced` |
| `evidence` | Any | What shows that it is so: a page of a manual and its date, a file of public sources and its version. Said for a table, it holds for all its rows, but for those that say their own. It helps a reader to check a file that was not written by whoever makes the product. | Nothing is missing if the product is yours: the file is your word. | `evidence: Administration guide, 2026-03, page 12` |
| `value` | A tag | The number of the tag. | **Required** | `value: "54A001"` |
| `value` | A value | The number of the value. | **Required** | `value: "8000A001"` |
| `value` | A bit | The bit, one only, of those that no version of KMIP uses. | **Required** | `value: "01000000"` |
| `attribute_name` | An attribute | The Attribute Name, as it travels, to the letter. | **Required** | `attribute_name: rack-room` |
| `name` | Any | Its name for people, from which each language makes its own: `Rack Position` gives `RackPosition` or `RACK_POSITION`. | **Required** | `name: Rack Position` |
| `wire_name` | A tag, a value, a bit | How the product writes it in JSON and in XML, to the letter. | It is written there as a number, which is what KMIP says for what is not of KMIP. | `wire_name: RackPosition` |
| `type` | A tag, an attribute | The type of its value, by the name KMIP gives it. | **Required** | `type: Text String` |
| `fields` | A tag | For a tag of type `Structure`: the names of the tags that go inside, of KMIP or of this file. | The documentation does not say what is inside. | `fields: [Rack Position, Unique Identifier]` |
| `client` | An attribute | Who writes it: `sets`, a client may send it; `reads`, only the server writes it. | **Required** | `client: sets` |
| `description` | Any | What it is and when it is used, in one line of English. It goes in the documentation of the constant in every language. | The documentation has only its name, its number and its versions. | `description: Where the unit is, counted from the bottom of the rack.` |
| `until` | Any | The last version of the product that has it. | The product still has it. | `until: "3.4.0"` |

<!-- /generated -->

What a file says does not show more in a log: in a trace, a preview and the text of an
item, a text or a number under a tag of the file is `(hidden)`, whatever its `type` and
its `description` are ([what a trace never
shows](../docs/diagnostics.md#what-a-trace-never-shows)). The names are shown, and so are
the values of an enumeration.

### What each value may be

<!-- generated: forms -->

| Key | Its value |
|---|---|
| `format` | The number 1 |
| `product` | One line of letters, digits, spaces and - _ . , : / # ( ) + ^, that begins with a letter or a digit |
| `short_name` | Small letters and digits, with _ between words, that begins with a letter and is not a word that a language keeps for itself |
| `website` | An address that begins with https:// or http://, without spaces |
| `since`, `until` | A version of three numbers, major.minor.patch |
| `since_is` | Introduced or verified |
| `vendor_identification` | Letters, digits, _ and . |
| `evidence` | One line of ASCII without a backquote |
| `value` of a tag | Six hexadecimal digits, from 540000 to 54FFFF |
| `value` of a value | Eight hexadecimal digits, from 80000000 to 8FFFFFFF |
| `value` of a bit | Eight hexadecimal digits with one bit, of those KMIP leaves free |
| `attribute_name` | Visible ASCII characters, without spaces, quotes or \ |
| `name` | One line of letters, digits, spaces and - _ . , : / # ( ) + ^, that begins with a letter and is not Self, Super nor Crate |
| `wire_name` | Letters, digits and _, beginning with a letter, and nothing that XML writes for an item without a name (TTLV, x540001) |
| `type` | Structure, Integer, Long Integer, Big Integer, Enumeration, Boolean, Text String, Byte String, Date Time, Interval or Date Time Extended |
| `fields` | A list of names of tags |
| `client` | Sets or reads |
| `description` | One line of ASCII without a backquote nor any of " \ < > [ ] { } * & @ \|, which are not text in the comments of some language |

<!-- /generated -->

## What KMIP leaves to vendors

The same in KMIP 2.0, 2.1 and 3.0 but for the masks:

| What | Which | Where KMIP says it |
|---|---|---|
| Tags | `540000` to `54FFFF` | The last row of the *Tag Enumeration*, *Extensions*. A tag of KMIP begins with `42`, one of a vendor with `54`. |
| Values of an enumeration | `80000000` to `8FFFFFFF` | The last row of each enumeration that vendors may add to, *Extensions* `8XXXXXXX`. That of *Operation* too. |
| Bits of *Cryptographic Usage Mask* | `01000000` to `80000000` | *Extensions* `XXX00000`; KMIP uses `00100000`, `00200000`, `00400000` and `00800000` itself |
| Bits of *Storage Status Mask*, *Protection Storage Mask* and *Object Class Mask* | `00010000` to `80000000` | *Extensions* `XXXXXXX0` in 2.0 and 2.1, and `XXXX0000` in 3.0: here, only those that every version leaves |
| *Vendor Attributes* | Any *Attribute Name*, beside a *Vendor Identification* of letters, digits, `_` and `.` | *Vendor Attribute*, among the attributes |

Two vendors may use the same number for different things: nobody shares them
out. That is why a program says whose an item is
([the rules](../docs/vendors.md#the-rules)), and why the number of another
vendor in your file is not an error.

## Help while you write

[`kmip-vendor.schema.json`](../docs/schemas/kmip-vendor.schema.json) is the format
as a JSON Schema. An editor that has the YAML language server (VS Code with the
YAML extension, Neovim, Helix, Zed, the JetBrains IDEs) completes the keys and
the names of KMIP, explains each, and marks what is wrong, with this first line,
which the example has:

```yaml
# yaml-language-server: $schema=https://garaguv.github.io/KMIPKit/docs/schemas/kmip-vendor.schema.json
```

The [plugins](../docs/editors.md) for VS Code and for the JetBrains IDEs apply it
without the line to the files named `vendor.yaml` in a folder of `vendors/`, and to `*.kmip-vendor.yaml`. An editor does not see everything:
the reader does.

## Checking a file

With [the command line of KMIPKit](../docs/cli.md#install), without this
repository and without a server:

```console
$ kmipkit vendor check vendor.yaml
vendor.yaml:9:14: tags[0].value: "420001" is not right; it must be six hexadecimal digits, from 540000 to 54FFFF: `value: "54A001"`
vendor.yaml:11:7: tags[0].wirename: the format has no such key; is it "wire_name"?
```

It says all that is wrong at once, each with its line, what it must be and an
example. In a copy of this repository, `cargo xtask vendor check` does the same
with every file of `vendors/`, or with the files it is given. The reader is one:
that of the library, which a program loads a file with.

## What a reader refuses

Besides what the tables above say:

- a tag, a value, an *Attribute Name* or a `wire_name` that is twice in its
  table;
- two names that some language would write the same (`Rack Room` and
  `Rack-Room`), or that some language keeps for itself;
- a `wire_name` that KMIP gives to a tag, or to a value of the same enumeration
  (for a reader, one that differs only in underscores is the same);
- a table that is not an enumeration or a mask of KMIP that vendors may add to,
  nor the name of a tag of the file;
- a field that is not a tag of KMIP nor of the file; `fields` in what is not a
  `Structure`;
- `until` before `since`;
- the short name, or the product, of a file that KMIPKit has already;
- what YAML has and this format does not: anchors, aliases and tags (`&a`, `*a`,
  `!x`), a second document, a key twice in a mapping;
- a file of more than 64 KiB, or a list of more than 256 rows.

## The versions of the format

This is `format: 1`, from KMIPKit 1.6.0 on. What it accepts is read the same way
by every later version; what does not fit in it will have another number, and
this one will still be read.

**A file of KMIPKit 1.5.0 has no `format`.** A program that loads one goes on
loading it, with no change. The check asks for the format of now, and says each
key that changed:

| In 1.5.0 | Now |
|---|---|
| | `format: 1`, the first line |
| `source`, of the file; required | `website`; optional |
| `source`, of a table or a row; required | `evidence`; optional |
| `note`, of a vendor attribute | `description` |
| `note`, of any other row | `description` if it says what the thing is, `evidence` if it says what shows it |
| `since` and `since_is`, required | Optional |

KMIPKit 1.5.0 does not read a file with `format`.
