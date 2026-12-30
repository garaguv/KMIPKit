# The format of a server profile

A server profile says what a client needs, beyond KMIP, to talk to one
product at the versions it was prepared for: the settings, each with why
([profiles](../profiles.md)). This page specifies the file that holds one,
for the profiles built into KMIPKit (`profiles/<product>/profile.yaml`) and
for those a program loads at run time. It is an open format: any tool may
read or write it.

`format: 1` is settled: a file written as this page says will be read the
same way by every later version of the libraries. What does not fit in it
gets a new number, and this one is still read. A new setting or a new value
of one is not a new format: an older library says it does not know it, with
its line ([decision 0033](../decisions/0033-the-profile-probe.md)).
[`kmipkit-probe`](../probe.md) writes these files by measuring a server.

- [An example](#an-example)
- [The keys](#the-keys)
- [What a reader refuses](#what-a-reader-refuses)
- [What a profile never sets](#what-a-profile-never-sets)
- [The JSON Schema](#the-json-schema)
- [Loading a file](#loading-a-file)

## An example

```yaml
format: 1
product: Example KMS
vendor: cosmian            # optional: vendor tables the library has
identifies:                # optional: how Query names the product
  vendor_identification: example
  server_name: Example KMS
  version_from: server_version
versions: [1.2.0, 1.3.0]
source: the verification of 2026-12-10, image 1.3.0
settings:
  - setting: mask_names
    value: number
    since: 1.2.0
    note:
      date: 2026-12-10
      change: A mask is written as its number.
      reason: >-
        Over JSON the server refuses a mask written with the names of its
        bits.
      standard: >-
        Both forms are valid (KMIP Profiles 2.1 §5.4.1.6.4 for XML and
        §5.5.1.6.4 for JSON).
      evidence: masks_are_written_by_name_unless_told (codec/tests.rs)
```

The profile of Eviden KMS (formerly Cosmian KMS),
[`profiles/cosmian-kms/profile.yaml`](../../profiles/cosmian-kms/profile.yaml),
is a complete one.

## The keys

One YAML document: a mapping with these keys and no others. **Every value
is text**: `1.2.0`, `1` and `true` are the texts they spell, so a version
needs no quotes (quotes are allowed). An empty value is no value. A text
may span lines with a block scalar (`>-` folds the lines into one, `|`
keeps them); a value marked "one line" may not.

| Key | Required | Value |
|---|---|---|
| `format` | yes | `1`: the version of this format. A reader refuses a format it does not know. |
| `product` | yes | The product, as people call it (`Cosmian KMS`); one line, with at least one ASCII letter or digit. Its **name** is the same in lower case with `_` for every run of characters that are not ASCII letters or digits (`cosmian_kms`); a built-in profile's directory is the name with `-` (`cosmian-kms/`), and its Rust function the name. |
| `vendor` | no | The vendor tables of the product's own items, by the name of their directory in [`vendors/`](../../vendors/README.md) (`cosmian`): one the library has. A connection with the profile is then told the product, so that its items are read by name in JSON and XML ([vendors](../vendors.md)). |
| `identifies` | no | How the answer to *Query* names the product, for [detection](../profiles.md#detecting-the-profile-of-a-server). A mapping, below. |
| `versions` | yes | The versions of the product the profile was prepared for: a list of at least one `major.minor.patch`, each once. Any other version is refused by the library, never guessed. One with a suffix (`0.10.0-rc.1`) is written without it (`0.10.0`), and `source` says which was measured. |
| `source` | yes | Where what the profile says was measured. |
| `settings` | yes | A list of rows, below; it may be empty (`[]`): the product was measured and needs nothing beyond KMIP. |

`identifies`:

| Key | Required | Value |
|---|---|---|
| `vendor_identification` | yes | *Vendor Identification* of the answer to *Query*, compared whole, without regard to ASCII case. One line. |
| `server_name` | no | *Server Name* of *Server Information*, if it must match too, compared the same way. |
| `product_name` | no | *Product Name* of *Server Information*, likewise. |
| `version_from` | yes | Where the product's version is: `server_version` (*Server Version* of *Server Information*), the only value of format 1. |

A row of `settings`:

| Key | Required | Value |
|---|---|---|
| `setting` | yes | The name of a setting, below. |
| `value` | yes | One of its values. |
| `since` | yes | The first version of the product that needs it. |
| `until` | no | The last one, when a later version does not; absent while the newest still does. |
| `note` | yes | Why: the fields of an `INTEROP` note ([interop.md](../interop.md#marking-code-written-for-a-server)), every one required. |

`note`:

| Key | Value |
|---|---|
| `date` | When the server's behaviour was observed: `YYYY-MM-DD`. |
| `change` | What the client does with the setting that it would not do without it. |
| `reason` | What the server does, as observed. |
| `standard` | What the specification or the KMIP Profiles say, with the section. |
| `evidence` | What shows it: a test that runs without the server, or the request that measured it. In the libraries it is the note's `tested`. |

Two rows may not set the same setting for one version of `versions`; one
row may say what the standard already does (the profile then keeps
working if a default changes).

### The settings and their values

The default, the standard's, first. They are the settings of
[docs/profiles.md](../profiles.md#every-point-where-servers-differ), in
`snake_case`:

| `setting` | `value` |
|---|---|
| `tag_names` | `by_name`, `hexadecimal` |
| `enumeration_names` | `by_name`, `hexadecimal` |
| `mask_names` | `by_name`, `number` |
| `extension_names` | `hexadecimal`, `by_name` |
| `json_numbers` | `number`, `hexadecimal` |
| `json_date_times` | `text`, `hexadecimal` |
| `structure_types` | `omitted`, `written` |
| `xml_namespace` | `omitted`, `written` |
| `text_reading` | `lenient`, `strict` |
| `unreadable_attributes` | `fail`, `keep` |
| `negotiation` | `unreadable_is_refusal`, `only_refusals` |

## What a reader refuses

A file may come from someone else, so the reader of KMIPKit is strict, and
every refusal says the line, the column and the key
(`line 14, column 12: settings[0].value: mask_names is one of by_name,
number, not "numbers"`). It refuses:

- anchors (`&a`), aliases (`*a`) and tags (`!x`, `!!str`);
- more than one document, and an empty one;
- a key given twice in one mapping, and a key this page does not list;
- a file larger than 64 KiB (65 536 bytes), mappings and lists nested more
  than four deep, a list of more than 256 items;
- text that is not UTF-8, and a control character in a value (a tab or a
  line break only where a value may span lines);
- a setting, a value or a vendor it does not know, a version or a date
  not written as this page says (`major.minor.patch`, `YYYY-MM-DD`), a
  required key that is missing, an `until` before its `since`, and two
  rows that set one thing for the same version.

## What a profile never sets

A profile says how to talk to a product, not who the client is or where
the server is, and nothing that hides a fault or keeps secrets. These are
refused by name, with why, as the `setting` of a row or as a key anywhere
in the file:

| Never | Why |
|---|---|
| `identifier_check` | A response about another object is a fault whatever the server; only the program may stop checking it ([decision 0029](../decisions/0029-a-response-names-the-object-of-its-request.md)). |
| `keep_unread_answer` | What it keeps can hold secrets: keeping it is a decision of whoever diagnoses a server ([decision 0024](../decisions/0024-keeping-an-answer-that-cannot-be-read.md)). |
| `tls`, `credential`, `credentials` | TLS and who the client is belong to the program. |
| `host`, `port`, `path`, `https_path` | Where the server is belongs to the program. |

## The JSON Schema

[`kmip-profile.schema.json`](../schemas/kmip-profile.schema.json) describes the same keys for
editors that check YAML against a JSON Schema (with the YAML extension of
VS Code, for example, a first line
`# yaml-language-server: $schema=https://garaguv.github.io/KMIPKit/docs/schemas/kmip-profile.schema.json`;
the [plugins](../editors.md) apply it to files named `*.kmip-profile.yaml`). It is
generated from the table of settings of the reader
(`cargo xtask codegen`; CI fails if it is out of date). The reader is
what decides. It refuses what a schema cannot see: anchors, tags, keys
given twice, or two rows that set one thing for a version. And it reads
every value as text, so a value the schema wants as a string but YAML
reads as a number (`source: 2024`) is flagged by an editor and accepted
by the reader; quoting it satisfies both.

## Loading a file

| | Load, and give the profile at a version | Load only | Check only |
|---|---|---|---|
| Rust (feature `profile-files`) | `Profile::from_file(path, version)`, `Profile::from_str(text, version)` | `profiles::load_file(path)`, `profiles::load_str(text)`: the table, whose `at(version)` gives a profile | `profiles::validate(text)` |
| C | `kmip_profile_load_file(path, version, &profile, &error)`, `kmip_profile_load_text(text, version, &profile, &error)` | the same, with `version` null | `kmip_profile_validate(text, &error)` |
| Java | `Profile.fromFile(path, version)`, `Profile.fromString(text, version)` | `Profile.load(path)`, `Profile.loadText(text)` | `Profile.validate(text)` |
| C# | `Profile.FromFile(path, version)`, `Profile.FromString(text, version)` | `Profile.Load(path)`, `Profile.LoadText(text)` | `Profile.Validate(text)` |
| C++ | `Profile::from_file(path, version)`, `Profile::from_string(text, version)` | `Profile::load(path)`, `Profile::load_text(text)` | `Profile::validate(text)` |
| Python | `Profile.from_file(path, version)`, `Profile.from_text(text, version)` | `Profile.load(path)`, `Profile.load_text(text)` | `Profile.validate(text)` |
| Go | `kmipkit.LoadProfile(path, version)`, `kmipkit.ParseProfile(text, version)` | `kmipkit.LoadProfileFile(path)`, `kmipkit.LoadProfileText(text)` | `kmipkit.ValidateProfile(text)` |
| Node.js | `Profile.fromFile(path, version)`, `Profile.fromText(text, version)` | `Profile.load(path)`, `Profile.loadText(text)` | `Profile.validate(text)` |

A loaded profile belongs to the library for as long as the program runs:
`find` and detection see it as they see the built-in ones. Loading the same
profile twice gives the first; a profile of a product and version the
library already has is refused unless it says exactly the same (the file of
a built-in profile, loaded, gives the built-in one) or that one is built in and
says nothing (no setting, no vendor, no `identifies`), and then the one loaded wins, from 1.6.1 on; a program loads at
most 256 profile files.
Loaded once, it also serves [crypto-agility](../agility.md), from 1.6.0 on, whichever of the two libraries is used first
(in C, after one call of `kmip_loaded_also(kmip_agility_loaded)`).
[docs/profiles.md](../profiles.md#loading-a-profile-at-run-time)
says more.
