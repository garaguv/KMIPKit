# Code generation from the specification

Protocol numbers (tags, enumeration values and mask bits) are never typed by
hand ([decision 0005](decisions/0005-no-hardcoded-protocol-constants.md)).
They are extracted from the OASIS specification and turned into Rust, and
from there into C, Java, C#, C++, Python, Go and Node.js: one source for every language.

Everything here is run with `cargo xtask <command>`, the repository's own
tool (`crates/xtask`); `cargo xtask help` lists the commands.

## Pipeline

```
OASIS .docx (2.0, 2.1, 3.0)
   │  cargo xtask extract-spec <docs-dir>
   ▼
spec/<version>/{tags,enumerations,masks}.csv     committed; copied from the documents
spec/corrections.csv                             committed; written by hand
   │  cargo xtask codegen
   ▼
crates/kmipkit/src/spec/generated/{tags,enumerations,masks}.rs   committed; never edited
   │  cargo xtask ffi          (with the Rust source of the payloads)
   ▼
crates/kmipkit-ffi/include/*.h, src/generated.rs                 committed; never edited
   │  cargo xtask java | csharp | cpp | python | go | node
   ▼
the generated part of each binding                               committed; never edited
```

`cargo xtask generate` runs all of it after the extraction, in that order. It
is the only command to remember after a change of `spec/`, `vendors/`,
`profiles/` or the source of an operation; `cargo xtask generate --check` says
all that is out of date.

Generated files are committed, so building the library runs no generator:
a build needs only the compiler. Every generator has `--check`, which
fails when a committed file is not what its sources generate; CI runs them
all.

| Command | When to run it |
|---|---|
| `cargo xtask extract-spec <docs-dir>` | When the specification documents change. Needs the OASIS `.docx` files laid out as `<docs-dir>/<version>/kmip-spec-v<version>.docx`. They are not part of this repository. |
| `cargo xtask generate` | After changing anything below: it runs the eight commands that follow, in order. |
| `cargo xtask codegen` | After changing anything in `spec/` or in the generator. |
| `cargo xtask codegen --check` | Run by CI: fails if the committed generated code is out of date. |
| `cargo xtask ffi` | Generates the C ABI of the operations and the C headers, constants included, from the Rust source and these tables ([c-abi.md](c-abi.md#how-it-is-made)). `--check` is run by CI. |
| `cargo xtask java`, `csharp`, `cpp`, `python`, `go`, `node` | Generate the requests, responses, structures and constants of each binding from the C headers and these tables ([java.md](java.md), [csharp.md](csharp.md), [cpp.md](cpp.md), [python.md](python.md), [go.md](go.md), [node.md](node.md)). Run the six after `cargo xtask ffi`. `--check` is run by CI. |

## Step 1: extraction

`crates/xtask/src/extract.rs` reads each specification and copies every
two-column `Name | Value` table from:

- the *Enumerations* chapter: the *Tag Enumeration* table to `tags.csv`, every
  other table to `enumerations.csv` (the `enumeration` column is the section
  title without the word "Enumeration");
- the *Bit Masks* chapter: every table to `masks.csv`.

The number and the title of every section go to `sections.csv`.

Rows are copied **as written**, including `(Reserved)`, `(Unused)` and
`Extensions` rows and any typo, so that each CSV can be compared line by line
with the document. Only cosmetic changes are made to values: the `0x` prefix
and spaces are removed, en dashes become `-`, letters are upper-cased.
Superscripts are written with `^` (the document's "GF(2<sup>8</sup>)" becomes
`GF (2^8)`, not the misleading `GF (28)`).

The SHA-256 of each document is recorded in `spec/sources.csv`, so anyone can
check that the tables come from the published files.

Extraction stops with an error if it finds a `Name | Value` table outside the
two chapters or two tables in one section, rather than guessing.

## Step 2: corrections

`spec/corrections.csv` lists every deliberate deviation from the documents:

| Column | Meaning |
|---|---|
| `version`, `table`, `value` | The row being corrected. |
| `document_name` | The name exactly as the document writes it. If the document changes, the correction stops matching and generation fails, so corrections never go stale silently. |
| `corrected_name` | The name used instead. |
| `reason` | Why, with evidence. |

A correction that matches no row is also an error.

One name is read both ways in JSON and XML: *Mask Generator* `MFG1`, the typo of
the table, is taken as `MGF1`, since a server that follows the table writes it.
The library writes `MGF1`.

## Step 3: generation

`crates/xtask/src/codegen.rs` merges the three versions of each table into one
Rust type ([decision 0004](decisions/0004-generic-enums-with-version-metadata.md)):

- the *Tag* table becomes `enum Tag`, plus `EXTENSION_TAGS` from its
  *Extensions* row;
- every enumeration becomes an `enum` implementing `spec::Enumeration`;
- every mask becomes a `struct` implementing `spec::Mask`, with one constant per
  bit;
- `tag_values.rs` maps each tag whose values are enumeration or mask entries
  to that table, for the XML and JSON encodings. The table is the one with the
  same name as the tag, unless `TAG_VALUE_OVERRIDES` in `codegen.rs` says
  otherwise: some tags reuse another table (*Mask Generator Hashing
  Algorithm* uses *Hashing Algorithm*; the 3.0 link attributes use *Unique
  Identifier*). Each override cites the sentence of the specification it
  comes from, and an override naming an unknown tag or table is an error.

- `operation_lines.rs` has a line for each operation, what it is for. It comes from
  [`docs/operations.yaml`](operations.yaml), as its pages do, and
  `protocol::description` gives it.

Every entry carries a `VersionSet` with the versions whose table lists it.
`(Reserved)`, `(Unused)` and `Extensions` rows are not entries. Each generated
table keeps one line per specification row so that it reads like the document.

Generation fails, instead of guessing, if:

- one value has different names in different versions;
- a value is malformed, or a mask value is not a single bit;
- two names produce the same Rust identifier or the same wire name.

### Identifiers

Specification names become Rust names with fixed rules
(`crates/xtask/src/ident.rs`):

| Name in the specification | Rust |
|---|---|
| `Symmetric Key` | `SymmetricKey` |
| `AES` (all capitals: an acronym) | `Aes` |
| `Re-key` | `ReKey` |
| `SHA3-256` (two numbers in a row) | `Sha3_256` |
| `Polynomial Sharing GF (2^16)` | `PolynomialSharingGf2_16` |
| `MAC Generate` (mask bit) | `MAC_GENERATE` |

A name that cannot follow the rules (only `3DES`, which starts with a digit)
has an explicit entry in `OVERRIDES` in that file.

### Wire names

The XML and JSON encodings name tags, item types, enumeration values and mask
bits with the normalization of KMIP Profiles §5.4.1.1, implemented by
`ident::wire_name` and stored in every entry (`Entry::wire_name`):

| Name in the specification | Wire name |
|---|---|
| `Symmetric Key` | `SymmetricKey` |
| `3DES` (leading digits move to the end of the word) | `DES3` |
| `SHA-256` | `SHA_256` |
| `PKCS#11 Function` | `PKCS_11Function` |
| `IV/Counter/Nonce` | `IVCounterNonce` |
| `Polynomial Sharing GF (2^8)` | `PolynomialSharingGF2_8` |

Rust names and wire names are separate on purpose: Rust names follow Rust
conventions (`IvCounterNonce`), wire names follow the Profiles exactly.

## Known gaps in the source documents

These are not corrected, because the specification is consistent with itself
on them; they are recorded for the encoding work:

- Some OASIS test vectors use names that the specification does not define
  (`ResultReason=NotAuthorized`, `CryptographicUsageMask=ContentCommitment`);
  see [testing.md](testing.md#known-deviations).
- The functions and the return codes of the *PKCS#11* operation are defined by
  the PKCS#11 standard, not by KMIP, and are not in its tables:
  [below](#the-values-of-pkcs11).
- The *Tag Enumeration* table of KMIP 3.0 names tag `0x420192`
  *Derivation Object Link*, while its §4.35.5 says *Derivation Base Object
  Link*. The table name is used.

## The values of PKCS#11

KMIP says what the numbers of the *PKCS#11* operation are and lists none of
them. Two tables of their own have them, each written from a header of PKCS#11
([where from](../spec/README.md)), and they are constants of every language as
the rest:

| Table | Enumeration | The numbers |
|---|---|---|
| `spec/pkcs11-functions.csv` | `Pkcs11Function` | The place of the function in `CK_FUNCTION_LIST_3_0`, from 1 (KMIP 2.1 §11.38). |
| `spec/pkcs11-return-codes.csv` | `Pkcs11ReturnCode` | Its `CK_RV` (KMIP 2.1 §11.39). |

In JSON and XML the library **writes these numbers in hexadecimal**, which
every server has to read, and **reads the names too**: the examples of the
*PKCS#11 Profiles* and the test case `PKCS11-M-1` have them. A function has the
name of PKCS#11 (`C_Initialize`), and a return code that of its C macro without
`CKR_` (`OK`, `BUFFER_TOO_SMALL`), as PKCS#11 Profiles 3.1 says in §4.3.1. Upper
and lower case and underscores are read as in any other name: they do not
matter, unless reading is strict. What is no name of these tables is refused,
`CKR_OK` too.

## Vendor tables

The same command generates one module per directory of `vendors/`, from its
`vendor.yaml`: tables of the same kind, with the version of the product each
row exists since. It also writes, from `crates/xtask/src/vendor_format.rs`, what
says how that file is written: the JSON Schema
(`docs/schemas/kmip-vendor.schema.json`), `vendors/example.yaml` with its
comments, the tables of `vendors/README.md` and those of `docs/vendors.md`. All
come from one table of keys, that of the reader
(`crates/kmipkit/src/vendors/format.rs`, `KEYS`), which the library, `kmipkit
vendor check` and this command share. How to add a vendor is in
[vendors.md](vendors.md).

## Server profiles

The same command generates `crates/kmipkit/src/profiles/generated.rs`, a
function and a static table per directory of `profiles/`, from its
`profile.yaml`, and the JSON Schema of the format,
`docs/schemas/kmip-profile.schema.json`, from the table of settings. It reads
each file with the module the library loads profiles with at run time
(`crates/kmipkit/src/profiles/format.rs`, included by `#[path]`), so a
built-in profile obeys the same rules as a loaded one, and fails on what
that module refuses, with the line and the key. The format is
[profiles/format.md](profiles/format.md); how to add a profile,
[profiles.md](profiles.md#adding-a-profile).

## What editors are given

It also writes, from `crates/xtask/src/editors.rs`, the JSON Schema of a
policy of crypto-agility, `docs/schemas/kmip-policy.schema.json`, whose
fields, operations, object types and values of each enumeration and mask
come from the tables of `spec/`; a copy of the five schemas of
`docs/schemas/` in each plugin of `ides/`; and the snippets of VS Code and
the live templates of JetBrains, from one file, `ides/snippets.txt`, each of
whose words must be in the compiled example it names. A test of
`kmipkit-agility` (`src/schemas.rs`) checks that the readers and the
schemas agree. [editors.md](editors.md) says what the plugins do.

## Rules

- Do not edit files under `generated/`. Change `spec/` or the generator.
- Do not edit the extracted CSV files by hand either: fix the document's
  mistake in `spec/corrections.csv`, with a reason.
