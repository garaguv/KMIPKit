# Stability

Part of the [Node.js guide](../node.md).

The package is new. Its interface follows Semantic Versioning from its first
version, 1.3.0: only a MAJOR breaks a program ([what a version number
says](../releases.md#what-a-version-number-says)), with one exception: a MINOR
may make the library stricter where that makes a program safer
([where](../releases.md#where-a-minor-may-be-stricter)).
1.5.0 is the one version that went further ([why](../decisions/0084-one-way-in-the-eight-languages.md), [what to change](../upgrading-to-1.5.0.md)), and 1.6.0 changed how two items [are compared](../upgrading-to-1.6.0.md#in-one-package-only). What is under it, the Rust
library and its C ABI, is the one every binding uses, stable since 1.0.0; the
JavaScript has the same tests as the other languages, but nobody has used it
in production yet that we know of. It has one maintainer.

## What does not change

| What | Why it can be relied on |
|---|---|
| The classes of errors, their `code` and their `kind` | The kinds of error of the library, never renumbered ([decision 0018](../decisions/0018-errors-have-a-kind-with-a-number.md)) |
| Which kind comes from where (`KmipServerError` or `KmipLibraryError`, `error.origin`) | Part of the interface ([decision 0032](../decisions/0032-where-an-error-comes-from-and-the-librarys-logs.md)) |
| The names and numbers of the constants | KMIP's, generated from the tables of the specification. They change only if the specification does. |
| The names of the operations and fields | The specification's, in camel case; the shortcuts are those of the Rust library |
| What is sent by default | What KMIP says. What a particular server needs is a setting, off by default ([decision 0013](../decisions/0013-standard-first-flexible-on-request.md)). |

## The public interface

What `kmipkit`, `kmipkit/constants`, `kmipkit/operations`,
`kmipkit/types`, `kmipkit/vendors`, `kmipkit/probe` and `kmipkit/telemetry` export, and what
this guide describes. `kmipkit/internal` is not part of it: it is for
`kmipkit-agility`, which asks for the same minor version for that reason.
The text of an error, of a hint and of the logs is for people and changes:
decide by the class, `code`, `kind`, `origin` and `resultReason`.

## What a MINOR may add

| What may be added | What a program does about it |
|---|---|
| A value of an enumeration of KMIP, or a vendor's | Nothing: a number with no name yet is received as it is, and `valueName` gives `null` for it. A `switch` needs its `default`. |
| A field of a request or a response, a setting, a shortcut | Nothing: each is optional, and its default keeps what there was |
| A kind of error | Catch `KmipError` after the classes you know ([what to catch](errors.md#what-to-catch)). A kind of a newer library that this package does not know is an `InternalError`. |
| A kind of event of the trace | Ignore the kinds you do not know |
| A type that TypeScript checks better | It may show a mistake that was not seen. A type is made stricter in a PATCH only when it was wrong. |

KMIP 3.0 is still a draft at OASIS. What the library has of it follows the
draft, and will follow the standard if it changes. The format of a server
profile is settled: a file with `format: 1` will be read the same way by
every later version ([format](../profiles/format.md)).

## Versions of Node.js

22.13 and later. A version stops being supported in a MINOR, not before its
long-term support ends: 22 ends on 2027-04-30. The changelog says it.

## Upgrading

1. Read the [changelog](../../bindings/node/CHANGELOG.md) between the two
   versions.
2. `npm install kmipkit@X.Y.Z`, and with it the `kmipkit-agility` of the same
   minor version, if the program has it. The package carries its library:
   there is nothing else to change, unless `KMIPKIT_LIBRARY` names one.
3. Compile. TypeScript finds what was renamed. What it cannot find is a
   change of behaviour: those are the entries to read.
4. Try the program against your server before trusting it. The library is
   tested against three real servers ([which](../interop.md#servers-tested)).

## Known gaps

What does not work, and what to use then, is in
[the guide](../node.md#what-does-not-work-and-what-to-use-then).
