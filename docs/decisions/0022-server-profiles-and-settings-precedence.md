# 0022. Server profiles, and the settings of a call before the connection's

**Status:** Accepted · 2026-12-09. Amended by
[0031](0031-discovering-and-loading-server-profiles.md) (a profile is one
YAML file, may be loaded at run time, and says how the server names
itself)

## Context

The library talks to every KMIP server. A program may talk to several at
once, and must never have to ask which one it is talking to
(`if server == X`). Servers differ in two ways:

- **Where KMIP allows two forms.** The KMIP Profiles let JSON and XML write
  a tag, an enumeration value or a mask by name or as a number, numbers as
  JSON numbers or hexadecimal strings, a structure with or without its type,
  XML with or without a namespace. A server must read every form; some read
  only one.
- **Where a server does not follow KMIP.** It answers in a form KMIP does
  not define, sends attributes not as KMIP defines them, or answers a
  version it does not speak in the layout of another.

[Decision 0013](0013-standard-first-flexible-on-request.md) made the
standard the default and every adaptation an option, and
[decision 0017](0017-client-decisions-are-settings.md) made every decision
of the client a setting with a default, set once on the builder. Two things
were missing:

- **Which settings a given server needs** was known only from the notes in
  the code (`// INTEROP`) and the reports of the verification: a program had
  to find them and repeat them.
- **A call could not choose.** One request may need a form the rest of the
  connection does not (a server that reads masks as numbers in one
  operation only, a test that sends both forms on one connection).

Every choice was also not a setting yet: masks in JSON were always written
as numbers, which KMIP allows but its test cases never do, because one
server needed it; the reading of names that differ in underscores and the
treatment of an unreadable answer to *Discover Versions* were always on.

## Decision

- **Three levels, the most specific first.** What a message uses is what
  **the call** says (`Call`, `Batch`, `CallOptions` for `send_with`,
  `validate_request` and `preview_request`, and their asynchronous and C
  counterparts), then what **the connection** says (the builder, its pool,
  `kmip_options`), then what **the server's profile** says, and, where none
  says anything, **the standard**. The result does not depend on the order
  in which a builder is told things.
- **A profile is a product at a version** (`profiles::cosmian_kms("5.30.0")`,
  `profiles::find("Cosmian KMS", "5.30.0")`, in C `profile_product` and
  `profile_version` of `kmip_options`): the list of settings that make the
  client work with that server, each with the note that says why (date,
  change, reason, what the standard says, the test). It is chosen per
  connection. Its function is named after the product, as Rust names things.
- **A profile knows only the versions it was prepared for.** Any other is an
  error that names the known ones and suggests the nearest older one, for
  the program to choose explicitly: a newer server may have fixed what a
  profile works around, or broken something else, and the library cannot
  know which.
- **Profiles are data, beside the vendor tables.** `profiles/<product>/`
  holds `profile.csv` (product, the vendor tables of its items, the versions
  known, where it was measured) and `settings.csv` (one row per setting,
  with the versions that need it and the fields of an `INTEROP` note);
  `cargo xtask codegen` generates `crates/kmipkit/src/profiles/generated.rs`
  from them, as it generates the vendor tables from `vendors/`, and fails on
  a setting, a value or a version it does not know, or a row without a note.
- **A profile is not a vendor extension**
  ([decision 0012](0012-vendor-extensions.md)). The items a vendor adds stay
  named by their type where they are used. A profile may name the vendor
  tables of its product, and the connection is then told the product, as
  `ClientBuilder::vendor` would.
- **Every point where servers differ and the client chooses is a setting**
  with the standard as its default, listed in
  [`docs/profiles.md`](../profiles.md) with its connection setting, whether
  a call can change it, and which profiles set it. A call can change what
  concerns its own message: the forms of JSON and XML, how strictly its
  response is read, what is done with attributes that cannot be read. It
  cannot change what belongs to the connection, which all its calls share:
  TLS, the transport, the path of HTTPS, and the agreement on the version.
- **Masks are written by the names of their bits** in JSON and XML, as
  every mask of the test cases of KMIP is; the number is a setting
  (`MaskNames::Number`). Reading accepts both.
- **Tolerances that only read more stay on by default, as settings.**
  `TextReading::Lenient` reads a name that differs from KMIP's only in
  underscores (from 1.5.0 on, also in upper and lower case, and of tags too)
  and a hexadecimal number shorter than its width: neither can
  be read as something else, and the Profiles' own example of a mask has
  the second. `Negotiation::UnreadableIsRefusal` takes an answer to
  *Discover Versions* that cannot be read as a refusal of that version, and
  tries the next: a server that speaks KMIP refuses with a message that is
  read the same either way, so the default harms none. `TextReading::Strict`
  and `Negotiation::OnlyRefusals` turn them off.
- **An `INTEROP` note of a setting moves to the profile.** Where the code
  applies a setting, the note points to the row of the table that holds the
  fields (`Setting:` and `Profile:` instead of `Date:` to `Tested:`,
  [`docs/interop.md`](../interop.md#marking-code-written-for-a-server)). Code that adapts to a
  server without a setting keeps the full note.
- **An error a profile would avoid says so.** When the message of a refusal
  sounds like a server that does not read a form (an enumeration name, a
  mask written with names), its hint names the setting and the profiles the
  library has.

This amends decision 0017 where it says "never per call": the decisions of
the client about the *connection* stay on the builder; those about one
message may also be made by the call.

It also amends [decision 0013](0013-standard-first-flexible-on-request.md)
where it keeps three accommodations as defaults: a mask is no longer
written as a number in JSON by default (it is `MaskNames::Number`), and the
two others stay the default as the settings `TextReading::Lenient` and
`Negotiation::UnreadableIsRefusal`.

## Consequences

- `Client::send_with`, `validate_request` and `preview_request` (and the
  asynchronous ones) take a `&CallOptions` instead of an indicator and a
  list of extensions: a breaking change, allowed while the version is 0.x
  and listed in the changelog.
- `codec::Naming` has a field per form; a struct literal must use
  `..Naming::default()`.
- A program that wrote masks to a server that reads only numbers, and set
  nothing, now writes names: it sets `MaskNames::Number`, or the server's
  profile. Over TTLV nothing changes.
- The C ABI gains fields at the end of `kmip_options`, `kmip_call`,
  `kmip_naming` and `kmip_listener_options`, `kmip_profile_check` and
  `kmip_batch_set_call`, and keeps `KMIP_ABI_VERSION` 1: a structure sized by
  its first field reads zero, "not given", for what an older program does
  not have.
- A new server that needs an adaptation gets a directory in `profiles/`,
  not code: the settings already exist, and a row says why.
