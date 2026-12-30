# 0013. The standard is the default; flexibility is an option

**Status:** Accepted · 2026-12-08

## Context

The complete suite against Eviden KMS (formerly Cosmian KMS) 5.30.0
([results](../interop/cosmian-kms-5.31.0.md#every-check)) showed that a server can
depart from KMIP in ways that make a correct client useless with it: over
JSON it does not read most of the enumeration names the Profiles prescribe,
and its answers have attributes that are not encoded as the specification
says. The library could adapt by changing what it sends and accepts for
everybody, or stay exact and be of little use with that server.

## Decision

- **By default the library does what KMIP says, and only that.** What it
  sends is the form of the specification's own examples and test cases; a
  response that is not valid KMIP is an error.
- **Whatever a server needs beyond that is an option, off by default**, on
  the connection (`Client::builder`), with a type that names both behaviours:
  `EnumerationNames::{ByName, Hexadecimal}`,
  `UnreadableAttributes::{Fail, Keep}`,
  `ExtensionNames::{Hexadecimal, ByName}`. The table is in
  [interop.md](../interop.md#standard-first-flexible-on-request).
- An option that relaxes reading never hides what it skipped: the response
  keeps it (`unread_attributes`, `extensions`).
- The code of an option carries an `INTEROP` note with the server that needs
  it and the section of the standard.
- **An interoperability suite tries every check both ways**: the standard
  way first and, only if that does not pass, with the options on. Passing
  either way is recorded as compatible, saying which; failing both is a
  failure. So the report tells at once what works with a strict client and
  what needs which accommodation.

Accommodations made before this decision that are still the default (a mask
written as a number in JSON, names read without regard to underscores, the
version negotiation fallback) stay: each sends or accepts a form the
standard allows and no compliant server can reject. A new one of that kind
is still discussed as an option first.

## Consequences

- A user who points the library at a compliant server never needs an option,
  and cannot be surprised by behaviour written for another server.
- Talking to a server that departs from KMIP takes explicit lines in the
  program, which document the departure where it matters.
- Each option is a second path to test: every one has a unit test that runs
  without a server.
