# 0016. Verifying a server is a project of its own, for any server

**Status:** Accepted · 2026-12-08

## Context

The complete suite (some 540 checks per configuration, and a report) was
written against Eviden KMS (formerly Cosmian KMS) 5.30.0 and lived among the library's tests, as
`crates/kmipkit/tests/cosmian.rs`. Its checks are about KMIP, not about
Eviden KMS, but the server was fixed in the code: its two versions, its three
transports, its vendor tables, its documentation's claims as a Rust module,
its name in the report. Verifying another server meant copying it.

The library will also exist in other languages, and each of them has to be
verified the same way.

## Decision

- **The verification is a separate project, `verifications/`, at the root of
  the repository**, with one project per language, as `bindings/` has:
  `verifications/runners/rust` is the program `kmipkit-verify`. It uses the library
  as any other program does, through its public API.
- **Nothing in it names a server.** The host, the transports, the KMIP
  versions (by default, those the server offers), the credentials and the
  product are options of the run. The report is named after what the server
  says it is in *Query*.
- **What a server's documentation claims is data**, a text file in
  `verifications/vendors/`, shared by every language. With it the report
  compares claimed and measured; without it, it shows what was measured.
- **The catalogue of checks is one for every server.** The checks of what a
  product adds to KMIP run only when the run says the server is that product
  (`--vendor`).
- **The outcome of the program is not the server's.** It ends with 0 when
  the verification was done, whatever the server supports: the result is the
  report.
- The library keeps `tests/interop.rs`: a few tests of the library itself
  against a real server.

## Consequences

- Verifying a new server is one command, and its document has the same shape
  as every other's, so servers can be compared.
- The reports of verified servers stay in `docs/interop/`; the analysis of
  each (discrepancies, what to change) is still written by hand.
- Only Eviden KMS has been verified. The checks have run in KMIP 2.0 and
  2.1 over TTLV and JSON; KMIP 3.0 and XML are accepted and have not met a
  server yet. What another server shows to be an assumption about Eviden KMS in
  a check is a bug of the check.
- A verification in another language repeats the checks in that language and
  reuses the claims files and the format of the report.

## Amendment, 2026-12-11: checks of each version, and the five at once

The checks ran in every version and few were about one. A server that says
in KMIP 2.0 what only 2.1 has, or that lists the operations of 3.0 and has
none, passed unnoticed.

- **What a version has of its own has its own checks**
  (`rust/src/checks/versions.rs` and its equivalents): that the server keeps
  to the version it is spoken to in; what 2.1 adds to 2.0; what 3.0 changes
  and adds. A version without the thing is sent nothing, and the outcome is
  *not in this version*, as before
  ([what is tested in each](../../verifications/README.md#what-is-tested-in-each-version)).
- **Users, groups and credentials of 3.0 are removed with more care** than
  keys: *Destroy*, then *Obliterate*, and what stays is reported and ends the
  run with 1. The standard does not say that *Destroy* removes them, and one
  that is forgotten may let somebody in.
- **`cargo xtask verify` builds the five programs, runs them in order and
  compares them.** They had been built by hand and once one was run from
  before a change. It builds every time instead of asking how old a program
  is. They do not run at once: some checks change the whole server for a
  moment.
- **`--profile` is in the five**, so that a server's profile is tried with
  the library of each language.
