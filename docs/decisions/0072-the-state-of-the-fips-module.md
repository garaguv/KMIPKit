# 0072. Whether the FIPS module is in use is asked of OpenSSL, and is not a certificate

**Status:** Accepted · 2026-12-26

## Context

Who runs a program under FIPS 140 has to show an auditor what it runs with. The library gave the
version of OpenSSL only, which is not that of the module. A configuration that is wrong shows
itself late, or not at all: with the module loaded and nothing that asks for it, everything
works, and with other cryptography.

A library cannot say that a program complies. A certificate is of one version of a module, built
and installed as its security policy says, on the platforms it was tested on.

## Decision

1. **One function, `fips_state()`, gives facts of OpenSSL**: its version; whether the default
   properties ask for `fips=yes`; whether a provider named `fips` is active; and the name and
   the version that provider gives itself. No word of it is "compliant" or "validated".
2. **`in_use` is the property and the provider together**, and nothing else. With the module loaded and without the
   property, OpenSSL may take an algorithm from another provider, or one that the module has and does
   not call approved: it is reported as not in use, though part of the work may go to it.
3. **It is about the OpenSSL of the library**, in every language, whatever OpenSSL the runtime has for
   itself. The library asks the same functions it uses for the rest, so it cannot speak of another.
4. **It loads nothing and changes nothing.** It goes through the providers that are active. To
   ask by loading `fips` would turn on what it asks about.
5. **It never fails.** A configuration that OpenSSL could not read is a module that is not in use. A
   program that must not start without the module writes that condition itself: there is no
   setting for it.
6. **One file of the Rust crate has `unsafe` code**, `src/module.rs`, which has these calls and
   those of the [suite 2 of the envelope](0071-envelope-suite-2.md#unsafe-in-the-library-in-one-file). The
   `openssl` crate has no function for
   the name and version of a provider, nor `openssl-sys` a declaration. The lint of
   the crate goes from `forbid` to `deny`, and only that file lifts it.

## What was considered and left out

- **The function only in the C library**, which already has `unsafe` code. Rust and the
  command line would not have it.
- **A small crate of its own for the five calls**, so that `kmipkit` kept `forbid`. One more
  package to publish, version and review for sixty lines, and the `unsafe` would be the same.
- **Asking for an algorithm with the property `provider=fips`**, which needs no `unsafe`. It says
  that a module answers, but not which version, which is what a certificate names.
- **The list of all the providers.** `openssl list -providers` gives it. With `fips=yes`, the
  others give nothing.

## Consequences

- "The library has no `unsafe` code" is no longer true, and the pages that said it say which file has it.
- A provider of another name (SymCrypt's, for example) is not reported, even if it has a certificate: only
  `fips_by_default` speaks of it.
- When the `openssl` crate has these functions and those of suite 2, the file goes away and `forbid` comes back.
