# 0084. One way in the eight languages, and 1.5.0 is the minor version that breaks

**Status:** Accepted · 2026-12-27, from KMIPKit 1.5.0 on. Supersedes
[0080](0080-the-safe-way-beside-the-old-one.md) and, for 1.5.0 only, what
[0021](0021-versions-and-releases.md) says of a minor version. Adds to
[0070](0070-the-same-failure-in-every-language.md). Since 2026-12-28 what a minor version
may change is in the *Status* of 0021.

## Context

A comparison of the eight languages, run by run, found settings and calls with the
same name that did not do the same: a port of 0, a wait of 0, a batch sent twice, a
client that a closed pool had lent. Decision 0080 left the old way and put the safe
one beside it, and a list said what the next major version would change. We know of
nobody who uses the library in production. To wait only makes more programs that
would have to change, and two ways to do a thing are one more thing to learn.

## Decision

What is wrong is changed in 1.5.0, although a program of 1.4.0 may have to change.
There is no second way beside the old one, and no list of things that wait. Each
change is in the changelog of its package, first word *Breaking*, with what to
write now. From 1.5.0 on the promise of 0021 holds again: only a MAJOR breaks a
program. What 1.x wrote (envelopes, sealed files, stores, signed policies) is read
for ever.

What decides each case:

1. **One behaviour: the safe one.** If two are as safe, that of Rust.
2. **Where a language can say "not given"** (`Option`, `null`, `None`, `undefined`,
   `std::optional`), a zero is a zero: no wait, keep nothing. Where a zero can mean
   nothing (a port, a size, a number of attempts) it is refused before anything is
   sent. A negative is refused.
3. **In C and Go, 0, `""` and `NULL` are not given**, because their structures
   start so. Where a zero means something, a value of its own says it:
   `KMIP_NO_WAIT` and `kmipkit.NoWait`, or a negative for how much is kept.
4. **What a platform gives stays**: its exceptions for a mistake of the program
   (`IllegalArgumentException`, `ValueError`, `TypeError`), its loggers. Rust
   installs no logger, and there a future that is dropped says nothing. In Java a
   `CompletableFuture` is complete when `cancel` returns.
5. **One name for each thing**: that of always. What only the branches of 1.5.0
   had (`NewBatchOnce`, `CloseAll`, `once`) goes, and the plain name does it.

## Consequences

- A program of 1.4.0 may not compile with 1.5.0, or do another thing at an edge.
  The changelogs say where.
- A new setting follows the rules above from its first day, in the eight.
- [What each language has](../languages.md) has no row where the languages can do
  the same and do not. What is left there is of the platform.
