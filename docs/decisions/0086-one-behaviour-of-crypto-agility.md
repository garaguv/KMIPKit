# 0086. Crypto-agility does the same in the eight languages

**Status:** Accepted · 2026-12-27, from KMIPKit 1.5.0 on. For the points below it
replaces what [0080](0080-the-safe-way-beside-the-old-one.md) says: the old way
does not stay beside the safe one.

## Context

The packages of crypto-agility did some things in different ways, and no reason of
the language was behind it. A key that a server of KMIP 3.0 names by a *Reference*
lost that in six languages. A task that was cancelled waited for its answer in some
languages and not in others. A store that the program let go went on or stopped,
depending on the language.

## Decision

- **A result names a key as the core of that language does**: with its type of
  identifier, which says whether it is a *Reference*. What a server says in a *Link*
  is a text, as KMIP writes it.
- **Cancelling cuts what only reads, and waits for what may make a key or a
  certificate.** A rotation, a migration, a renewal and the creation of a key are
  waited for, so that no key is made that nobody knows of. In Rust, dropping the
  future cuts always.
- **A guard in use keeps its store reading.** Letting the store go does not leave a
  guard with old policies in silence. Closing the store does stop it.
- **A store can be closed from its own listener**, and that waits for nothing. From
  the function that gives it a connection it cannot: that call is part of the store.
- **The mode of a guard is always written.** A default of either kind is a surprise:
  one stops a program, the other lets everything pass.
- **The status of a central server is read by a type**, which keeps the digits of
  numbers over 2^53, and which reads a `status.json` too.

## Consequences

- A program of 1.4.0 has to change where it kept the identifier of a result as a
  text, made a guard with no mode, or looked into the status as a dictionary. The
  changelog of each package says what to write.
- The struct of the C interface that says what was created has two fields more at its
  end. Only the functions written in the header use it, so the number of the ABI stays.
