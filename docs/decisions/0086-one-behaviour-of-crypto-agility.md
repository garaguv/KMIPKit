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
  identifier, which says whether it is a *Reference*. What an inventory or a report says of a
  *Link* is a text.
- **The object a link leads to is named as the object that has the link.** KMIP 3.0
  writes every link as a *Reference* (section 4.35), also on a server that names its
  objects by *Identifiers*: the kind of the link does not say which of the two the
  server takes back. The object with the link was read with an identifier that the
  server took, so the other is named in that way. The answer of the operation that
  made a pair would say it, but nobody has it when the pair is rotated months later.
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
- In the C interface each identifier is a `kmip_id`, its text and its kind together, as
  in the core, and no longer a text with its kind in another field or function. The
  number of the ABI is 2.
