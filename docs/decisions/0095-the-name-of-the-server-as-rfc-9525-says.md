# 0095. The name of the server, only where RFC 9525 says

**Status:** Accepted · 2026-12-31, for KMIPKit 2.0.0. It takes the place of points 2 and 3 of
[0090](0090-the-name-of-the-server.md), and of what that says of a listener.

## Context

Since 1.6.0 a setting, `require_subject_alt_name`, looked for the name of the server only in
the *Subject Alternative Name* of its certificate, as RFC 9525 says. It was off, because only
a MAJOR changes a default: the certificate of a KMS was still taken by its *Common Name*,
unless a program asked not to.

## Decision

1. **The *Common Name* does not count.** A certificate with no host name in its *Subject
   Alternative Name* is refused, and the error says what it lacks and how to go on.
2. **`allow_common_name`** takes such a certificate, for a KMS with an old one: in the eight
   languages, and in the programs and packages around the library.
3. **It is a new name**, and not the old one with its default turned. `require_subject_alt_name
   = false`, written in 1.6 for "as always", would now ask for less than the standard, and
   nobody would see it. Where there is no compiler to find the old name (an option of a
   command, a line of a file), it is an error as any name that is not known; where nothing
   looks at it, the strict check is done all the same.
4. **A listener follows the same rule** with the names it is told of its servers, and has the
   same setting. So does the central server of crypto-agility.

## Consequences

- A program that connected to a KMS with an old certificate stops connecting when it is
  updated: at once and always, before anything is sent.
- A TLS session is of one set of settings, so none passes from a client that takes the *Common
  Name* to one that does not.
