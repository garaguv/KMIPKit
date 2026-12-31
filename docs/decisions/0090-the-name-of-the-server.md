# 0090. The name of the server, in the same places with every OpenSSL

**Status:** Accepted · 2026-12-29, from KMIPKit 1.6.0 on. Points 2 and 3 are superseded by
[0093](0095-the-name-of-the-server-as-rfc-9525-says.md) from 2.0.0 on.

## Context

A client checks that the certificate of the KMS is for the name it connected to.
The standard for that (RFC 9525, which replaced RFC 6125) takes the name from the
*Subject Alternative Name* of the certificate, and no longer from its *Common Name*.

OpenSSL makes the check. Up to 4.0, if the certificate has no host name in its
*Subject Alternative Name*, it looks at the *Common Name*. From 4.1 on it does not,
unless it is told to. The library told it nothing, so the same program took such a
certificate or refused it by the OpenSSL that was there: that of the system, or the
one inside a package. The private authorities of many KMS still make them.

An address (`10.0.0.7`) was never looked for in the *Common Name*, by any version.

## Decision

1. **The library says where to look, for each certificate**, as OpenSSL up to 4.0
   does: the *Common Name* counts if there is no host name in the *Subject Alternative
   Name*, and only then. It is said before OpenSSL verifies the chain, so what an
   authority may sign for (its name constraints) is checked of the same name.
2. **`require_subject_alt_name`**, in the eight languages and in the programs and packages
   around the library, is the rule of RFC 9525:
   the *Common Name* never counts. A certificate without a host name is then refused
   with an error that says that this is what it lacks.
3. **It is off by default.** A program that connects today goes on connecting, and
   only a MAJOR changes a default ([what a version number says](../releases.md#what-a-version-number-says)).

## Consequences

- A new OpenSSL, of the system or inside, does not change which servers a program
  connects to.
- The default is less than the RFC asks. A program that can, turns the setting on.
- The setting goes with the client. Whom a listener lets in is another matter.
