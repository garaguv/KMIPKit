# 0077. Whether the KMS's certificate was revoked: a list the program gives

**Status:** Accepted · 2026-12-26. Adds to [0008](0008-tls-with-openssl.md).
[0085](0085-revocation-lists-from-memory.md) replaced its point 6 on 2026-12-27.

## Context

Nothing looked whether the certificate of the KMS had been revoked. The CNSA profile for TLS asks for it, and
so do many internal rules. The authority of a KMS is nearly always one of the house, which publishes a list (CRL)
in a file or at an address of its own network. Few KMS staple an OCSP response.

What the safe interface of the crate `openssl` gives:

| | |
|---|---|
| Lists from a file, in PEM, into the store of authorities | yes |
| The two flags: check the certificate of the server, or the whole chain | yes |
| A list from memory into the store | no |
| Asking for a stapled OCSP response, and reading and checking one | yes, in pieces that the caller has to join |
| Fetching a list or asking an OCSP server | no: OpenSSL does not do it by itself either |

## Decision

1. **One setting, `crl_file`: a PEM file with one or more lists.** Without it nothing is checked, as until now: a default that
   refused who has no list would stop every program there is.
2. **The whole chain is checked, not only the certificate of the KMS.** It is what RFC 5280 (6.1.3) asks. The file has the list of
   each authority of the chain. With one authority, which is the usual, it is one list either way.
3. **What cannot be checked does not connect**: the list of an authority is missing, its *Next Update* passed, or somebody else signed
   it. A setting to let it pass would be a check that anybody who stops the updates can turn off. The error says which of them it was,
   in OpenSSL's words.
4. **The file is read again for each connection.** A pool lives for months and a list for days. The clients of a builder share
   OpenSSL's context, made once; with this setting they do not, and all the files of TLS are read each time. With the
   authorities of the system that is some 3 ms for each connection ([measured](../performance.md#connections) when the library did it
   always); with a file of authorities, less. A connection that is open is not checked again.
5. **The library does not download.** The address of the list is in the certificate that is being judged, so the library would open
   connections to where somebody else says, inside a handshake, with a wait and a cache of its own, and would have to choose
   what to do when the network fails. It connects to the server it is told and to nothing else
   ([security](../evaluating/security.md)). A task of the system does it better
   ([how](../tls-recipes.md#revoked-certificates)).
6. **No list from memory.** (Replaced: [0085](0085-revocation-lists-from-memory.md).) There is no safe call for it, and writing a temporary file would hide a file in the program's disk. Who
   has the list in memory writes the file.
7. **With verification off nothing is checked**, as with the authorities.

## What was considered and left out

- **OCSP stapling.** It waits. It is only of use with a KMS that staples, it says nothing of the authorities in between, and to be worth
  anything it has to refuse who does not staple. The check itself is code of ours over OpenSSL's pieces (which
  authority signed the answer, for which certificate, until when), in the place where a mistake accepts a
  revoked certificate. If somebody has a KMS that staples, it is another setting beside this one.
- **Only the certificate of the KMS, as an option.** For who cannot get the list of the root. Nobody asked yet; it can be added without changing what
  this one means.
- **Comparing the date of the file before reading it again.** Less reading, and a list written twice in the same second is missed.

## Consequences

- A list that nobody renews stops the new connections when it ends. It is what it is for, and it has to be watched.
- The certificates that a KMS presents to the listener (requests of a server) are not checked. Nor has the setting
  any of the tools, as the groups.
