# 0076. The signature algorithms of TLS are a setting

**Status:** Accepted · 2026-12-26. Adds to [0008](0008-tls-with-openssl.md) and
[0017](0017-client-decisions-are-settings.md).

## Context

The client could be told the versions, the suites and the groups of TLS, and not the signature
algorithms. So with every setting of CNSA 2.0 it still accepted a KMS with an ECDSA certificate
([the settings, tried](../tls-recipes.md)). The way out was a configuration file of OpenSSL, which
changes every TLS connection of the process, is read once, and does nothing in a library that
has OpenSSL inside.

## Decision

1. **One setting, `signature_algorithms`, made as that of the groups**: a text in OpenSSL's syntax and with
   OpenSSL's names. The default is OpenSSL's list and does not change.
2. **It is one list for both sides**: what the server may sign with, and what this client signs with. It is
   what `SSL_CTX_set1_sigalgs_list` does and what TLS announces.
3. **A name OpenSSL does not have is an error of configuration when connecting, and it says which.** OpenSSL refuses
   the whole list without a word on the name, so each name is then tried alone.
4. **The TLS details do not give the signature that was agreed on.** The crate `openssl` has no safe call for
   it, and the session, where the group is read from, does not have it. It is not worth `unsafe` code: with a list of
   one name, a connection means that name.
5. **It is where the groups are**: the options of the client in the eight languages, those of the probe, and those that
   crypto-agility takes. The groups are in no environment variable, in no configuration file and in none of
   the tools (the command line, the PKCS#11 module, Terraform, Kubernetes, Spring Boot and ASP.NET Core as
   settings of theirs), and neither is this.
6. **A binding refuses the setting with a native library that would pass over it** (older than 1.2.0). A later one that does
   not know it refuses it itself ([0023](0023-listener-close-sized-outputs-non-exhaustive.md)).

## Consequences

- The recipe of CNSA 2.0 is settings alone. A test shows that a KMS with an ECDSA certificate is refused.
- TLS uses the same list for the signatures of the certificates, so an authority with another
  algorithm is refused too, if the server or OpenSSL looks. Whoever sets it lists those of the whole chain.
- The listener for the requests of a server does not have it, nor the groups.
