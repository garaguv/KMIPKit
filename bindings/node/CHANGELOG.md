# Changelog of `kmipkit` (Node.js)

What changed in the npm package `kmipkit`, released as `node-vX.Y.Z`. The
format is that of [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the versions follow [Semantic Versioning](https://semver.org/) as
[docs/releases.md](../../docs/releases.md) says.

## [Unreleased]

### Added

- The first version of the package: everything the other bindings of
  KMIPKit have at 1.3.0, for Node.js 22.13 or later. Every operation of
  KMIP 2.0, 2.1 and 3.0 over TLS or HTTPS, in TTLV, JSON or XML; pools and
  batches; profiles and vendor extensions; answering a server; envelope
  encryption with files and streams; the probe; logs, traces and
  OpenTelemetry. Every call to a server gives a promise, and none of them
  holds the thread of JavaScript.
- `transfer.run`: moves the keys and other objects of a KMIP server to
  another, wrapped on the way, with a rehearsal, a run that can be stopped, a report
  and the table of old and new identifiers
  ([docs/node/transfer.md](../../docs/node/transfer.md)). It has not run on a
  real server from Node.js; the library that does it has, on Cosmian KMS and Utimaco ESKM.
- `byok.wrap` and `Cloud`: takes a key of the KMS to AWS
  KMS, Azure Key Vault or Google Cloud KMS, wrapped by the KMS in the file that the
  cloud imports ([docs/node/byok.md](../../docs/node/byok.md)).
- `KmipKey`: a private key that stays in the KMS and signs, RSA, EC or Ed25519, for
  a library that asks the program for the signature. Its `privateKeyId` is the
  identifier of the private key. `node:tls` does not take it: the
  page says what to use ([docs/node/platform-keys.md](../../docs/node/platform-keys.md)).
- `JwsKey` and `jwkSet`: signing JSON Web Tokens with a private key that never leaves
  the KMS, and publishing its public key as a JWK Set. The signature is as JWS
  writes it and checked before it is given
  ([docs/node/jwt.md](../../docs/node/jwt.md)).
- `BlindIndex`: finding a row by the exact value of an encrypted
  column, through a second column with a keyed fingerprint of the value
  (HMAC-SHA-256). Read first
  [what it reveals](../../docs/blind-index.md#what-it-reveals).
- `reuseDataKeyBytes` of `Envelope`: how many bytes of data a data key reused by
  `reuseDataKey` seals, 1 GiB unless told otherwise; and `clearDataKeys()`, which
  erases the data keys kept, so that a KMS key revoked stops working at
  once ([docs/node/envelope.md](../../docs/node/envelope.md)).
- What came with `kmipkit_c` 1.3.0 needs a library of 1.3.0 or later, which the package has
  inside: with an older one of yours it is a `LibraryError`, and the rest works.
