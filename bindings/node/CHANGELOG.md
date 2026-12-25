# Changelog of `kmipkit` (Node.js)

What changed in the npm package `kmipkit`, released as `node-vX.Y.Z`. The
format is that of [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the versions follow [Semantic Versioning](https://semver.org/) as
[docs/releases.md](../../docs/releases.md) says.

## [Unreleased]

### Added

- `Client.sendOperation`, `AsyncPool.sendOperation` and `Batch.addOperation`:
  an operation of a vendor (`0x80000000` to `0x8FFFFFFF`) by its number and the
  fields of its payload
  ([vendors](../../docs/node/vendors.md#operations-of-a-vendor)).
- `headerFields`, in `Options`, `Call` and `BatchOptions`: the fields of the
  request header only the program knows, such as the *Maximum Response Size*
  ([settings](../../docs/node/settings.md#the-fields-of-the-request-header)).
- `BatchOptions.anyOrder`: lets the server perform the requests of a batch in
  any order (KMIP 2.0 and 2.1).
- `types` (and `kmipkit/types`): each structure of KMIP by its fields, as a plain object
  (`usageLimits`, `keyWrappingSpecification`, `splitKey`, `opaqueObject`, `digest`, the
  transparent keys, every credential...). `types.usageLimits.toItem({ ... })` makes the item a
  request takes and `types.usageLimits.fromItem(item)` reads the one of a response.
- The addon has the functions of `kmipkit_agility_c` 1.3.0 that the next `kmipkit-agility`
  calls: the inventory without policies, the CBOM with certificates, what a recipe says, a
  policy under another and another digest to sign one with.
- The addon has the options of a central server of `kmipkit_agility_c` 1.3.0: its certificate
  from memory or in PKCS#12, and an encrypted key.
- The addon has the function of `kmipkit_agility_c` 1.3.0 that reports the clients of a
  central server.
- The addon has the options of a connection of `kmipkit_agility_c` 1.3.0.
- `Options.credentials`: credentials of any type (device, attestation, one-time password,
  ticket...) sent by every connection made with the options, those of a `Pool` or an
  `AsyncPool` included.
- `Item.decode(data, encoding, naming, limits)`: an item read within limits of the
  program's own, the most bytes and the deepest nesting; `item.describe(naming)`: the text
  of an item with what is a vendor's by its name; and `verifiesClients(options)`, whether
  the options of a listener ask whoever connects for a certificate.
- `AsyncPool.tlsDetails`: what TLS agreed on (version, cipher suite, key exchange
  group) for the connections of an asynchronous pool.
- `vendorTags` and `vendorValues`: every tag and enumeration value
  that a vendor's product adds to KMIP, each a `VendorEntry`.
- `KmipError.values`: what an error knows as values, an
  `ErrorValues`: the identifiers of an answer about another object, the
  attributes not read, the versions the server offered, the time waited for a
  pool, what a version of KMIP or of a product lacks, the item of a message that
  is not as KMIP defines it and what was expected, the byte where TTLV is wrong
  and why, the place where JSON or XML is, the versions a profile knows, what the
  wrapping of a key was doing, and where a profile is wrong.
- `Listener.incoming()`, which gives an `Incoming` before the TLS handshake, and its `handshake()`: a slow
  server holds no other; and `Listener.address`, the whole address a listener is at
  ([docs/node/server-requests.md](../../docs/node/server-requests.md)).
- `KmipKey.decrypt`: what an RSA key of the KMS decrypts, with OAEP
  ([docs/platform-keys.md](../../docs/platform-keys.md#decrypting)).
- `Call.signal`: an `AbortSignal` that cancels a request of an `AsyncPool`; `retire`, `sendBatch` and
  `detectProfile` take one too.

### Fixed

- The type `CertificateAttributesFields`, of what `Cosmian.certificateAttributes` takes, is
  exported.
- The documentation in the code of *Locate*, *PKCS#11*, *Set Defaults* and of retiring
  an object says what KMIP and the servers tried do. No behaviour changes.
- Moving keys between servers refuses a wrapping key whose *State* cannot be read: it was
  taken for an *Active* one.
- The hint of a refused connection says that HTTPS may be on another port, not that it
  usually is: KMIP asks for 5696 for both.

## [1.3.0] - 2026-12-24

The first release.

### Added

- A client of KMIP 2.0, 2.1 and 3.0 for Node.js 22.13 or later, in TypeScript and
  JavaScript, with what the other bindings of KMIPKit have at 1.3.0: every operation, over
  TLS or HTTPS, in TTLV, JSON or XML; pools and batches; profiles and vendor extensions;
  answering a server; the probe; logs, traces and OpenTelemetry. Every call to a server
  gives a promise, and none of them holds the thread of JavaScript.
- `Envelope`: envelope encryption of data, files and streams, with a limit for the data
  keys it reuses and `clearDataKeys()` ([docs/node/envelope.md](../../docs/node/envelope.md));
  and `BlindIndex`, which finds a row by the exact value of an encrypted column. Read first
  [what it reveals](../../docs/blind-index.md#what-it-reveals).
- Keys that stay in the KMS and sign: `JwsKey` and `jwkSet`, for JSON Web Tokens
  ([docs/node/jwt.md](../../docs/node/jwt.md)), and `KmipKey`, for a library that asks the
  program for the signature. `node:tls` does not take it: the page says what to use
  ([docs/node/platform-keys.md](../../docs/node/platform-keys.md)).
- Keys that leave it wrapped: `byok.wrap`, to AWS KMS, Azure Key Vault or Google Cloud KMS
  ([docs/node/byok.md](../../docs/node/byok.md)), and `transfer.run`, which moves the keys and
  other objects to another KMIP server ([docs/node/transfer.md](../../docs/node/transfer.md)).
  The transfer has not run on a real server from Node.js; the library that does it has, on
  Cosmian KMS and Utimaco ESKM.
- The native library is in the package, for Linux (x86-64 and arm64), macOS (both) and
  Windows (x86-64). With an older one of yours, what it lacks is a `LibraryError`, and the
  rest works.

[Unreleased]: https://github.com/garaguv/KMIPKit/compare/node-v1.3.0...HEAD
[1.3.0]: https://github.com/garaguv/KMIPKit/releases/tag/node-v1.3.0
