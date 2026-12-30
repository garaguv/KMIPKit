# Changelog: `kmipkit-pkcs11`

All notable changes to the PKCS#11 module of KMIPKit (`crates/kmipkit-pkcs11`) are
written here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) by compatibility: of the
configuration, of what the objects and their attributes are, and of the functions and
mechanisms.

Each change is written in a file of its own in `docs/changes`, in the same commit,
and a release gathers those files here, under its version and its date
([docs/releases.md](../../docs/releases.md#writing-down-a-change)).

## [Unreleased]

## [1.6.1] - 2026-12-30

### Added

- The setting `profile` takes `keytend-kmip-server 0.10.0` and `PyKMIP 0.11.0`
  ([profiles](../../docs/profiles.md#profiles)). They set nothing: those servers were measured and need nothing beyond
  KMIP, and a connection with one is the same as without it.

### Changed

- It brings the client of KMIPKit 1.6.1, which says why a server refused a request, and in which version, when it
  answers in one that the library does not speak ([the kinds of error](../../docs/diagnostics.md#error-kinds)).

## [1.6.0] - 2026-12-30

### Added

- `require-subject-alt-name: true` in the configuration file: the name of the server is looked for only in the *Subject
  Alternative Name* of its certificate, as RFC 9525 asks ([decision 0090](../../docs/decisions/0090-the-name-of-the-server.md)).
- The connections of the module after the first offer the server the TLS session of an earlier one, and the
  handshake is shorter. `disable-tls-session-reuse: true` in the configuration file makes a whole handshake for
  every connection ([what is kept](../../docs/tls-recipes.md#reusing-sessions)).
- `remember-labels`: how many seconds the module remembers which objects have a label, for a program that looks its
  key up at each use, as AWS's sample proxy for external key stores does. Without it, as before, the KMS is asked
  each time. What it means for a key that is revoked, destroyed or replaced is in
  [docs/pkcs11.md](../../docs/pkcs11.md#a-program-that-looks-its-key-up-each-time).
- The configuration file may have `vendor` and `vendor-file`, the vendor whose tags and values are known by
  their names, as for the command line ([docs/cli.md](../../docs/cli.md#the-connection)).
- `credential-file`, `setting` and `retry` of a server of the configuration file, as the command line `kmipkit` reads
  them. Without `retry`, a lost connection is opened again once, as before.
- `find-timeout`, in the configuration of a server: the seconds that a whole search may take, with every page of the
  list and every object that is read. Then `C_FindObjectsInit` is `CKR_DEVICE_ERROR`, nothing of the list is given, and the
  log says so ([docs/pkcs11.md](../../docs/pkcs11.md#how-long-a-search-may-take)).

### Changed

- Breaking: as a provider of OpenSSL, the module uses only the keys that `keys` names, in the section of `openssl.cnf`
  that names the module: `keys = pkcs11:token=default;object=web;type=private`, with commas between several. Without it no
  key is used. `keys = *` is any ([docs/pkcs11.md](../../docs/pkcs11.md#as-a-provider-of-openssl)).
- Breaking: `C_VerifyInit` asks the KMS for the *State* and the *Cryptographic Usage Mask* that the public key has then. It is one
  request for each verification, which needs the KMS to answer.
- Breaking: a search by `CKA_LABEL`, or for the key of `object=` as a provider of OpenSSL, is `CKR_DEVICE_ERROR` if
  the KMS may have more objects with that label than it gives: it says so, or gives the same ones again when it is
  asked for the next. It gave those it had. The log says which, and a list without a label is given with a
  warning there ([docs/pkcs11.md](../../docs/pkcs11.md#how-long-a-search-may-take)).
- With a user name (or a PIN) and a device, the user name goes first in each request, as in every
  language. KMIP gives the order no meaning.
- A search has 86,400 seconds, a day, if `find-timeout` does not say. It had no limit, and the largest token that
  the module holds takes less.
- The identifiers of a search take up to 64 MiB, and the objects that a token remembers up to 512 MiB. More is
  `CKR_DEVICE_ERROR`. Those that `remember-labels` keeps take up to 64 MiB too: when they do not fit,
  they are forgotten, and the KMS is asked again.

### Fixed

- A search in a KMS that gives an object twice in one page, and counts it twice, ends there, without one more request.
- A line of the log is one line, whatever the KMS puts in an identifier: a control character is written as an escape
  (`\n`). So is what the provider tells OpenSSL.
- A search by `CKA_LABEL` and `CKA_ID` together, or by an address with `object=` and `id=`, asks the KMS which objects have
  that name, as one by the label alone does.
- The objects of a KMS of KMIP 3.0 that names them by a *Reference* are found and used.
- On macOS and Windows too, the module stays in memory once it was used, if a program closes it while a
  thread that called it is alive.

## [1.5.1] - 2026-12-28

### Changed

- The OpenSSL inside the module (not in the archives `-system-openssl`) is 4.0.4. It was 3.6.3, whose line has
  no support since November 2026 ([what a program may notice](../../docs/upgrading-to-1.5.1.md)).

## [1.5.0] - 2026-12-27

### Added

- What TLS offers and accepts can be set in the configuration file: `minimum-tls-version`,
  `maximum-tls-version`, `cipher-list`, `cipher-suites`, `groups`, `signature-algorithms`, and
  `crl-file`, the revocation lists of the server's certificate, read again for each connection
  (docs/pkcs11.md). A suite of TLS 1.3 that this
  OpenSSL does not have is refused by its name.
- The connection can have an encrypted key (`key-passphrase-file`), a PKCS#12 archive (`pkcs12`,
  `pkcs12-password-file`), the path of HTTPS (`https-path`), the time limits (`timeout`,
  `connect-timeout`, `exchange-timeout`), a connection for each request (`connection: per-request`) and the
  *Device* credential (`device-serial-number`, `device-password-file`, `device-identifier`,
  `network-identifier`, `machine-identifier`, `media-identifier`), as in the command line.
- `pool-wait`: how long a thread waits for a connection when all of `pool` are in use.
- `C_GenerateRandom`, with the random bytes of the module's OpenSSL and not of the KMS. A token
  says that it has it (`CKF_RNG`). `C_SeedRandom` is `CKR_RANDOM_SEED_NOT_SUPPORTED`: it was
  `CKR_FUNCTION_NOT_SUPPORTED`. With it, AWS's sample proxy for external key stores works with
  the module (docs/aws-external-key-store.md).
- Two more archives for Linux, `-linux-x86_64-system-openssl` and `-linux-aarch64-system-openssl`, with the
  module linked to the system's OpenSSL 3, for a system that has to use the FIPS provider of its OpenSSL. The
  others do not change: they have OpenSSL inside and never use that provider. With an SBOM of their own.
- With `KMIPKIT_LOG=info`, `C_Initialize` writes which OpenSSL the module runs with and whether its FIPS
  module is in use, with the name and version of the provider.

### Changed

- Breaking: over HTTPS the port of a server is 5696 if the configuration does not say it, as
  over TLS. It was 9998: write `port: 9998` for Cosmian KMS, and the token keeps its serial
  number. KMIP's *Profiles* say 5696 for both.
- A key or a parameter that OpenSSL refuses to verify with, as its FIPS provider does with some, is an error of
  `C_SignInit` and `C_VerifyInit`, `CKR_KEY_SIZE_RANGE` or `CKR_MECHANISM_PARAM_INVALID`, and the KMS is not asked for a
  signature that would not be handed out. It was `CKR_FUNCTION_FAILED` at the end.
- `C_GetMechanismInfo` gives 2048 as the least size of an RSA key if the OpenSSL in use does not
  verify with one of 1024 bits.

### Fixed

- What `C_Finalize` ends is freed. Each `C_Finalize` left 1 or 2 KB, so a program that ends and
  starts the module whenever a call fails, as AWS's sample proxy does, grew for as long as the KMS
  was down.
- A file of `ca` that has no certificate, or one of `crl-file` that has no list, is said when the module
  starts, by its name, and not at the first connection.
- `C_GetTokenInfo` answers `CKR_FUNCTION_FAILED` if OpenSSL fails to make the SHA-256 the serial
  number comes from. The failure was ignored, and the serial number was of whatever was in memory.

## [1.4.0] - 2026-12-27

### Added

- The module is also a provider of OpenSSL 3 and 4 (`OSSL_provider_init`): a program that
  reads the key of its TLS from a file, as Python, Node.js and nginx do, has it in the
  KMS without the project pkcs11-provider, on Windows and macOS too.
- `CKA_EC_POINT` also with the private key of a pair, not only with the public one: the
  provider of OpenSSL reads the public half from it, and without it .NET takes no EC key
  of the module for TLS. TLS with a key of the KMS is tried with Python, Node.js and .NET.

### Fixed

- A `default:` of the configuration that names no server of it is an error, as in the
  command line: the module took the first server by name, and nothing said so.
- A key whose *State* the KMS gives and cannot be read is as one that is not *Active*
  yet: a private or secret key is not shown, and a public key verifies nothing. It was
  taken for an *Active* one. The log says it.
- A key whose *Cryptographic Usage Mask* the KMS gives and cannot be read does nothing:
  its `CKA_SIGN`, `CKA_VERIFY`, `CKA_ENCRYPT` and `CKA_DECRYPT` are false. Any use was
  taken for allowed, and a verification, which is made in the module, was not refused.
  The log says it.
- When OpenSSL cannot check a signature in the module, the log says so, and not that the
  KMS made a wrong one; and `C_Verify` is `CKR_FUNCTION_FAILED`, not
  `CKR_SIGNATURE_INVALID`. The signature is not given, as before.
- An ECDSA signature is checked by the provider of OpenSSL in use, as the others are: with
  its FIPS provider on, the check went round it. What it answers is the same.

## [1.3.0] - 2026-12-24

The first release.

### Added

- The module (docs/pkcs11.md), PKCS#11 2.40, one file per platform (Linux and macOS on
  x86-64 and ARM64, Windows on x86-64) with OpenSSL inside. Each server of the
  configuration file of `kmipkit` is a token, first the one of its `default:` (without
  that line, the one called `default`). Private keys of RSA and of the curves
  P-256, P-384 and P-521 sign, with the hash made by the module's caller or not, and
  AES keys encrypt and decrypt with CBC and GCM, all of it in the KMS. Public keys and
  certificates are read. Each signature is verified before it is handed out. Nothing is
  made, changed or destroyed. What a child of `fork` keeps of its parent is in
  docs/pkcs11.md, *Safety*.

[Unreleased]: https://github.com/garaguv/KMIPKit/compare/pkcs11-v1.6.1...HEAD
[1.6.1]: https://github.com/garaguv/KMIPKit/releases/tag/v1.6.1
[1.6.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.6.0
[1.5.1]: https://github.com/garaguv/KMIPKit/releases/tag/v1.5.1
[1.5.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.5.0
[1.4.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.4.0
[1.3.0]: https://github.com/garaguv/KMIPKit/releases/tag/pkcs11-v1.3.0
