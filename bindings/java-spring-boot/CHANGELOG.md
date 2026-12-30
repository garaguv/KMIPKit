# Changelog: `kmipkit-spring-boot-starter`

All notable changes to the Spring Boot starter,
`io.github.kmipkit:kmipkit-spring-boot-starter` (`bindings/java-spring-boot`),
are written here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) by
compatibility: of its classes and of the names of its settings.

Each change is written in a file of its own in `docs/changes`, in the same commit,
and a release gathers those files here, under its version and its date
([docs/releases.md](../../docs/releases.md#writing-down-a-change)).

## [Unreleased]

## [1.6.1] - 2026-12-30

### Added

- The setting `kmipkit.profile` takes `keytend-kmip-server 0.10.0` and `PyKMIP 0.11.0`
  ([profiles](../../docs/profiles.md#profiles)). They set nothing: those servers were measured and need nothing beyond
  KMIP, and a connection with one is the same as without it.

### Changed

- It brings the client of KMIPKit 1.6.1, which says why a server refused a request, and in which version, when it
  answers in one that the library does not speak ([the kinds of error](../../docs/diagnostics.md#error-kinds)).

## [1.6.0] - 2026-12-30

### Added

- `kmipkit.require-subject-alt-name=true`: the name of the server is looked for only in the *Subject
  Alternative Name* of its certificate, as RFC 9525 asks ([decision 0090](../../docs/decisions/0090-the-name-of-the-server.md)).
- `kmipkit.envelope.column-index-keys`: the keys of the fingerprints by column, `[customers.iban]`,
  for `KmipFieldEncryption.index`, and `KmipFieldEncryption.use` takes them too. A key there that is not of
  its column is an error. `index-keys` stays, for the columns it does not name
  ([docs/java/field-encryption.md](../../docs/java/field-encryption.md#where-the-keys-are)).
- The connections of the pool after the first offer the server the TLS session of an earlier one, and the
  handshake is shorter. `kmipkit.disable-tls-session-reuse=true` makes a whole handshake for
  every connection ([what is kept](../../docs/tls-recipes.md#reusing-sessions)).

### Changed

- Breaking: a secret of the KMS that has `#{` in it is given as it is to `@ConfigurationProperties` and to
  the settings of Spring Boot, and is an error in an `@Value` and in `Environment.getProperty`: bind it with
  `@ConfigurationProperties`.
- Breaking: every page that the KMS gives for the name of a secret is read, and it is an error if they may not be all:
  the KMS says that it has more, or gives the same ones again when it is asked for the next. Only the first page was
  looked at. The time to go through them counts the pages after the first
  ([docs/config-secrets.md](../../docs/config-secrets.md#how-a-secret-is-named)).
- The objects that the KMS gives for the name of a secret are gone through for as long as
  `kmipkit.exchange-timeout` at most (120 seconds unless it is set), and no further than the second that has the name. After that time it is
  as if the KMS did not answer.

### Fixed

- While a refresh of Spring Cloud reads the secrets again, nobody who asks for a setting waits for it.
- Actuator hides the secrets of the KMS also while a refresh is under way, and with
  `spring.main.lazy-initialization`.
- An identifier that the KMS gave is on one line in the errors of a secret, and cut at 128 characters.
- `KmipFieldEncryption.index`: a thread that asks for the index of a column for the first time waits for the
  pool and the KMS as long as their settings say, and not for the other threads before it.
- `KmipFieldEncryption.index`: an index that a thread was opening while `forget` was called is closed too.

## [1.5.1] - 2026-12-28

### Changed

- It brings `kmipkit` 1.5.1, with OpenSSL 4.0.4 inside
  ([what a program may notice](../../docs/upgrading-to-1.5.1.md)) and a listener that
  lets in a client that comes back with a TLS ticket. It does not bring `kmipkit-agility`: a program
  that uses it updates it to 1.5.1 too.

## [1.5.0] - 2026-12-27

### Added

- What TLS offers and accepts can be set: `kmipkit.minimum-tls-version`,
  `kmipkit.maximum-tls-version`, `kmipkit.cipher-list`, `kmipkit.cipher-suites`, `kmipkit.groups`,
  `kmipkit.signature-algorithms`, and `kmipkit.crl-file`, the revocation lists of the server's
  certificate, read again for each connection. A suite of TLS 1.3 that this
  OpenSSL does not have is refused by its name.
- `kmipkit.envelope.suite`: `2` seals for programs that must use approved cryptography.
- The health `kmipkit` says the OpenSSL of the library and whether its FIPS module is in use.
- An encrypted key (`kmipkit.key-passphrase`), a PKCS#12 archive (`kmipkit.pkcs12`,
  `kmipkit.pkcs12-password`), the path of HTTPS (`kmipkit.https-path`), more time limits
  (`kmipkit.exchange-timeout`, `kmipkit.pool.wait`), `kmipkit.connection: per-request` for a server that closes
  the connection after its answer, and the *Device* credential (`kmipkit.device-serial-number`,
  `kmipkit.device-password`, `kmipkit.device-identifier`, `kmipkit.network-identifier`,
  `kmipkit.machine-identifier`, `kmipkit.media-identifier`).

### Changed

- Breaking: `kmipkit.port` over HTTPS is 5696 if it is not said. It was 9998: write 9998 for
  Cosmian KMS.
  KMIP's *Profiles* say 5696 for both, and 9998 is where Cosmian KMS has it.
- Breaking: the health `kmipkit` asks a *Query* with the credential of this client, and no longer a *Discover
  Versions*, which some servers answer to anybody: Up means that the KMS took this client. One that was
  Up with a credential that the server refuses is Down now: write the right one in the settings. A server
  that denies the *Query*, or does not have it, is Up, and `query` says which.
- Breaking: its details have `version`, the KMIP version this client speaks, and no longer `versions`: read
  `version`. For all those of the server, ask it a *Discover Versions* yourself.
- The health `kmipkit` of a server that answers with an error says its reason, and never the words of the
  server.
- A `kmipkit.ca` that cannot be read, or has no certificate, fails the start by the name of the setting,
  and no longer the first connection. So do a wrong `kmipkit.crl-file` and the lists of TLS.

### Fixed

- A secret found by its name is read from a server of KMIP 3.0 that names its objects by a
  *Reference* and takes nothing else back. It failed.
- When the server says that more objects have the name than it gives, the secret is refused, as
  when it gives two. The one given was taken.
- Envelope encryption tells the server the *Tag Length* and the *IV Length* of
  AES-GCM each time it wraps or unwraps a data key, as KMIP 2.1 §4.16 says. A server that
  held to it refused the request. What was sealed before opens as before.
- A time limit of zero, which the library refuses, is said by the name of its setting.

## [1.3.1] - 2026-12-27

### Fixed

- The description of `kmipkit.timeout`, which an IDE shows, says what it is: how long each
  read and each write may take, and the whole TLS handshake. It said that it was the time of
  a whole request, which is `ClientOptions.exchangeTimeout`.

## [1.3.0] - 2026-12-24

### Added

- Secrets of the KMS in any setting: `${kmip@name=database-password}`, or by
  Unique Identifier, read before the first bean. The start fails if one cannot be
  read, unless it is `kmip-optional@`; a refresh of Spring Cloud reads them again;
  Actuator never shows them
  ([docs/java/spring-boot.md](../../docs/java/spring-boot.md#secrets-from-the-kms)).
- `KmipFieldEncryption.index`: the fingerprints of an encrypted column, to find a
  row by its exact value with JPA, with the keys of `kmipkit.envelope.index-keys`
  ([docs/java/field-encryption.md](../../docs/java/field-encryption.md#finding-a-row-by-its-value)).

## [1.2.0] - 2026-12-23

### Added

- Encrypted columns with JPA (tested with Hibernate):
  `EncryptedStringConverter` and `EncryptedBytesConverter`, of the package
  `io.github.kmipkit.spring.jpa`, seal a column on write and open it on read
  with the application's envelope and pool, and bind the value to its column
  ([docs/java/field-encryption.md](../../docs/java/field-encryption.md)).
  With several `Envelope` beans, the `@Primary` one. In an application with
  JPA and an envelope, the entity manager factories now wait for the envelope
  and the pool: a `ClientOptions` or a customizer that reads its settings with
  JPA would be a circular reference.
- `kmipkit.telemetry`, false by default: when true and the OpenTelemetry API
  is on the class path, metrics and spans of every call and of the pool, with
  the application's `OpenTelemetry` bean or the global one
  ([docs/java/telemetry.md](../../docs/java/telemetry.md)).

## [1.1.1] - 2026-12-18

### Fixed

- The health indicator runs one check at a time: a server that does not
  answer no longer gets one more waiting connection at each check.

## [1.1.0] - 2026-12-18

### Added

- The starter (docs/java/spring-boot.md), for Spring Boot 4.0 and later:
  `kmipkit.*` in `application.yml` with metadata for IDEs, the same names as
  the command line `kmipkit`; beans of the `ClientOptions`, a `Pool` closed
  with the context and connecting at its first use (or at the start with
  `kmipkit.pool.connect-at-start`), an `Envelope` when
  `kmipkit.envelope.key` is set, and the guard of `kmipkit.agility.policy`
  when `kmipkit-agility` is on the class path, each only when the program
  has none of its own; `KmipKitOptionsCustomizer` to change the options in
  code; the health indicator `kmipkit` with Actuator. A wrong setting stops
  the start with its name.

[Unreleased]: https://github.com/garaguv/KMIPKit/compare/java-spring-boot-v1.6.1...HEAD
[1.6.1]: https://github.com/garaguv/KMIPKit/releases/tag/v1.6.1
[1.6.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.6.0
[1.5.1]: https://github.com/garaguv/KMIPKit/releases/tag/v1.5.1
[1.5.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.5.0
[1.3.1]: https://github.com/garaguv/KMIPKit/releases/tag/v1.4.0
[1.3.0]: https://github.com/garaguv/KMIPKit/releases/tag/java-spring-boot-v1.3.0
[1.2.0]: https://github.com/garaguv/KMIPKit/releases/tag/java-spring-boot-v1.2.0
[1.1.1]: https://github.com/garaguv/KMIPKit/releases/tag/java-spring-boot-v1.1.1
[1.1.0]: https://github.com/garaguv/KMIPKit/releases/tag/java-spring-boot-v1.1.0
