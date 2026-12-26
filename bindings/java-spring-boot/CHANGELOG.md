# Changelog: `kmipkit-spring-boot-starter`

All notable changes to the Spring Boot starter,
`io.github.kmipkit:kmipkit-spring-boot-starter` (`bindings/java-spring-boot`),
are written here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) by
compatibility: of its classes and of the names of its settings.

A change to the package adds a line under **Unreleased** in the same commit.

## [Unreleased]

## [1.3.1] - 2026-12-26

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

[Unreleased]: https://github.com/garaguv/KMIPKit/compare/java-spring-boot-v1.3.1...HEAD
[1.3.1]: https://github.com/garaguv/KMIPKit/releases/tag/java-spring-boot-v1.3.1
[1.3.0]: https://github.com/garaguv/KMIPKit/releases/tag/java-spring-boot-v1.3.0
[1.2.0]: https://github.com/garaguv/KMIPKit/releases/tag/java-spring-boot-v1.2.0
[1.1.1]: https://github.com/garaguv/KMIPKit/releases/tag/java-spring-boot-v1.1.1
[1.1.0]: https://github.com/garaguv/KMIPKit/releases/tag/java-spring-boot-v1.1.0
