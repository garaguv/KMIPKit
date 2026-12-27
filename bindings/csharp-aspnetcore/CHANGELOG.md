# Changelog: `KmipKit.AspNetCore`

All notable changes to the NuGet package `KmipKit.AspNetCore`
(`bindings/csharp-aspnetcore`) are written here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) by
compatibility: of its types and of the names of its settings.

A change to the package adds a line under **Unreleased** in the same commit.

## [Unreleased]

### Changed

- Breaking: `KmipKit:Port` over HTTPS is 5696 if it is not said. It was 9998: write 9998 for
  Cosmian KMS.
  KMIP's *Profiles* say 5696 for both, and 9998 is where Cosmian KMS has it.


### Fixed

- Envelope encryption tells the server the *Tag Length* and the *IV Length* of
  AES-GCM each time it wraps or unwraps a data key, as KMIP 2.1 §4.16 says. A server that
  held to it refused the request. What was sealed before opens as before.
- `AddKmipSecrets` erases the bytes of a secret once it has its text.
- A check of health that ends after its time was given up no longer raises
  `TaskScheduler.UnobservedTaskException` with what it failed with.

## [1.3.0] - 2026-12-24

### Added

- `builder.Configuration.AddKmipSecrets(...)`: the settings that
  `KmipKit:Secrets` lists get their value from the KMS, by name or by Unique
  Identifier. The program does not start if one cannot be read, unless they are
  `optional`; `Reload()` reads them again; `GetDebugView()` hides them
  ([docs/csharp/aspnetcore.md](../../docs/csharp/aspnetcore.md#secrets-from-the-kms)).
- `IsFingerprintedWithKmip`: a property of Entity Framework Core with the
  fingerprint of an encrypted one, to find a row by its exact value
  ([docs/csharp/field-encryption.md](../../docs/csharp/field-encryption.md#finding-a-row-by-its-value)).

## [1.2.0] - 2026-12-23

### Added

- Encrypted columns with Entity Framework Core 8 or later:
  `IsEncryptedWithKmip(envelope, pool, context)` on a `string` or `byte[]`
  property seals it on write, opens it on read, and binds the value to its
  column ([docs/csharp/field-encryption.md](../../docs/csharp/field-encryption.md)).
  The package does not depend on EF Core: the program brings its own.
- `KmipKit:Telemetry`, false by default: when true, the options' trace is
  `Telemetry.Record` and the pool is observed as `kmipkit`, so that
  `AddMeter("kmipkit")` and `AddSource("kmipkit")` export the calls and the
  pool ([docs/csharp/telemetry.md](../../docs/csharp/telemetry.md)). Needs
  KmipKit 1.2.0.

## [1.1.1] - 2026-12-18

### Fixed

- The health check runs one check at a time: a server that does not answer
  no longer gets one more waiting connection at each check.

## [1.1.0] - 2026-12-18

### Added

- The package (docs/csharp/aspnetcore.md), for ASP.NET Core 8.0 and later:
  `services.AddKmipKit(configuration.GetSection("KmipKit"))` and an overload
  with a delegate, the same names as the command line `kmipkit`; the
  `ClientOptions`, a `Pool` disposed with the host and connecting at its
  first use (or at the start with `ConnectAtStart`) and the `Envelope`, each
  only when the program has not added its own; the settings checked at the
  start of the host, a wrong one named; `AddHealthChecks().AddKmip()`;
  `AddDataProtection().ProtectKeysWithKmip()`, the key ring sealed with the
  envelope, keys of former KMS keys opened through `Envelope:Accept`.

[Unreleased]: https://github.com/garaguv/KMIPKit/compare/csharp-aspnetcore-v1.3.0...HEAD
[1.3.0]: https://github.com/garaguv/KMIPKit/releases/tag/csharp-aspnetcore-v1.3.0
[1.2.0]: https://github.com/garaguv/KMIPKit/releases/tag/csharp-aspnetcore-v1.2.0
[1.1.1]: https://github.com/garaguv/KMIPKit/releases/tag/csharp-aspnetcore-v1.1.1
[1.1.0]: https://github.com/garaguv/KMIPKit/releases/tag/csharp-aspnetcore-v1.1.0
