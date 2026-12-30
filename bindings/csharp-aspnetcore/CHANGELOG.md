# Changelog: `KmipKit.AspNetCore`

All notable changes to the NuGet package `KmipKit.AspNetCore`
(`bindings/csharp-aspnetcore`) are written here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) by
compatibility: of its types and of the names of its settings.

Each change is written in a file of its own in `docs/changes`, in the same commit,
and a release gathers those files here, under its version and its date
([docs/releases.md](../../docs/releases.md#writing-down-a-change)).

## [Unreleased]

## [1.6.1] - 2026-12-30

### Added

- The setting `Profile` takes `keytend-kmip-server 0.10.0` and `PyKMIP 0.11.0`
  ([profiles](../../docs/profiles.md#profiles)). They set nothing: those servers were measured and need nothing beyond
  KMIP, and a connection with one is the same as without it.

### Changed

- It brings the client of KMIPKit 1.6.1, which says why a server refused a request, and in which version, when it
  answers in one that the library does not speak ([the kinds of error](../../docs/diagnostics.md#error-kinds)).

## [1.6.0] - 2026-12-30

### Added

- `KmipKit:RequireSubjectAltName`: the name of the server is looked for only in the *Subject
  Alternative Name* of its certificate, as RFC 9525 asks ([decision 0090](../../docs/decisions/0090-the-name-of-the-server.md)).
- `IsFingerprintedWithKmip` with `bound: true` takes only a sealed key that is of that column
  ([docs/csharp/field-encryption.md](../../docs/csharp/field-encryption.md#finding-a-row-by-its-value)).
- The connections of the pool after the first offer the server the TLS session of an earlier one, and the
  handshake is shorter. `KmipKit:DisableTlsSessionReuse` makes a whole handshake for
  every connection ([what is kept](../../docs/tls-recipes.md#reusing-sessions)).

### Changed

- Breaking: every page that the KMS gives for the name of a secret is read, and it is an error if they may not be all:
  the KMS says that it has more, or gives the same ones again when it is asked for the next. Only the first page was
  looked at. The time to go through them counts the pages after the first
  ([docs/config-secrets.md](../../docs/config-secrets.md#how-a-secret-is-named)).
- `AddKmipSecrets` goes through the objects that the KMS gives for the name of a secret for as long as
  `KmipKit:ExchangeTimeout` at most (120 seconds unless it is set), and no further than the second that has the name. After that time it is
  as if the KMS did not answer, also if the answer about the last of them comes late.

### Fixed

- An identifier that the KMS gave is on one line in the errors of a secret, and cut at 128 characters.

## [1.5.1] - 2026-12-28

### Changed

- It brings `KmipKit` 1.5.1, with OpenSSL 4.0.4 inside
  ([what a program may notice](../../docs/upgrading-to-1.5.1.md)) and a listener that
  lets in a client that comes back with a TLS ticket. `KmipKit.Agility` is a package apart: a program
  that uses it updates it to 1.5.1 too.

## [1.5.0] - 2026-12-27

### Added

- What TLS offers and accepts can be set: `KmipKit:MinimumTlsVersion`, `KmipKit:MaximumTlsVersion`,
  `KmipKit:CipherList`, `KmipKit:CipherSuites`, `KmipKit:Groups`, `KmipKit:SignatureAlgorithms`, and
  `KmipKit:CrlFile`, the revocation lists of the server's certificate, read again for each connection.
  A suite of TLS 1.3 that this OpenSSL does not have is refused by its name.
- `KmipKit:Envelope:Suite`: `2` seals for programs that must use approved cryptography.
- The health check says the OpenSSL of the library and whether its FIPS module is in use.
- An encrypted key (`KmipKit:KeyPassphrase`), a PKCS#12 archive (`KmipKit:Pkcs12`,
  `KmipKit:Pkcs12Password`), the path of HTTPS (`KmipKit:HttpsPath`), more time limits
  (`KmipKit:ExchangeTimeout`, `KmipKit:PoolWait`), `KmipKit:Connection`: `per-request` for a server that closes the
  connection after its answer, and the *Device* credential (`KmipKit:DeviceSerialNumber`,
  `KmipKit:DevicePassword`, `KmipKit:DeviceIdentifier`, `KmipKit:NetworkIdentifier`,
  `KmipKit:MachineIdentifier`, `KmipKit:MediaIdentifier`).

### Changed

- Breaking: `KmipKit:Port` over HTTPS is 5696 if it is not said. It was 9998: write 9998 for
  Cosmian KMS.
  KMIP's *Profiles* say 5696 for both, and 9998 is where Cosmian KMS has it.
- Breaking: the health check asks a *Query* with the credential of this client, and no longer a *Discover
  Versions*, which some servers answer to anybody: Healthy means that the KMS took this client. One that was
  Healthy with a credential that the server refuses is Unhealthy now: write the right one in the settings. A server
  that denies the *Query*, or does not have it, is Healthy, and `query` says which.
- Breaking: its data have `version`, the KMIP version this client speaks, and no longer `versions`: read
  `version`. For all those of the server, ask it a *Discover Versions* yourself.
- The health check of a server that answers with an error says its reason, and never the words of the
  server.
- A `KmipKit:Ca` that cannot be read, or has no certificate, fails the start by the name of the setting,
  and no longer the first connection. So do a wrong `KmipKit:CrlFile` and the lists of TLS.

### Fixed

- A secret found by its name is read from a server of KMIP 3.0 that names its objects by a
  *Reference* and takes nothing else back. It failed.
- When the server says that more objects have the name than it gives, the secret is refused, as
  when it gives two. The one given was taken.
- Envelope encryption tells the server the *Tag Length* and the *IV Length* of
  AES-GCM each time it wraps or unwraps a data key, as KMIP 2.1 §4.16 says. A server that
  held to it refused the request. What was sealed before opens as before.
- A time limit of zero, which the library refuses, is said by the name of its setting at the start.

## [1.3.1] - 2026-12-27

### Fixed

- `AddKmipSecrets` erases the bytes of a secret once it has its text.
- A check of health that ends after its time was given up no longer raises
  `TaskScheduler.UnobservedTaskException` with what it failed with.
- The documentation in the code of `Timeout` says what it is: how long each read and each
  write may take, and the whole TLS handshake. It said that it was the time of a whole
  request, which is `ClientOptions.ExchangeTimeout`.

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

[Unreleased]: https://github.com/garaguv/KMIPKit/compare/csharp-aspnetcore-v1.6.1...HEAD
[1.6.1]: https://github.com/garaguv/KMIPKit/releases/tag/v1.6.1
[1.6.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.6.0
[1.5.1]: https://github.com/garaguv/KMIPKit/releases/tag/v1.5.1
[1.5.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.5.0
[1.3.1]: https://github.com/garaguv/KMIPKit/releases/tag/v1.4.0
[1.3.0]: https://github.com/garaguv/KMIPKit/releases/tag/csharp-aspnetcore-v1.3.0
[1.2.0]: https://github.com/garaguv/KMIPKit/releases/tag/csharp-aspnetcore-v1.2.0
[1.1.1]: https://github.com/garaguv/KMIPKit/releases/tag/csharp-aspnetcore-v1.1.1
[1.1.0]: https://github.com/garaguv/KMIPKit/releases/tag/csharp-aspnetcore-v1.1.0
