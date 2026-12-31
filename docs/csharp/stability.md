# Stability of the C# interface

Part of the [C# guide](../csharp.md). What can be relied on today, what can
change, and how releases work for `KmipKit` on .NET. Project-wide release
policies are in [releases](../releases.md) and
[governance](../evaluating/governance.md#releases-and-versions).

## Current status

| | Today |
|---|---|
| Version | `1.6.1` (the first release was 1.0.0), in `bindings/csharp/src/KmipKit/KmipKit.csproj`, independent of the C library's version ([releases](../releases.md#each-package-has-its-own-version)). |
| Release line | Tagged `csharp-vX.Y.Z` ([`csharp-v1.6.1`](https://github.com/garaguv/KMIPKit/releases/tag/v1.6.1) is the latest). The release workflow builds `KmipKit.X.Y.Z.nupkg` (`dotnet pack -c Release -p:ContinuousIntegrationBuild=true`), attaches it to the GitHub release, and publishes it to NuGet ([releases](../releases.md#nuget)). |
| Changelog | [`bindings/csharp/CHANGELOG.md`](../../bindings/csharp/CHANGELOG.md): Keep a Changelog format, with unreleased work under *Unreleased* and in [`docs/changes`](../releases.md#writing-down-a-change). |
| Compatibility promise | Semantic Versioning by compatibility. From 1.0.0 on, only a MAJOR version breaks a program: a MINOR adds, a PATCH fixes, and what is deprecated is said one MINOR before it is removed ([what a version number says](../releases.md#what-a-version-number-says)). One exception: a MINOR may make the library stricter where that makes a program safer ([where](../releases.md#where-a-minor-may-be-stricter)). 1.5.0 is the one version that went further ([why](../decisions/0084-one-way-in-the-eight-languages.md), [what to change](../upgrading-to-1.5.0.md)). |
| The package and `kmipkit_c` | Released apart. `KmipKit` is generated for `Abi.AbiVersion` (`3`) and verifies `kmip_abi_version()` on load, refusing a library of another ABI ([the library and the package](install.md#the-library-and-the-package)). |

## What does not change

| What | Why it can be relied on |
|---|---|
| `ErrorKind` numeric values (`error.Kind.Number()`) | Never changed or reused; new kinds take the next available number ([decision 0018](../decisions/0018-errors-have-a-kind-with-a-number.md)). |
| Error origin (`Origin.Server` vs `Origin.Library`, `KmipServerException` vs `KmipLibraryException`) | Part of the stable contract ([decision 0032](../decisions/0032-where-an-error-comes-from-and-the-librarys-logs.md)). |
| `KmipKit.Types.*` classes | Generated from the types of the Rust API for the structures of KMIP. |
| `KmipKit.Spec.*` constants | Generated directly from the OASIS KMIP specification tables (`spec/`). |
| Standard-first defaults | Standard KMIP is always the default; server-specific workarounds are opt-in settings or profiles ([decision 0013](../decisions/0013-standard-first-flexible-on-request.md)). |
| .NET 10 LTS target | Targets `net10.0` with `IsAotCompatible=true` and zero external NuGet runtime dependencies. |

## What can change

Everything public of the package stays as it is until a MAJOR release. A MINOR
release adds to it, in the ways below, and
may [be stricter](../releases.md#where-a-minor-may-be-stricter). One addition needs care: when the KMIP
specification gains a field, the generated response class gains a property and
its constructor a parameter. Read response properties
(`response.UniqueIdentifier`, `response.Data`) and do not call the
constructors, and such a change never breaks your code.

KMIP 3.0 is still a draft at OASIS and may evolve with the specification.
Server profile YAML `format: 1` is settled ([format](../profiles/format.md)).
For [the probe](probe.md), branch on `ProbeExit`, `ProbeOutcome`,
`ProbeRemains`, `ProbeVerdict`, and setting/value names; human-readable report
prose may change between versions.

Of the library inside the package (from 1.1.0 on), what is stable is how to
choose it: `KMIPKIT_OPENSSL`, and that a library named comes
first ([install](install.md#the-library-inside-the-package)); its file names
(`kmipkit_c-system`, `kmipkit_c-bundled`) are not.

## How the interface grows without breaking

| Addition | Impact on existing C# code |
|---|---|
| New KMIP or vendor enumeration values | None: enumerations are `uint`, so unknown values pass through unchanged. |
| New `ErrorKind` value | Add a `default` / `_` arm when switching on `error.Kind`. |
| New `EventKind` value (`Call` and `PoolWaited` in 1.2.0) | Add a `default` / `_` arm when switching on `ev.Kind`: a trace receives every kind. |
| New exception wording or hints | `Message`, `Hint`, and `Detail` are for humans: branch on exception type, `Kind`, and `ResultReason`. |
| New `ClientOptions` / `Call` / `Settings` property | Additive; unset properties keep standard defaults. |
| New operation or shortcut | Additive methods on `Client`, `AsyncPool`, `IOperations`, `IAsyncOperations`. |

```csharp
static string Advice(KmipException error) => error.Kind switch
{
    ErrorKind.Connection or ErrorKind.Timeout => "the server may be down: try later",
    ErrorKind.Server => $"the server refused: {error.ResultMessage}",
    _ => error.Message,
};
```

## .NET runtime support

`KmipKit` targets **`net10.0`** (.NET 10 LTS), which runs on .NET 10 and newer
runtimes. CI builds and tests against .NET 10 (`10.0.x`) on Linux x86-64, macOS
arm64, and Windows x86-64 ([where it is tested](install.md#where-it-is-tested)). A
version is left in a MINOR, once it has no more security fixes from who makes it,
and never before
([decision 0094](../decisions/0094-the-oldest-version-of-each-language.md)): the
changelog says it.

## Upgrading from one release to another

From one release to the next (1.0.0 was the first):

1. Read [`bindings/csharp/CHANGELOG.md`](../../bindings/csharp/CHANGELOG.md)
   (and `crates/kmipkit-ffi/CHANGELOG.md` if updating `kmipkit_c`).
2. Bump the `KmipKit` `<PackageReference>` version and rebuild.
3. Ensure your deployed `kmipkit_c` binary has the matching `Abi.AbiVersion`
   and is at least the C release the package was generated against. A newer
   `kmipkit_c` of the same ABI can be upgraded independently to pick up core or
   OpenSSL fixes ([releases](../releases.md#which-packages-a-change-releases)).
4. Test against your target KMIP server before rolling out.

## Known gaps

- Up to 1.0.0 no native library is inside the `KmipKit` NuGet package (ship
  `kmipkit_c` from the C release archive or build from source); from 1.1.0
  on it is, for the five platforms of a release.
- No prebuilt C release archives for Alpine/musl, 32-bit systems, or Windows
  ARM64 ([building from source](install.md#building-from-source)).
- No hosted HTML API docs website (XML docs `KmipKit.xml` are bundled in the
  NuGet package for IDE tooling).
- No long-term-support branch and no backports: fixes go in the latest release.
