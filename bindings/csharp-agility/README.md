# KmipKit.Agility for C#

[Crypto-agility](https://github.com/garaguv/KMIPKit/blob/main/docs/agility.md)
in C#: policies kept outside the program, applied to every request a client
sends, keys made as their recipes say, rotated, migrated and listed, and
policies kept up to date from a folder, a KMS or a
[central server](https://github.com/garaguv/KMIPKit/blob/main/docs/agility/central-server.md).
The NuGet package, the assembly and the namespace are `KmipKit.Agility`.

It is a package of its own, next to the core's
([`KmipKit`](https://github.com/garaguv/KMIPKit/blob/main/bindings/csharp/README.md)),
which a program that does not use crypto-agility does not need. It runs on
the C library of crypto-agility, `kmipkit_agility_c`
([`crates/kmipkit-agility-ffi`](https://github.com/garaguv/KMIPKit/blob/main/crates/kmipkit-agility-ffi/README.md)),
as `KmipKit` runs on `kmipkit_c`; the environment variable
`KMIPKIT_AGILITY_LIBRARY` names its file. From 1.1.0 on each package
carries its library for the five platforms of a release; up to 1.0.0 both
came as archives, one per platform, of the releases `c-vX.Y.Z` and
`c-agility-vX.Y.Z`.

```sh
dotnet add package KmipKit.Agility
```

From a clone of the repository:

```sh
cargo build -p kmipkit-ffi -p kmipkit-agility-ffi
export KMIPKIT_LIBRARY=$PWD/target/debug/libkmipkit_c.so
export KMIPKIT_AGILITY_LIBRARY=$PWD/target/debug/libkmipkit_agility_c.so
dotnet test bindings/csharp-agility/KmipKit.Agility.sln
```

The guide:
[Crypto-agility in C#](https://github.com/garaguv/KMIPKit/blob/main/docs/csharp/agility.md).
The examples, in [`examples/`](https://github.com/garaguv/KMIPKit/tree/main/bindings/csharp-agility/examples):
`PolicyExample` (a policy, keys by recipe), `PolicyRolloutExample`
(a stricter policy tried in warn mode, then enforced),
`PolicySignedExample` (only signed policies, and no older version),
`PolicyTagExample` (which policies a key was made under),
`PolicyAsyncExample` (one guard for an asynchronous pool), `StoreExample` (a store of a
folder, changed while the program runs), `PolicyFromKmipExample` (a policy
kept on the KMS, and replaced), `CentralExample` (a central server,
and a program that listens to it), `PolicyTargetingExample` (which policies
each program is given), `PolicyDeprecateExample` (a policy deprecated, and
restored), `PolicyCheckExample` (whether the KMSs can
make the keys of a policy), `PolicyRotateExample` (a key by its name, its
rotation and the inventory), `PolicyMigrateExample` (a key of another
length, its data encrypted again, and two signatures),
`CertificateExpiryExample` (the certificates that expire soon, and their
renewal) and `KmsCbomExample` (the keys and the certificates of the KMS in a
CBOM, without policies). The tests run the
package and the examples against the fake server of the core's tests, and
check that the guide shows what the package has. Changes:
[CHANGELOG.md](https://github.com/garaguv/KMIPKit/blob/main/bindings/csharp-agility/CHANGELOG.md).
