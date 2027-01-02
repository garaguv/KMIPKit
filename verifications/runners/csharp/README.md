# kmipkit-verify-csharp

The verification battery of KMIPKit, written in C# on the C# (.NET 10) binding
(`bindings/csharp`) and its package of crypto-agility
(`bindings/csharp-agility`). It is the counterpart of `verifications/runners/rust`,
`verifications/runners/c`, `verifications/runners/cpp`, `verifications/runners/go`,
`verifications/runners/java`, `verifications/runners/python` and `verifications/runners/node`: the same
command line, the same claims files (`verifications/vendors`), the same
catalogue of checks and the same report, so that the reports of one server can be compared line by line. What the battery
is and how to read its report is in [`../../README.md`](../../README.md).

Its second purpose is to prove the C# binding: every check the Rust battery
makes with the Rust API is made here with the binding. The binding's guide is
[`docs/csharp.md`](../../../docs/csharp.md).

## Building

With the published package, and no source of KMIPKit nor Rust: [the page of the
eight](../../README.md#with-the-published-packages). With the sources of this repository:

```sh
cargo build -p kmipkit-ffi -p kmipkit-agility-ffi                      # the libraries, in target/debug
dotnet build verifications/runners/csharp/KmipKit.Verify/KmipKit.Verify.csproj # KmipKit.Verify.dll
```

.NET 10 or later, with zero external NuGet dependencies: it references only
the projects of the two packages, which are built with it.

## Running

> [!WARNING]
> Run it against a test server, never against the one with your keys. It creates,
> revokes and destroys objects.
>
> - **Constraints or defaults that the server has of its own change the results**: it may
>   refuse or fill in what a check sends, so a failure may be theirs. The program asks for
>   them before the first check, and warns on the screen and at the top of the report.
> - **`--server-settings` changes them for every client** while some checks run. They are
>   put back after each check, but not if the run is stopped (Ctrl-C). Without the option
>   they are not touched.
> - If at the end they are not those of before, the program says which there were, and ends
>   with 1. It does not show a value that may say something of somebody: write yours down
>   first, with *Get Constraints*, and *Query* with *Query Defaults Information*.

```sh
C=/path/to/certs
KMIPKIT_LIBRARY=$PWD/target/debug/libkmipkit_c.so \
KMIPKIT_AGILITY_LIBRARY=$PWD/target/debug/libkmipkit_agility_c.so \
dotnet verifications/runners/csharp/KmipKit.Verify/bin/Debug/net10.0/KmipKit.Verify.dll \
    --host localhost --ca $C/ca.crt --cert $C/client.crt --key $C/client.key \
    --https-port 9998 --transports ttlv-tls,ttlv-https,json-https --versions 2.0,2.1 \
    --vendor cosmian \
    --claims verifications/vendors/cosmian/claims/cosmian-kms-5.30.0.claims \
    --name cosmian-kms-5.31.0 --output reports
```

`--help` lists every option; they are those of the Rust battery but for what
only it has, and each one
can also come from the environment (`KMIPKIT_INTEROP_<OPTION>`). The report is
written to `<output>/<name>-results.md`. The program ends with 0 when the
battery ran, whatever the server answered, and with 1 when it could not run
(wrong options, no connection), left objects on the server, or the constraints
or the defaults of the server are not those of before.

### The suites

`--suite` says what is tried, and `--list-suites` what there is: `kmip`, what the
standard defines, is the default, and `vendor`, what a product adds, runs too with
`--vendor`. Each suite has its own result, and a check that needs an
option or an operation that is not there is *not run*, which is no failure. The suites
`oasis`, `security`, `load` and `tools` are only in the program of Rust
([why](../../../docs/decisions/0082-the-verification-in-suites.md)).

```sh
KMIPKIT_LIBRARY=$PWD/target/debug/libkmipkit_c.so \
KMIPKIT_AGILITY_LIBRARY=$PWD/target/debug/libkmipkit_agility_c.so \
dotnet verifications/runners/csharp/KmipKit.Verify/bin/Debug/net10.0/KmipKit.Verify.dll \
    --host kms.example.com --ca ca.pem --cert client-cert.pem --key client-key.pem \
    --suite data,client
```

### With a profile

`--profile FILE` gives a [server profile](../../../docs/profiles/format.md),
such as the one [`kmipkit-probe`](../../../docs/probe.md) writes. The flexible
way is then the settings of that profile, at its newest version, and
nothing else: a check that passes shows that the profile is enough for it.
The report says which profile it was.

```sh
KMIPKIT_LIBRARY=$PWD/target/debug/libkmipkit_c.so \
KMIPKIT_AGILITY_LIBRARY=$PWD/target/debug/libkmipkit_agility_c.so \
dotnet verifications/runners/csharp/KmipKit.Verify/bin/Debug/net10.0/KmipKit.Verify.dll \
    --host kms.example.com --ca ca.pem --cert client-cert.pem --key client-key.pem \
    --transports json-https --profile acme-kms-1.2.0-profile.yaml
```

## The sources

In `KmipKit.Verify/`:

| File | What it holds | In Rust |
|---|---|---|
| `Main.cs` | The run: configurations, identification of the server, the report file | `main.rs` |
| `Options.cs` | The command line and its environment variables | `options.rs` |
| `Claims.cs` | The claims file of a server | `claims.rs` |
| `Catalogue.cs` | The suites, the tables of the report and their rows | `catalogue.rs` |
| `Settings.cs` | The constraints and the defaults of the server, before the checks and after | `settings.rs` |
| `Session.cs`, `Outcome.cs`, `Fail.cs`, `Record.cs`, `Transport.cs`, `Config.cs`, `Way.cs`, `Area.cs`, `Reach.cs` | Connections, the standard and the flexible way, outcomes, clean-up | `harness.rs` |
| `Kit.cs` | Steps many checks share: create, register, read, compare | `kit.rs` |
| `Local.cs`, `Ec.cs`, `Der.cs` | Cryptography on this side | `local.rs` |
| `Files.cs` | A folder for the files of a check, the data of the common tests and the post-quantum keys to register | `local.rs` |
| `Report.cs` | The report | `report.rs` |
| `Checks/Operations.cs` | One check or more for every operation | `checks/operations.rs` |
| `Checks/Messages.cs` | Batches, the Asynchronous Indicator, the Maximum Response Size and the Client Correlation Value | `checks/messages.rs` |
| `Checks/Connection.cs` | TLS 1.2, TLS 1.3, the key exchange X25519MLKEM768 and IPv6 | `checks/connection.rs` |
| `Checks/Objects.cs` | Object types, key formats, transparent keys | `checks/objects.rs` |
| `Checks/Algorithms.cs` | Algorithms: generation, encryption, signature, MAC, hash, derivation, wrapping | `checks/algorithms.rs` |
| `Checks/Attributes.cs` | Every attribute, set by the client and by the server | `checks/attributes.rs` |
| `Checks/Versions.cs` | What each KMIP version defines of its own: KMIP 3.0's operations, users, groups, credentials and attributes | `checks/versions.rs` |
| `Checks/Agility.cs` | What changing keys and algorithms over time needs of a server: where the Name goes on Re-key, finding the key in use, re-encrypting in one batch without the plaintext coming back (*Ephemeral*), replacement links, automatic rotation, *Quantum Safe*, and whether *Protect Stop Date* and *Set Constraints* are applied, and where the *Application Specific Information* that `kmipkit-agility` writes in each object is kept | `checks/agility.rs` |
| `Checks/Policies.cs` | The package of crypto-agility, `bindings/csharp-agility`, against the server: keys by recipe, what rules refuse, fill in and report, the mark, the inventory, a new version from a folder, rotation, migration, encrypting again, two signatures, the certificates that end soon and one issued again ([what these rows are](../../README.md#the-package-of-crypto-agility)) | `checks/policies.rs` |
| `Checks/PolicyPlaces.cs` | Where the policies are kept: in the KMS, in a signed folder, and in a central server of this machine. .NET has no Ed25519, so the key that signs them is ECDSA P-256 | `checks/policy_places.rs` |
| `Checks/Envelopes.cs` | Envelope encryption against the server: values, streams, files, and the change of key ([what these rows are](../../README.md#envelope-encryption)). A `Stream` of .NET takes all it is given or fails, so the row of a writer that takes a part is not run | `checks/envelope.rs` |
| `Checks/DataChecks.cs` | The columns of a database, the index to find them by, and the secrets of a configuration, with the packages this program has: what `KmipKit.AspNetCore` puts in Entity Framework Core and in `IConfiguration` has its own tests | `checks/data.rs` |
| `Checks/Signing.cs` | A key of the KMS as the `RSA` and the `ECDsa` of .NET, and the keys of tokens. The row of the TLS server is not run: `SslStream` takes no such key, and the TLS of Bouncy Castle is a package that this program does not have | `checks/signing.rs` |
| `Checks/Transfers.cs` | A key wrapped for a cloud, and keys moved to a second server | `checks/transfer.rs` |
| `Checks/ClientChecks.cs` | What the library does between the program and the server: pools, cancelling, batches, what is sent again, hooks, the log, errors, the listener and the profile | `checks/client.rs` |
| `Checks/VendorChecks.cs` | What Eviden KMS (formerly Cosmian KMS) adds to KMIP that no other check is near to. The cases in files (`--vendor-cases`) are only in the program of Rust | `checks/vendor.rs` |
| `Relay.cs` | The relay of this program that loses connections for `Checks/ClientChecks.cs` | `checks/client.rs` |

A check is a `Session.Body` given to `session.Check(area, row, variant, sent,
body)`; the first `Fail` it throws is its outcome. The objects it creates are
tracked by the session and revoked and destroyed when it ends.

## Cryptography on this side

The battery computes on its own side what it compares with the server's
answers (a signature the server makes is verified here, a key it wraps is
unwrapped here). It uses `System.Security.Cryptography` (MD5, SHA-1,
SHA-256, SHA-384, SHA-512, AES-ECB, AES-CBC, AES-GCM, 3DES-CBC, RSA, DSA,
ECDsa, X.509 PKCS #12 export) and small self-contained implementations for what
.NET does not expose directly (SHA-224, SHA-512/224, SHA-512/256, SHA-3,
HMAC, AES-CTR/CFB/OFB/CMAC/XTS/CCM, AES Key Wrap RFC 3394/5649,
ChaCha20/ChaCha20-Poly1305, PBKDF2 over raw bytes, HKDF, RSA-PSS auto salt
length verification, prime-field EC including secp256k1, Ed25519/Ed448
verification, and ASN.1 DER).
