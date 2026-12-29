# KMIPKit for C# (.NET)

`KmipKit` is a client library for [KMIP](kmip.md), the OASIS protocol that key
management servers (KMS, HSM front ends) speak. A program uses it to have a
server create, store, hand out and use keys, certificates and secrets, without
knowing how the protocol is written. It works from any .NET language that calls
C# (F#, VB.NET).

```csharp
static EncryptResponse EncryptWithNewKey(ClientOptions options, byte[] data)
{
    using var client = Client.Connect(options);
    Id key = client.CreateAesKey(256)
        .WithName("backups")
        .WithUsage(CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt)
        .Send()
        .UniqueIdentifier!;
    client.Activate(key).Send(); // a new key is Pre-Active: it encrypts nothing yet
    var gcm = new CryptographicParameters()
        .WithBlockCipherMode(BlockCipherMode.Gcm)
        .WithIvLength(96)   // in bits
        .WithTagLength(16)   // in bytes: GCM needs both
        .WithRandomIv(true); // the server makes the IV
    // The ciphertext, and the IV and the tag that decrypting it needs.
    return client.Encrypt(key, data).WithParameters(gcm).Send();
}
```

| | |
|---|---|
| **KMIP** | 2.0, 2.1 and 3.0 (3.0 is still a draft at OASIS). Not 1.x. The version is agreed with the server when connecting. |
| **Operations** | Every client-to-server operation of those versions is a method of `Client` that takes its request ([the list](csharp/operations.md)); the 22 asked most also start with a shortcut named as in Rust (24 in all), `client.CreateAesKey(256).WithName("k").Send()` ([shortcuts](csharp/shortcuts.md)). The server-to-client ones are answered ([guide](csharp/server-requests.md)). |
| **On the wire** | TTLV, JSON or XML; straight over TLS (port 5696) or as HTTPS requests. TLS 1.2 and 1.3, by OpenSSL inside the native library, not by `SslStream` or `HttpClient`. |
| **Shape** | A blocking `Client`, disposed with `using`. A `Pool` for threads. An `AsyncPool` whose methods return `Task<T>` and implements `IAsyncDisposable`. |
| **How it is made** | The Rust library of this project behind its [C ABI](c-abi.md), called through source-generated `[LibraryImport("kmipkit_c")]` P/Invoke and `[UnmanagedCallersOnly]` callbacks. No C glue code, and NativeAOT compatible (`IsAotCompatible=true`). |
| **Needs** | .NET 8 (LTS) or later. The native library `kmipkit_c`: inside the package from 1.1.0 on, for the five platforms of a release; otherwise the archive of a C release, or built from this repository (Rust 1.94, OpenSSL 3 with its headers, a C compiler: [platforms.md](platforms.md)). |
| **Systems** | 64-bit only. The tests run on Linux x86-64, macOS arm64 and Windows x86-64, with .NET 8, on every change ([where it is tested](csharp/install.md#where-it-is-tested)). |
| **Brings in** | Zero external NuGet runtime dependencies: only the .NET 8 BCL. One native library: the package's (from 1.1.0 on) uses the system's OpenSSL 3 on Linux if there is one, and its own otherwise and on macOS and Windows; built from source, it links to the system's ([which OpenSSL](releases.md#openssl-in-the-prebuilt-libraries)). |
| **Is not** | Pure managed C#. A key store, or a provider that `SslStream` could use: the operations are the server's. Two classes of `System.Security.Cryptography`, [`KmipRsa` and `KmipECDsa`](csharp/platform-keys.md), use keys that stay in the KMS. What is computed in the program is [envelope encryption and the blind index](csharp/envelope.md), what needs only the public key of those two classes, of a `KmipEd25519` or of a [`JwsKey`](csharp/jwt.md), and the hash of a long message to sign. An Ed25519 key, for which .NET has no class, is a [`KmipEd25519`](csharp/platform-keys.md#ed25519). A KMIP server. |
| **State** | Version 1.5.1 (the first stable release was 1.0.0): on NuGet as `KmipKit`, tagged `csharp-v1.5.1`, with a [changelog](../bindings/csharp/CHANGELOG.md). The package needs a `kmipkit_c` of the same ABI (`Abi.AbiVersion`, 2), released apart as `c-v1.5.1` ([releases](releases.md)). Only a MAJOR version breaks a program, though [a MINOR may be stricter](releases.md#where-a-minor-may-be-stricter). Tested against three real servers so far ([what was tested](interop.md)). See [stability](csharp/stability.md). |
| **License** | Apache-2.0. |

Using it from another language: [Rust](rust.md), [C](c-abi.md),
[Java](java.md), [C++](cpp.md), [Python](python.md), [Go](go.md), [Node.js](node.md).

## Installation

`KmipKit` is on [NuGet](https://www.nuget.org/packages/KmipKit). Add it to your project, of .NET 8 or later:

```bash
dotnet add package KmipKit
```

Or in your `.csproj`:

```xml
<ItemGroup>
  <PackageReference Include="KmipKit" Version="1.5.1" />
</ItemGroup>
```

From 1.1.0 on the package carries the native library `kmipkit_c` for
`linux-x64`, `linux-arm64`, `osx-arm64`, `osx-x64` and `win-x64`, and
`dotnet run` is all it takes. On Linux it uses the system's OpenSSL 3 if it
is installed, and a library with OpenSSL inside if not; on macOS and
Windows, its own. `Kmip.OpenSslVersion` says which. A library of your own
(`KMIPKIT_LIBRARY`, `Kmip.LoadLibrary(path)`, or next to the program) comes
first; up to 1.0.0 it was needed, as the package had none
([finding the native library](csharp/install.md#finding-the-native-library)).

**From source**, for another platform or a commit that is not released: with
Rust, OpenSSL 3 with its headers, and the .NET 8 SDK installed,

```bash
git clone https://github.com/garaguv/KMIPKit
cd KMIPKit
cargo build -p kmipkit-ffi --release
dotnet build bindings/csharp/src/KmipKit/KmipKit.csproj -c Release
```

If the Rust build does not find OpenSSL, see
[troubleshooting](rust/troubleshooting.md#the-build-does-not-find-openssl).

[Installing and running](csharp/install.md) has the rest: NuGet and local
packages, [from a release's files](csharp/install.md#from-a-releases-files),
[finding the native library](csharp/install.md#finding-the-native-library),
NativeAOT compatibility, what to ship, and the systems tested.

## The first request

A whole program: connect, have the server make a key, read it back, destroy it.
It is what [`examples/Quickstart.cs`](../bindings/csharp/examples/Quickstart.cs)
does, written here as the `Program.cs` of a new project; the example also takes the
server's profile from `KMIP_PROFILE`.

```csharp
using System;
using System.Globalization;
using System.Security.Cryptography;
using KmipKit;
using KmipKit.Spec;

var opts = new ClientOptions(Environment.GetEnvironmentVariable("KMIP_HOST") ?? "localhost");
string? port = Environment.GetEnvironmentVariable("KMIP_PORT");
if (!string.IsNullOrEmpty(port))
{
    opts.WithPort(int.Parse(port, CultureInfo.InvariantCulture));
}
string? ca = Environment.GetEnvironmentVariable("KMIP_CA");
if (!string.IsNullOrEmpty(ca)) opts.WithCaFile(ca);
string? cert = Environment.GetEnvironmentVariable("KMIP_CERT");
string? key = Environment.GetEnvironmentVariable("KMIP_KEY");
if (!string.IsNullOrEmpty(cert) && !string.IsNullOrEmpty(key))
{
    opts.WithCertificateFile(cert).WithKeyFile(key);
}

try
{
    using var client = Client.Connect(opts);
    Console.WriteLine($"connected, speaking KMIP {client.Version.Label()}");

    CreateResponse created = client.CreateAesKey(256)
        .WithUsage(CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt)
        .Send();
    Id id = created.UniqueIdentifier!;
    Console.WriteLine($"created {id}");

    try
    {
        GetResponse got = client.Get(id).Send();
        byte[] keyBytes = client.KeyBytes(got.Object!);
        Console.WriteLine($"read it back: {keyBytes.Length} bytes of key");
        CryptographicOperations.ZeroMemory(keyBytes);
    }
    finally
    {
        client.Destroy(id).Send();
        Console.WriteLine($"destroyed {id}");
    }
}
catch (KmipException ex)
{
    Console.Error.WriteLine($"error ({ex.Kind}): {ex.Message}");
    if (ex.Hint is not null) Console.Error.WriteLine($"hint: {ex.Hint}");
    Environment.Exit(1);
}
```

**No KMIP server at hand?** The repository has the one its tests use. It
answers *Discover Versions*, *Create*, *Get* and *Destroy*, which is what this
program needs, and the life of a key, its attributes, *Locate*, and an *Encrypt*
and *Decrypt* that are a XOR, keeping its objects in memory
([which](testing.md#the-fake-server)); it is not a KMS. In the clone:

```bash
cargo run -p kmipkit-test-server -- /tmp/kmipkit-certs
```

```text
ready 38797 42069
```

It wrote a certificate authority, a server certificate and a client certificate
into `/tmp/kmipkit-certs`, and listens on the first port (KMIP over TLS; the
second is HTTPS) until its standard input is closed. In another terminal, with
that first port:

```bash
cargo build -p kmipkit-ffi
export KMIPKIT_LIBRARY=$PWD/target/debug/libkmipkit_c.so
export KMIP_PORT=38797
export KMIP_CA=/tmp/kmipkit-certs/ca.pem
export KMIP_CERT=/tmp/kmipkit-certs/client.pem KMIP_KEY=/tmp/kmipkit-certs/client.key
dotnet run --project bindings/csharp/examples -- Quickstart
```

```text
connected, speaking KMIP 2.1
created fake-1
read it back: 32 bytes of key
destroyed fake-1
```

The identifier is whatever the server chose; `fake-1` is what the test server
answers.

**Against your server**, the same command with its address and your
certificates:

```bash
export KMIP_HOST=kms.example.com KMIP_PORT=5696
export KMIP_CA=ca.pem                                # who signed the server's certificate
export KMIP_CERT=client.pem KMIP_KEY=client.key      # who you are, if the server asks
```

**A server that does not follow KMIP in everything** needs its profile: the
settings the library has for that product and version, so that the program
itself stays standard. For Cosmian KMS 5.30.0, which writes some attributes and
names its own way, pass it via `ClientOptions.WithProfile`:

```csharp
options.WithProfile(Profile.Find("Cosmian KMS", "5.30.0"));
```

Without a profile, the client speaks standard KMIP. The products and versions
the library has profiles for, and what each sets, are in
[a server's profile](csharp/connecting.md#a-servers-profile). When a server
refuses something a profile fixes, the error's hint names the profile.
`client.DetectProfile()` asks a server which product it is and names its
profile, only as a suggestion, and a profile the library does not have is loaded
from its file ([detecting and loading](csharp/connecting.md#detecting-a-servers-profile)).

**When it fails** it says why, and usually what to check:

```text
error (Tls): KMIPKit: the TLS handshake failed: the certificate of the other end was not accepted (self-signed certificate in certificate chain)
hint: check `ClientOptions`: `ClientOptions.CaFile` must be the authority that signed the server's certificate, `ClientOptions.ServerName` the name in it if that is not the host, and `ClientOptions.CertificateFile` and `ClientOptions.KeyFile` the certificate the server expects from this client.
```

That one is a missing `KMIP_CA`. A `DllNotFoundException` is the native library
not found. These and the others that come up first are in
[troubleshooting](csharp/troubleshooting.md).

## How calls work

A request is started with a shortcut, refined, and sent:

```csharp
static Id NewKey(ClientOptions options)
{
    using var client = Client.Connect(options);       // a `Client`: one connection
    CreateResponse response = client
        .CreateAesKey(256)                            // a shortcut starts the request...
        .WithName("backups")                          // ...its methods add to it...
        .Send();                                      // ...Send() exchanges it...
    return response.UniqueIdentifier!;                // ...and returns a response object.
}
```

The shortcuts are the Rust client's calls, with the same names in PascalCase
(`create_aes_key` is `CreateAesKey`), for the 24 requests programs write most
([shortcuts](csharp/shortcuts.md)). Under each is the request form, which every
one of the sixty-odd operations has: a request class per operation, with a
property and fluent `With...` setter per field of KMIP, given to the method of
its operation. The shortcut above builds exactly this request:

```csharp
static Id NewKeyFromTheRequestForm(ClientOptions options)
{
    using var client = Client.Connect(options);
    var request = new CreateRequest()                 // a request class per operation...
        .WithObjectType(ObjectType.SymmetricKey)      // ...with a setter per field of KMIP...
        .WithAttributes(new Attributes()
            .AddEnumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.Aes)
            .AddInteger(Tag.CryptographicLength, 256)
            .AddName("backups"));
    CreateResponse response = client.Create(request); // ...a method per operation exchanges it.
    return response.UniqueIdentifier!;
}
```

The request form is for an operation with no shortcut (*Query*, *Export*,
*Derive Key*...), a field no shortcut covers, and code that handles requests of
any operation ([requests](csharp/requests.md)).

- **`Client`** is one connection to one server. It is made by
  `Client.Connect(options)`; `ClientOptions` is where everything about the
  connection is said, once ([every setting](csharp/settings.md)). It implements
  `IDisposable`.
- **A request** is a plain object: `CreateRequest`, `GetRequest`... A shortcut
  fills one (`.Request` gives it). Nothing happens until it is sent. Before that
  it can be checked (`.Validate()`, `client.ValidateRequest(request)`) and
  printed (`.Preview()`, `client.PreviewRequest(request)`) without a server
  ([diagnostics](csharp/diagnostics.md)).
- **A response** is an immutable managed object with the fields the
  specification gives that operation: `response.UniqueIdentifier`,
  `response.Object`, `response.Data`. It is a copy in .NET memory: it stays
  valid after the client is disposed.
- **An error** is a `KmipException`: a `KmipServerException` if the server
  answered and refused, a `KmipLibraryException` if there was no answer to act
  on. `error.Kind` says which kind it is, and `error.Hint` what may fix it
  ([errors](csharp/errors.md)).
- **The numbers of the protocol** (tags, enumeration values, mask bits) are
  `uint` constants in `KmipKit.Spec`: `ObjectType.SymmetricKey`,
  `Tag.CryptographicLength`. A structure of KMIP that is not a field of a
  request is an `Item`; the attributes of an object are an `Attributes` list
  ([requests, responses, attributes and items](csharp/requests.md)).

The names are the specification's in C# PascalCase: *Re-key* is
`client.ReKey(key)` and `client.ReKey(new ReKeyRequest())`, *Unique Identifier*
is `UniqueIdentifier`, *Import* is `client.Import(...)`, and *PKCS#11*
*Interface* is `Pkcs11Request.Interface`.

In the pages of this guide, a fragment that is not a whole method takes these as
given: `client` (a connected `Client`), `options` (a `ClientOptions`), `key`,
`privateKey`, `publicKey`, `certificate` and `wrappingKey` (identifiers, as
`string`), `data` and `signature` (`byte[]`), `handler` (a `Handler`), `pool`
(an `AsyncPool`) and `cancellationToken`, with `using KmipKit;`,
`using KmipKit.Spec;` and, besides those a new project has, the namespaces of
.NET `System.Buffers.Binary`, `System.Collections.Concurrent` and
`System.Security.Cryptography`.

## Guides

Each starts from a program of
[`bindings/csharp/examples/`](../bindings/csharp/examples/README.md) that runs
against any KMIP server.

### Introduction

| To | Read | Program |
|---|---|---|
| Build it, add the NuGet package, locate `kmipkit_c` | [Installing and running](csharp/install.md) | [`Quickstart.cs`](../bindings/csharp/examples/Quickstart.cs) |

### Basic

What almost every program needs.

| To | Read | Program |
|---|---|---|
| Connect: TLS, a client certificate, HTTPS, JSON or XML, a user name and password, a KMIP version | [Connecting](csharp/connecting.md) | [`Connect.cs`](../bindings/csharp/examples/Connect.cs) |
| Write the requests programs write most in one line, as in Rust | [Shortcuts: the Rust calls in C#](csharp/shortcuts.md) | [`KeyLifecycle.cs`](../bindings/csharp/examples/KeyLifecycle.cs) |
| Build any request, read a response; attributes; any structure of KMIP | [Requests, responses, attributes and items](csharp/requests.md) | [`Diagnostics.cs`](../bindings/csharp/examples/Diagnostics.cs) |
| Create a key, find it, activate it, rotate it, retire it | [Keys: the life of a key](csharp/keys.md#the-life-of-a-key) | [`KeyLifecycle.cs`](../bindings/csharp/examples/KeyLifecycle.cs) |
| Read and change attributes; find objects with *Locate* | [Keys: attributes](csharp/keys.md#attributes) | [`KeyLifecycle.cs`](../bindings/csharp/examples/KeyLifecycle.cs) |
| Store a key you have; take one out, wrapped or in the clear | [Keys: getting keys in and out](csharp/keys.md#importing-and-exporting-keys) | [`WrapExport.cs`](../bindings/csharp/examples/WrapExport.cs) |
| Take a password of the program's settings from the KMS | [Keys: a secret for the program's settings](csharp/keys.md#a-secret-for-the-programs-settings) | [`ConfigSecretExample.cs`](../bindings/csharp/examples/ConfigSecretExample.cs) |
| Have the server issue a certificate | [Keys: certificates](csharp/keys.md#certificates) | [`Certificate.cs`](../bindings/csharp/examples/Certificate.cs) |
| Encrypt and decrypt with a key that stays on the server | [Cryptography](csharp/cryptography.md#encrypt-and-decrypt) | [`Encrypt.cs`](../bindings/csharp/examples/Encrypt.cs) |
| Sign and verify; MAC; hash; random bytes | [Cryptography](csharp/cryptography.md#sign-and-verify) | [`Sign.cs`](../bindings/csharp/examples/Sign.cs) |
| Find out why something fails | [Diagnostics](csharp/diagnostics.md), [the library's logs](csharp/diagnostics.md#the-librarys-logs), [Troubleshooting](csharp/troubleshooting.md) | [`Diagnostics.cs`](../bindings/csharp/examples/Diagnostics.cs) |

### Operations

A page for each operation of KMIP, with a basic and an advanced example, its
fields and what can go wrong: the ones [the client sends](csharp/operations.md),
and the ones [the server sends](csharp/operations.md#sent-by-the-server).

### Advanced

What a program needs when it grows, or when its server is particular. None of it
is needed to start.

| To | Read | Program |
|---|---|---|
| Send several requests in one message; let the server answer later | [Batches and asynchronous operations](csharp/batches.md) | [`BatchExample.cs`](../bindings/csharp/examples/BatchExample.cs) |
| Change the key under encrypted data without the plaintext reaching the program | [Keeping an output on the server](csharp/batches.md#keeping-an-output-on-the-server-ephemeral) | [`ReencryptExample.cs`](../bindings/csharp/examples/ReencryptExample.cs) |
| Encrypt data, fields of a database or files here, with a key of their own that a KMS key protects; rotate the KMS key without encrypting the data again | [Envelope encryption](csharp/envelope.md) | [`EnvelopeExample.cs`](../bindings/csharp/examples/EnvelopeExample.cs) |
| Mark a column of a database with Entity Framework Core, so that it is sealed on write and opened on read (from 1.2.0 on); find a row by its exact value (from 1.3.0 on) | [Encrypted columns](csharp/field-encryption.md) | [`FieldEncryption`](../bindings/csharp-aspnetcore/examples/FieldEncryption/Program.cs) |
| Offer a post-quantum key exchange (`X25519MLKEM768`) and see which one TLS agreed on | [Key exchange groups](csharp/connecting.md#key-exchange-groups-and-post-quantum-tls) | [`Connect.cs`](../bindings/csharp/examples/Connect.cs) |
| See calls, latency, failures and the pool's connections in Prometheus, Grafana or any OpenTelemetry backend | [Metrics and traces](csharp/telemetry.md) | [`TelemetryExample.cs`](../bindings/csharp/examples/TelemetryExample.cs) |
| Sign with ML-DSA; share a secret with ML-KEM (post-quantum keys, KMIP 3.0) | [Post-quantum keys](csharp/post-quantum.md) | [`PostQuantumExample.cs`](../bindings/csharp/examples/PostQuantumExample.cs) |
| Sign JSON Web Tokens with a key of the KMS, and publish its JWK Set (from 1.3.0 on) | [Signing JSON Web Tokens](csharp/jwt.md) | [`JwtExample.cs`](../bindings/csharp/examples/JwtExample.cs) |
| Give `CertificateRequest`, or what takes an `RSA` or an `ECDsa`, a private key that stays in the KMS (from 1.3.0 on) | [A key of the KMS as a private key](csharp/platform-keys.md) | [`SigningKeyExample.cs`](../bindings/csharp/examples/SigningKeyExample.cs) |
| Serve TLS with a private key that stays in the KMS, on Windows, macOS and Linux | [TLS with Bouncy Castle](csharp/platform-keys.md#tls-with-bouncy-castle) | [`TlsKeyExample.cs`](../bindings/csharp/examples/TlsKeyExample.cs) |
| Take a key of the KMS to AWS, Azure or Google, wrapped for their import (from 1.3.0 on) | [Taking a key to a cloud](csharp/byok.md) | [`ByokExample.cs`](../bindings/csharp/examples/ByokExample.cs) |
| Name the key of a tape, and find it by what the tape says, as the *Tape Library Client* profile asks (from 1.6.0 on) | [The keys of tapes](csharp/tape.md) | [`TapeExample.cs`](../bindings/csharp/examples/TapeExample.cs) |
| Move the keys of a server to another (from 1.3.0 on) | [Moving keys to another server](csharp/transfer.md) | [`TransferExample.cs`](../bindings/csharp/examples/TransferExample.cs) |
| Know which certificates of the KMS end soon, and have them issued again (from 1.3.0 on) | [Certificates that expire, and their renewal](csharp/agility.md#certificates-that-expire-and-their-renewal) | [`CertificateExpiryExample.cs`](../bindings/csharp-agility/examples/CertificateExpiryExample.cs) |
| Know which keys and certificates are in the KMS, without any policy, and write a CycloneDX CBOM of them (from 1.4.0 on) | [What is in the KMS, without policies](csharp/agility.md#what-is-in-the-kms-without-policies) | [`KmsCbomExample.cs`](../bindings/csharp-agility/examples/KmsCbomExample.cs) |
| Check every request before it leaves: refuse what a rule does not allow, add a field every request must have | [Checking requests before they leave](csharp/request-hook.md) | [`RequestHookExample.cs`](../bindings/csharp/examples/RequestHookExample.cs) |
| Change algorithms without changing the program: a policy file says how each key is made and what is refused (the package `KmipKit.Agility`) | [Crypto-agility in C#](csharp/agility.md), [the format of a policy](agility/policy-format.md) | [`PolicyExample.cs`](../bindings/csharp-agility/examples/PolicyExample.cs) |
| Use it in ASP.NET Core: `AddKmipKit`, a pool to inject, the envelope, a health check, and the Data Protection key ring sealed with a KMS key (the package `KmipKit.AspNetCore`) | [ASP.NET Core](csharp/aspnetcore.md) | [`Program.cs`](../bindings/csharp-aspnetcore/examples/Program.cs) |
| Ask for a key by its name, rotate it and list the keys that are no longer as the policy says | [Keys by name, rotation and the inventory](csharp/agility.md#keys-by-name-rotation-and-the-inventory) | [`PolicyRotateExample.cs`](../bindings/csharp-agility/examples/PolicyRotateExample.cs) |
| Replace a key by one of another algorithm or length, encrypt its data again, and sign with two algorithms | [Migration, re-encryption and two signatures](csharp/agility.md#migration-re-encryption-and-two-signatures) | [`PolicyMigrateExample.cs`](../bindings/csharp-agility/examples/PolicyMigrateExample.cs) |
| Use the server from several threads | [Threads, pools and tasks](csharp/concurrency.md) | [`PoolExample.cs`](../bindings/csharp/examples/PoolExample.cs) |
| Send requests without blocking a thread: `Task<T>` and `async`/`await` | [Threads, pools and tasks](csharp/concurrency.md#without-blocking-the-asynchronous-pool) | [`AsyncPoolExample.cs`](../bindings/csharp/examples/AsyncPoolExample.cs) |
| Measure what a server needs beyond the standard, and write its profile: `Probe.Run` and `Probe.Command` | [The probe](csharp/probe.md) | [`ProbeExample.cs`](../bindings/csharp/examples/ProbeExample.cs) |
| Receive what a server sends: *Put*, *Notify*, *Query*; stop listening | [Answering the server](csharp/server-requests.md), [stopping](csharp/server-requests.md#stopping) | [`ListenerExample.cs`](../bindings/csharp/examples/ListenerExample.cs) |
| Talk to a server that reads only some forms: its profile, the settings of a connection, a call or a batch | [Connecting: a server's profile](csharp/connecting.md#a-servers-profile), [every setting](csharp/settings.md#server-compatibility), [profiles.md](profiles.md) | [`Profiles.cs`](../bindings/csharp/examples/Profiles.cs) |
| Ask a server which profile it needs; load a profile from a file | [Detecting a server's profile](csharp/connecting.md#detecting-a-servers-profile), [loading one](csharp/connecting.md#loading-a-profile-from-a-file) | [`Profiles.cs`](../bindings/csharp/examples/Profiles.cs) |
| Use what a product adds to KMIP | [Vendor extensions](csharp/vendors.md) | [`Certificate.cs`](../bindings/csharp/examples/Certificate.cs) |

## Reference

| What | Where |
|---|---|
| Every setting, how C# spells it, its default | [csharp/settings.md](csharp/settings.md); when to change each: [configuration.md](configuration.md) |
| What happens when a connection is lost; what is sent again; pools | [connections.md](connections.md) |
| Every operation and its method | [csharp/operations.md](csharp/operations.md) |
| Every shortcut, with its Rust name | [csharp/shortcuts.md](csharp/shortcuts.md); what each fills: [shortcuts.md](shortcuts.md) |
| Every exception, its cause and what to do | [csharp/errors.md](csharp/errors.md), [diagnostics.md](diagnostics.md#error-kinds) |
| Closing, threads, callbacks, native memory, NativeAOT | [csharp/safety.md](csharp/safety.md) |
| Secrets in memory and in logs | [csharp/safety.md](csharp/safety.md#secrets), [secrets.md](secrets.md) |
| KMIP versions: how one is chosen, what differs | [versioning.md](versioning.md) |
| What is stable, what may change, supported .NET | [csharp/stability.md](csharp/stability.md) |
| How the binding is made, generated and tested | [csharp/internals.md](csharp/internals.md) |
| Every class, method and constant | XML documentation bundled in the NuGet package |

The NuGet package ships `KmipKit.xml` alongside `KmipKit.dll`
(`<GenerateDocumentationFile>true</GenerateDocumentationFile>`), so Visual
Studio, Rider and VS Code show the full API documentation inline: every
operation is a method of `Client` (`IOperations`) and `AsyncPool`
(`IAsyncOperations`), every shortcut is on `IShortcuts` and `IAsyncShortcuts`,
every request and response is a class in `KmipKit`, every tag, enumeration and
mask of the specification is a `uint` constant in `KmipKit.Spec`, and vendor
extensions live in `KmipKit.Vendors`.

## Switching to another library

A program that wants to be able to move to another library keeps this one behind
an interface of its own with the few things it does (`Encrypt`, `Decrypt`,
`NewKey`...); [adoption](evaluating/adoption.md#keeping-it-behind-an-interface-of-your-own)
shows how. Nothing in the library works against that: identifiers are text, and
keys and data come out as `byte[]`. What stays on the other side of the server
(the keys, their names and attributes) is KMIP's, not this library's: any other
KMIP client reads it.
