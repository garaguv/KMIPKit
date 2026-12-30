# C# (.NET) Quickstart

The `KmipKit` NuGet package wraps `kmipkit_c` using source-generated `[LibraryImport]` P/Invoke with **zero third-party NuGet dependencies** and full **NativeAOT** compatibility. It bundles the native library for Linux (`x64`, `arm64`), macOS (`arm64`, `x64`), and Windows (`x64`).

## Install

Requires **.NET 8 (LTS)+** (64-bit):

```bash
dotnet add package KmipKit
# Optional ASP.NET Core, Data Protection & EF Core integration:
dotnet add package KmipKit.AspNetCore
# Optional crypto-agility policies:
dotnet add package KmipKit.Agility
```

## First request

```csharp
using KmipKit;
using KmipKit.Spec;

var options = new ClientOptions("kms.example.com")
    .WithCaFile("ca.pem")
    .WithIdentityFiles("client.pem", "client.key");

using var client = Client.Connect(options);

Id key = client.CreateAesKey(256)
    .WithName("payments")
    .WithUsage(CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt)
    .Send()
    .UniqueIdentifier!;

client.Activate(key).Send(); // newly created keys start Pre-Active

var gcm = new CryptographicParameters()
    .WithBlockCipherMode(BlockCipherMode.Gcm)
    .WithIvLength(96)
    .WithTagLength(16)
    .WithRandomIv(true);

EncryptResponse encrypted = client.Encrypt(key, data).WithParameters(gcm).Send();
```

## Try it locally without a KMIP server

From a clone of the repository:

```bash
# Terminal 1
cargo run -p kmipkit-test-server -- /tmp/kmipkit-certs

# Terminal 2
cargo build -p kmipkit-ffi
export KMIPKIT_LIBRARY=$PWD/target/debug/libkmipkit_c.so
export KMIP_PORT=<tls-port>
export KMIP_CA=/tmp/kmipkit-certs/ca.pem
export KMIP_CERT=/tmp/kmipkit-certs/client.pem
export KMIP_KEY=/tmp/kmipkit-certs/client.key
dotnet run --project bindings/csharp/examples -- quickstart
```

**Next:** [C# Usage Guide & ASP.NET Core](guide.md) · [Runnable examples](../../../bindings/csharp/examples/README.md)
