# KmipKit.AspNetCore

KMIPKit in ASP.NET Core 8.0 and later: the section `KmipKit` of the
configuration, a `Pool` of connections ready to inject, the
[envelope](../../docs/envelope.md),
[encrypted columns](../../docs/csharp/field-encryption.md) with Entity Framework Core (from 1.2.0 on), a health check, the key ring of
Data Protection sealed with a KMS key, and
[secrets of the KMS](../../docs/csharp/aspnetcore.md#secrets-from-the-kms) as settings (from 1.3.0 on). It is thin: everything goes through
the public API of the package `KmipKit` ([`bindings/csharp`](../csharp/README.md)),
and the rest is in the shared framework `Microsoft.AspNetCore.App`.

```csharp
builder.Services.AddKmipKit(builder.Configuration.GetSection("KmipKit"));
builder.Services.AddHealthChecks().AddKmip();
builder.Services.AddDataProtection().ProtectKeysWithKmip();
```

From a clone of the repository:

```sh
cargo build -p kmipkit-ffi
dotnet test bindings/csharp-aspnetcore/KmipKit.AspNetCore.sln
```

The guide: [ASP.NET Core](../../docs/csharp/aspnetcore.md). The example
application: [`examples/Program.cs`](examples/Program.cs). The changes:
[CHANGELOG.md](CHANGELOG.md). Licence: Apache-2.0.
