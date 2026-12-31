# KmipKit.AspNetCore

KMIPKit in ASP.NET Core 10.0 and later: the section `KmipKit` of the
configuration, a `Pool` of connections ready to inject, the
[envelope](https://github.com/garaguv/KMIPKit/blob/main/docs/envelope.md),
[encrypted columns](https://github.com/garaguv/KMIPKit/blob/main/docs/csharp/field-encryption.md) with Entity Framework Core (from 1.2.0 on), a health check, the key ring of
Data Protection sealed with a KMS key, and
[secrets of the KMS](https://github.com/garaguv/KMIPKit/blob/main/docs/csharp/aspnetcore.md#secrets-from-the-kms) as settings (from 1.3.0 on). It is thin: everything goes through
the public API of the package `KmipKit` ([`bindings/csharp`](https://github.com/garaguv/KMIPKit/blob/main/bindings/csharp/README.md)),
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

The guide: [ASP.NET Core](https://github.com/garaguv/KMIPKit/blob/main/docs/csharp/aspnetcore.md). The example
applications: [`examples/Program.cs`](https://github.com/garaguv/KMIPKit/blob/main/bindings/csharp-aspnetcore/examples/Program.cs),
[`examples/FieldEncryption`](https://github.com/garaguv/KMIPKit/blob/main/bindings/csharp-aspnetcore/examples/FieldEncryption/Program.cs) (an encrypted column) and
[`examples/Tokens`](https://github.com/garaguv/KMIPKit/blob/main/bindings/csharp-aspnetcore/examples/Tokens/Program.cs) (signed tokens and their JWK Set). The changes:
[CHANGELOG.md](https://github.com/garaguv/KMIPKit/blob/main/bindings/csharp-aspnetcore/CHANGELOG.md). Licence: Apache-2.0.
