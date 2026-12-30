# C# Usage Guide & ASP.NET Core

## Connecting, pools & async

`Client` and `Pool` implement `IDisposable`; `AsyncPool` implements `IAsyncDisposable` and returns `Task<T>` with `CancellationToken` support:

```csharp
var options = new ClientOptions("kms.example.com")
    .WithCaFile("ca.pem")
    .WithIdentityFiles("client.pem", "client.key")
    .WithProfile(Profile.Find("Cosmian KMS", "5.30.0"))
    .WithTimeout(TimeSpan.FromSeconds(15));

await using var pool = AsyncPool.Create(options, 8);
var created = await pool.CreateAesKey(256).WithName("async-key").SendAsync(cancellationToken);
```

## Batches & errors

```csharp
var batch = client.Batch();
var created = batch.Add(client.CreateAesKey(256).WithName("temp").Request);
var got = batch.Add(client.Get(Id.Placeholder).Request);
var results = batch.Send();
Id id = results.Get(created).UniqueIdentifier!;
```

Errors throw `KmipException` (`KmipServerException` when the server refused). Inspect `ex.Status`, `ex.Origin`, and `ex.Hint`:

```csharp
try
{
    client.Get(Id.From("missing")).Send();
}
catch (KmipServerException ex)
{
    Console.Error.WriteLine($"KMS refused ({ex.Reason}): {ex.Message}");
}
catch (KmipException ex)
{
    Console.Error.WriteLine($"Error [{ex.Status}]: {ex.Message}");
    if (ex.Hint is not null) Console.Error.WriteLine($"Hint: {ex.Hint}");
}
```

## ASP.NET Core & Entity Framework Core

Install `KmipKit.AspNetCore` (.NET 8+, zero extra NuGet packages beyond the ASP.NET Core shared framework):

```json
{
  "KmipKit": {
    "Host": "kms.example.com",
    "Ca": "/etc/kmip/ca.pem",
    "Cert": "/etc/kmip/client.pem",
    "Key": "/etc/kmip/client.key",
    "Envelope": { "Key": "my-kms-key-id" }
  }
}
```

```csharp
builder.Services.AddKmipKit(builder.Configuration);
builder.Services.AddHealthChecks().AddKmip();
builder.Services.AddDataProtection().ProtectKeysWithKmip();
builder.Configuration.AddKmipSecrets(); // load kmip:secret-name settings from KMS
```

For **Entity Framework Core** encrypted columns, configure `.IsEncryptedWithKmip(...)` on your `DbContext` model properties using your registered `Envelope` and `Pool`.

## References

- **XML documentation**: `KmipKit.xml` is bundled inside the NuGet package for IntelliSense in Visual Studio, Rider, and VS Code.
- **NativeAOT**: Fully supported (`IsAotCompatible=true`).
- **Runnable examples**: [`bindings/csharp/examples/`](../../../bindings/csharp/examples/README.md)
