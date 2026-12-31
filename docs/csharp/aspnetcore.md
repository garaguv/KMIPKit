# ASP.NET Core

From 1.1.0 on, the package `KmipKit.AspNetCore`
([`bindings/csharp-aspnetcore`](../../bindings/csharp-aspnetcore/README.md))
sets KmipKit up in an ASP.NET Core application, or any program of the .NET
generic host:

- `services.AddKmipKit(configuration.GetSection("KmipKit"))`: the
  [`ClientOptions`](settings.md) of the section, with the same names as the
  [command line](../cli.md), checked when the host starts; a
  [`Pool`](concurrency.md) of connections, which connects at its first use
  and is disposed with the host; the [`Envelope`](envelope.md) of
  `KmipKit:Envelope:Key`;
- `AddHealthChecks().AddKmip()`: a health check of the server;
- `AddDataProtection().ProtectKeysWithKmip()`: the key ring of Data
  Protection sealed with a KMS key;
- `Configuration.AddKmipSecrets(...)`:
  [secrets of the KMS](#secrets-from-the-kms) as settings of the program
  (from 1.3.0 on).

Each service is added only when the program has not added its own before.
The package is thin: it uses the public API of `KmipKit`, and the rest is in
the shared framework `Microsoft.AspNetCore.App` (no other package). It
targets **.NET 8** (ASP.NET Core 8.0 and later).

## Install

```sh
dotnet add package KmipKit.AspNetCore --version 1.6.1
```

It brings `KmipKit`, which carries the C library ([install](install.md)).
From a clone of the repository, for what is not released yet, reference the
project `bindings/csharp-aspnetcore/src/KmipKit.AspNetCore/KmipKit.AspNetCore.csproj`
and build the C library (`cargo build -p kmipkit-ffi`, then
`KMIPKIT_LIBRARY=target/debug/libkmipkit_c.so`).

## The smallest application

```json
{
  "KmipKit": {
    "Host": "kms.example.com",
    "Ca": "/etc/kmip/ca.pem",
    "Cert": "/etc/kmip/client.pem",
    "Key": "/etc/kmip/client.key"
  }
}
```

```csharp
WebApplicationBuilder builder = WebApplication.CreateBuilder(args);
builder.Services.AddKmipKit(builder.Configuration.GetSection("KmipKit"));
builder.Services.AddHealthChecks().AddKmip();
WebApplication app = builder.Build();
app.MapHealthChecks("/health");
app.MapGet("/versions", (Pool pool) =>
{
    using Client client = pool.Acquire();
    return string.Join(", ", (client.DiscoverVersions(new DiscoverVersionsRequest()).ProtocolVersions ?? [])
        .Select(version => version.ProtocolVersionValue()));
});
app.Run();
```

A connection taken from the pool goes back with `Dispose()`. The example
application, [`examples/Program.cs`](../../bindings/csharp-aspnetcore/examples/Program.cs),
runs the health check and, with an envelope key, protects and unprotects a
word with Data Protection, its key ring in a folder. From the root of the
repository, against a server of yours:

```sh
cargo build -p kmipkit-ffi
KMIPKIT_LIBRARY=$PWD/target/debug/libkmipkit_c.so dotnet run --project bindings/csharp-aspnetcore/examples -- \
  --KmipKit:Host=localhost --KmipKit:Ca=ca.pem --KmipKit:Cert=client.pem --KmipKit:Key=client.key \
  --KmipKit:Envelope:Key=<id of an AES key>
```

The settings come from the environment too: `KmipKit__Host`.

## Every setting

| Setting | Default | What it is |
|---|---|---|
| `KmipKit:Host` | none: required | The server. |
| `KmipKit:Port` | 5696, also over HTTPS, which Eviden KMS (formerly Cosmian KMS) has on 9998 | Its port. |
| `KmipKit:Ca` | the system's | The CA certificates (PEM) the server is verified with. |
| `KmipKit:Cert`, `KmipKit:Key` | none | The client certificate and its key (PEM), together. |
| `KmipKit:KeyPassphrase` | none | The passphrase of the key, when it is encrypted. From 1.5.0 on. |
| `KmipKit:Pkcs12`, `KmipKit:Pkcs12Password` | none | The client certificate and its key in one PKCS#12 archive, instead of `Cert` and `Key`, and its password. From 1.5.0 on. |
| `KmipKit:ServerName` | the host | The name the server's certificate is checked against. |
| `KmipKit:MinimumTlsVersion`, `KmipKit:MaximumTlsVersion` | 1.2; the newest there is | `1.2` or `1.3`: the oldest TLS accepted and the newest offered. From 1.5.0 on. |
| `KmipKit:CipherList`, `KmipKit:CipherSuites` | OpenSSL's | The cipher suites of TLS 1.2 and those of TLS 1.3, separated by colons ([lists of a policy](../tls-recipes.md)). From 1.5.0 on. |
| `KmipKit:Groups` | OpenSSL's | The key exchange groups, the first preferred. From 1.5.0 on. |
| `KmipKit:SignatureAlgorithms` | OpenSSL's | The signature algorithms of the handshake. From 1.5.0 on. |
| `KmipKit:CrlFile` | nothing is checked | The [revocation lists](../tls-recipes.md#revoked-certificates) (PEM) that the server's certificate and its chain are looked for in. Read again for each connection. From 1.5.0 on. |
| `KmipKit:RequireSubjectAltName` | `false` | Look for the name of the server only in the *Subject Alternative Name* of its certificate, and not in its *Common Name* ([where](../tls-recipes.md#the-name-of-the-server)). From 1.6.0 on. |
| `KmipKit:DisableTlsSessionReuse` | `false` | Make a whole TLS handshake for every connection, instead of offering the [TLS session](../tls-recipes.md#reusing-sessions) of an earlier one. From 1.6.0 on. |
| `KmipKit:KmipVersion` | negotiated | `2.0`, `2.1` or `3.0`. |
| `KmipKit:Profile` | standard KMIP | The server's [profile](../profiles.md), product and version: `Cosmian KMS 5.30.0`. |
| `KmipKit:ProfileFile` | none | A [profile file](../profiles/format.md) to load first; `Profile` then names it. |
| `KmipKit:Transport` | `ttlv-tls` | `ttlv-tls`, `ttlv-https`, `json-https` or `xml-https`. |
| `KmipKit:HttpsPath` | `/kmip` | The path of the requests over HTTPS. From 1.5.0 on. |
| `KmipKit:Timeout` | the library's, 30 seconds | How long each read and each write may take, and the whole TLS handshake; connecting too, unless `KmipKit:ConnectTimeout` is set: `00:00:10`. It is not the limit of a whole request: that is `KmipKit:ExchangeTimeout`. |
| `KmipKit:ConnectTimeout` | `KmipKit:Timeout` | How long opening the TCP connection may take, for each address of the host. |
| `KmipKit:ExchangeTimeout` | the library's, 120 seconds | The longest that a request and its whole answer may take; and, from 1.6.0 on, going through the objects that the KMS gives for the name of a [secret](#secrets-from-the-kms). From 1.5.0 on. |
| `KmipKit:Connection` | `persistent` | `per-request`: a connection for each request, for a server that closes it after its answer. From 1.5.0 on. |
| `KmipKit:Username`, `KmipKit:Password` | none | A user name and password sent with every request, together. |
| `KmipKit:DeviceSerialNumber`, `KmipKit:DevicePassword`, `KmipKit:DeviceIdentifier`, `KmipKit:NetworkIdentifier`, `KmipKit:MachineIdentifier`, `KmipKit:MediaIdentifier` | none | A *Device* credential sent with every request, for a server that knows its clients by it. Any of its fields but the password sends it. From 1.5.0 on. |
| `KmipKit:PoolSize` | 4 | The most connections at once. |
| `KmipKit:PoolWait` | 30 seconds without any coming back | The longest a thread waits for a connection when all are in use; then the call fails with the kind `PoolTimeout`. From 1.5.0 on. |
| `KmipKit:Telemetry` | `false` | `true`: metrics and activities of every call and of the pool, named `kmipkit` ([metrics and traces](telemetry.md)): the trace of the options is `Telemetry.Record`, and the pool is observed as `kmipkit`. A `Client` delegate that sets its own trace replaces it. From 1.2.0 on. |
| `KmipKit:ConnectAtStart` | `false` | Connect when the host starts, and fail the start if that fails. |
| `KmipKit:Secrets:...` | none | The settings of the program that take their value [from the KMS](#secrets-from-the-kms), with `AddKmipSecrets`. From 1.3.0 on. |
| `KmipKit:Envelope:Key` | none | The KMS key of the `Envelope` and of Data Protection. |
| `KmipKit:Envelope:Accept` | none | Other KMS keys whose sealed data is opened too: the former keys (`Accept:0`, `Accept:1`). |
| `KmipKit:Envelope:Suite` | 1 | The [suite](../envelope.md#the-two-suites) of what is sealed: `2` is for programs that must use approved cryptography, and versions before 1.5.0 do not open it. |

Not to verify the server's certificate is only in code (`InsecureSkipVerification`), on purpose: a setting of a
test environment reaches production in a file or a variable, and then whoever answers gets your credentials and
your keys. For a server with a certificate of its own, name its authority in `KmipKit:Ca`.

The overload with a delegate gives them in code, and `Client` changes any
other setting of [`ClientOptions`](settings.md):

```csharp
builder.Services.AddKmipKit(builder.Configuration.GetSection("KmipKit"), settings =>
{
    settings.PoolSize = 8;
    settings.Client = options => options.Trace = e => logger.LogDebug("{Event}", e);
});
// Or only in code: services.AddKmipKit(settings => settings.Host = "kms.example.com");
```

A program that adds its own `ClientOptions`, `Pool` or `Envelope` before
`AddKmipKit` gets it instead. The certificates and the key are read at the first connection and kept; with
`KmipKit:CrlFile`, every file is read again for each connection. `KmipKitOptions.ToString()` never shows the
password.

A wrong setting of TLS fails the start, by its name: a file of `KmipKit:Ca` or `KmipKit:CrlFile` that cannot be read
or has something else, or a name in a list that OpenSSL does not have. One of the certificate or the key fails the
first connection, which is at the start with `KmipKit:ConnectAtStart`. From 1.5.0 on.

## Secrets from the KMS

From 1.3.0 on. `KmipKit:Secrets` lists the settings whose value is in the KMS, by
the name of the object or by its Unique Identifier:

```json
{
  "Database": { "User": "app" },
  "KmipKit": {
    "Host": "kms.example.com",
    "Ca": "/etc/kmip/ca.pem",
    "Cert": "/etc/kmip/client.pem",
    "Key": "/etc/kmip/client.key",
    "Secrets": {
      "Database:Password": "name=database-password",
      "Smtp:Password": "7f0c1c9e-3c55-4a0e-9d0a-6a1f0f2b8a11"
    }
  }
}
```

```csharp
builder.Configuration.AddKmipSecrets(builder.Configuration.GetSection("KmipKit"));
string? password = builder.Configuration["Database:Password"];
```

Call it after the other sources, and before what reads the settings: the secrets
are read there, and win over a setting of the same name. What an object may be,
how it becomes text and how to change one:
[secrets in a program's configuration](../config-secrets.md).

A secret that cannot be read is an exception, and the program does not start. With
`optional: true` it starts without the ones the KMS does not have, or without any
if it does not answer. To have some optional and others not, call it twice, with
two sections, each with its connection:

```csharp
builder.Configuration.AddKmipSecrets(builder.Configuration.GetSection("KmipKit"), optional: true);
```

**To read them again**, reload the configuration. Its reload token fires, and
`IOptionsMonitor<T>` and `IOptionsSnapshot<T>` have the new value; `IOptions<T>`
keeps the first. If one cannot be read, `Reload` throws and all stay as they
were. Nothing calls it by itself:

```csharp
WebApplication app = builder.Build();
app.MapPost("/reload", () => ((IConfigurationRoot)app.Configuration).Reload()).RequireAuthorization();
```

`GetDebugView()` shows `(hidden)` in place of these values. What the program reads
itself has them: the indexer, `AsEnumerable()`. What tells the two apart is the
stack of the call, which a program published with NativeAOT, or trimmed, may not
have: that was not tried. Do not print `GetDebugView()` in one. The settings of the connection
(`KmipKit:Password`, `KmipKit:KeyPassphrase`...) are of the sources that the program added, and
`GetDebugView()` shows them: hide them with its argument.

```csharp
string view = ((IConfigurationRoot)builder.Configuration).GetDebugView(context =>
    context.Path.StartsWith("KmipKit:", StringComparison.OrdinalIgnoreCase) ? "(hidden)" : context.Value ?? "");
```

## Health

`AddHealthChecks().AddKmip(name: "kmip", timeout: ..., failureStatus: ..., tags: ...)`
takes a connection of the pool and asks the server a *Query* with the credential of this client. Healthy means that
the KMS answered this client within the timeout (5 seconds by default):

| What the server answers | Status | What it says |
|---|---|---|
| The *Query* | Healthy | In its data: `version`, the KMIP version this client speaks; `openssl`, that of the library; `fips`, whether [its FIPS module is in use](../fips.md#asking-the-library) |
| *Permission Denied* or *Operation Not Supported* | Healthy: it took the client | The same, and `query`, which of the two |
| Another error | The failure status | Its description: the reason, without the words of the server |
| Nothing in time, or no connection | The failure status | The error, as its description |

Use it for readiness and not for liveness: restarting the application does not mend the KMS. Give it a tag
(`tags: ["ready"]`) and leave it out of the endpoint of liveness (`MapHealthChecks` with a `Predicate`).

It never shows the password or a key. A check still
waiting for the server when the next one comes is not doubled: the next one
waits for it.

## Envelope and Data Protection

With `KmipKit:Envelope:Key`, inject `Envelope` and use it with a client of
the pool ([envelope encryption](envelope.md)). Without it, asking for the
`Envelope` throws `KmipKit:Envelope:Key: not set`. With Entity Framework
Core, a column can be sealed on write and opened on read with it:
[encrypted columns](field-encryption.md) (from 1.2.0 on).

`AddDataProtection().ProtectKeysWithKmip()` seals each key of the key ring
with that envelope, whatever store keeps the ring
(`PersistKeysToFileSystem`, a database): the file holds an `encryptedKey`
element with the sealed key, never the key. The seal is bound to a context
of its own, so a value the envelope sealed for something else is not taken
as a key of the ring. Data Protection makes the decryptor with the services,
so it opens with the same pool and envelope. To change the KMS key, set the
new one in `Envelope:Key` and the former in `Envelope:Accept`: the keys
sealed before still open, and new keys are sealed with the new one.

```csharp
builder.Services.AddDataProtection()
    .PersistKeysToFileSystem(new DirectoryInfo("/var/lib/app/keys"))
    .ProtectKeysWithKmip();
```

## Agility

`KmipKit.AspNetCore` does not depend on `KmipKit.Agility`, so that a program
without policies does not carry its library. With it, give the guard's hook
in the delegate:

```csharp
using Policy policy = Policy.FromFile("payments.yaml"); // the guard has a copy
Guard guard = new(policy, Mode.Enforce);
builder.Services.AddSingleton(guard);
builder.Services.AddKmipKit(builder.Configuration.GetSection("KmipKit"),
    settings => settings.Client = options => options.RequestHook = guard.Hook);
```

([Crypto-agility in C#](agility.md).)

## Tokens signed by the KMS

An application that signs its own [tokens](../jwt.md) reads its keys once and has
an address for the JWK Set. The package does not bring them, since which keys
and which tokens is the application's matter:

```csharp
builder.Services.AddSingleton(services =>
{
    string[] published = builder.Configuration.GetSection("Tokens:PublicKeys").Get<string[]>()!;
    using Client client = services.GetRequiredService<Pool>().Acquire();
    return published.Select(id => JwsKey.Read(client, id)).ToArray();
});
WebApplication app = builder.Build();
app.MapGet("/.well-known/jwks.json", (JwsKey[] keys, HttpResponse response) =>
{
    // Less than the time a new key is published before it signs.
    response.Headers.CacheControl = "public, max-age=600";
    return Results.Text(JwsKey.JwkSet(keys), "application/jwk-set+json");
});
```

If the application asks for a user everywhere, add `.AllowAnonymous()` to that
address. The whole of it, with the signer of Microsoft.IdentityModel, is
[`examples/Tokens`](../../bindings/csharp-aspnetcore/examples/Tokens/Program.cs). The
change of a key is a change of two settings,
[one step at a time](../jwt.md#changing-the-key).

## Tests of your application

Add your own `Pool` or `ClientOptions` before `AddKmipKit` to replace them,
or leave `ConnectAtStart` off: nothing connects until a connection is taken,
though the settings are still checked at the start. The package's own tests
build hosts against the repository's test server, and restart one with the
key ring on disk
([`bindings/csharp-aspnetcore/tests`](../../bindings/csharp-aspnetcore/tests/KmipKit.AspNetCore.Tests/AspNetCoreTest.cs)).

## What can go wrong

| What you see | Why |
|---|---|
| The host does not start: `KmipKit:Host: not set` (or another setting) | That setting is missing or wrong: the message names it and says why. |
| `KmipKit:ConnectAtStart: cannot connect to ...` | The server cannot be reached, or the TLS settings are wrong, and you asked to know at the start. |
| `KmipKit:Secrets:Database:Password: name=...: the KMS has no such object, or shows none to this client` | No object has that name, it was destroyed, or the certificate of `KmipKit:Cert` may not see it. |
| `KmipKit:Secrets: ... could not connect to ...` | The KMS does not answer, and the secrets are not `optional`. |
| `KmipKit:Envelope:Key: not set` | The envelope, or Data Protection with `ProtectKeysWithKmip`, without a key. |
| Data Protection cannot read a key after a change of the KMS key | The former key is not in `KmipKit:Envelope:Accept`. |
| Unhealthy: `the server refused who the client is` | The server does not take the certificate, the user name, the password or the device of the settings. |
| Unhealthy: a timeout | The server is slow or does not answer; the pool may also be busy (`PoolSize`). |
| `DllNotFoundException` | No C library: a package before 1.1.0, or `KMIPKIT_LIBRARY` pointing nowhere ([install](install.md)). |
