# Diagnostics

Part of the [C# guide](../csharp.md). How to inspect what KMIPKit sends and
receives, and how to diagnose failures: the tools of
[diagnostics.md](../diagnostics.md) as C# exposes them. Program:
[`Diagnostics.cs`](../../bindings/csharp/examples/Diagnostics.cs).

| To find out | In C# |
|---|---|
| Server refusal vs library failure | `catch (KmipServerException)` / `catch (KmipLibraryException)` ([exceptions](errors.md#the-servers-or-the-librarys)) |
| Error category | `error.Kind` ([exceptions](errors.md#every-kind)) |
| Actionable fix advice | `error.Hint` ([below](#hints)) |
| OpenSSL / OS / parse location | `error.Detail` ([exceptions](errors.md#three-questions-three-properties)) |
| Check or print a request without sending | `client.ValidateRequest(request)`, `client.PreviewRequest(request)` ([below](#checking-and-previewing-a-request)) |
| Observe every request, response, retry, and error | `ClientOptions.WithTrace(...)`, `client.SetTrace(...)` ([below](#tracing-every-exchange)) |
| Library-wide diagnostic logs | `KMIPKIT_LOG=debug` or `Kmip.EnableLogging(...)` ([below](#the-librarys-logs)) |
| Raw wire bytes of a decoded response | `response.RawTtlv` / `RawJson` / `RawXml` ([below](#the-raw-message)) |
| Raw bytes of an unreadable server answer | `WithKeepUnreadAnswer(bytes)` and `error.UnreadAnswer` ([below](#an-answer-that-cannot-be-read)) |

Common first-run failures are listed in [troubleshooting](troubleshooting.md).

## Hints

```csharp
try
{
    client.Get(new GetRequest().WithUniqueIdentifier("there is no such object"));
}
catch (KmipException error)
{
    Console.Error.WriteLine($"error: {error.Message}");
    if (error.Hint is not null)
    {
        Console.Error.WriteLine($"hint: {error.Hint}");
    }
}
```

```text
error: KMIP server: Get refused (Item Not Found): "no object there is no such object"
hint: no object has that identifier for this client: `Client.Locate` finds objects by name or other attributes.
```

Hints are translated from C ABI identifiers to C# identifiers via the embedded
`c-names.txt` resource (`ClientOptions.CaFile`, `Client.Locate`). Print them
for operators; do not match on their text programmatically
([exceptions](errors.md#hints-and-the-names-in-them)).

## Checking and previewing a request

```csharp
var create = new CreateRequest()
    .WithObjectType(ObjectType.SymmetricKey)
    .WithAttributes(new Attributes()
        .AddEnumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.Aes)
        .AddInteger(Tag.CryptographicLength, 256)
        .AddName("backups"));

client.ValidateRequest(create);                      // checks version, vendors, limits
Console.WriteLine(client.PreviewRequest(create));    // redacted message tree
client.Create(create);
```

```text
RequestMessage
  RequestHeader
    ProtocolVersion
      ProtocolVersionMajor: 2
      ProtocolVersionMinor: 1
    BatchCount: 1
  BatchItem
    Operation: Create
    RequestPayload
      ObjectType: SymmetricKey
      Attributes
        CryptographicAlgorithm: AES
        CryptographicLength: 256
        Name
          NameValue: backups
          NameType: UninterpretedTextString
```

Neither method touches the network, though both require a connected `Client` or
`AsyncPool` because validity depends on the negotiated KMIP version and active
vendors/settings. A `Pool` has both too (from 1.4.0 on), and opens no connection:
before the first one, the request is checked for the newest version the options
allow. Both accept an optional `Call`. Shortcuts expose the same via
`.Validate()` and `.Preview()` ([shortcuts](shortcuts.md#checking-and-previewing)).

## Tracing every exchange

Attach a trace callback on `ClientOptions` (or change it later via
`client.SetTrace(callback)` / `client.SetTrace(null)`):

```csharp
static Client Traced(ClientOptions options) =>
    Client.Connect(options.WithTrace(ev => Console.Error.WriteLine(ev.Text)));
```

Each callback receives an immutable `Event` record:

| `ev.Kind` (`EventKind`) | When | Useful `Event` properties |
|---|---|---|
| `EventKind.Request` | Before a request message is written. | `Text`, `Message` (redacted message tree). |
| `EventKind.Response` | After a response message is decoded. | `Text`, `Message`, `ElapsedUs` (microseconds). |
| `EventKind.Reconnecting` | When reopening a dropped connection. | `Text`, `Host`, `Port`. |
| `EventKind.Retrying` | Before retrying a request or initial connect. | `Text`, `Attempt`, `Attempts`, `Error`. |
| `EventKind.Failed` | When an exchange fails. | `Text`, `Error`, `Hint`. |
| `EventKind.Call` | When a call ends, once, retries included ([metrics and traces](telemetry.md)). From 1.2.0 on. | `Operation`, `DurationUs`, `ErrorKind`, `ResultReason`; `NothingWasSent` (from 1.6.0 on), of a call that was cancelled, whether it is certain that nothing of it was sent. |
| `EventKind.PoolWaited` | When a call had to wait for a connection of a full pool. From 1.2.0 on. | `DurationUs`. |

Later versions add kinds: a `switch` over `ev.Kind` needs a `default` that
ignores what it does not know.

- **Zero logging dependencies.** Forward `ev.Text` to `ILogger`, `Serilog`,
  `NLog`, `Trace`, or `Console.Error` as you prefer.
- **Thread and re-entry rules.** On `Client` and `Pool`, the trace runs on the
  caller's thread; on `AsyncPool`, it runs on the native worker thread and must
  be fast and non-blocking. Never re-enter or dispose the traced client/pool
  from inside the callback ([safety](safety.md#functions-the-library-calls)); the
  trace of an `AsyncPool` may change the pool, not wait for it or close it.
  An exception thrown by a trace callback is written to `System.Diagnostics.Trace`
  (`a trace failed; the call goes on`), and the request proceeds.
- **Changing it.** `SetTrace` of a `Client` changes it from its next request.
  That of an `AsyncPool` does it for the requests sent from then on; those sent
  before may still call the old function until they are answered.
- **Secrets redacted.** Byte strings and big integers are replaced with lengths,
  and passwords are hidden
  ([what a trace never shows](../diagnostics.md#what-a-trace-never-shows)).

## The library's logs

The native library can log connections, pools, profiles, listeners, calls, and
redacted wire messages. Logging is off by default (`LogLevel.Off`) with zero
overhead.

**Via environment variables** (honored directly by `kmipkit_c` when loaded, no
code changes needed):

```bash
KMIPKIT_LOG=debug dotnet run
KMIPKIT_LOG=debug KMIPKIT_LOG_FILE=kmipkit.log dotnet run
```

From 1.6.0 on, a program with more rights than who started it (setuid, setgid, or a file with
capabilities) reads neither variable.

**From C# code**, call `Kmip.EnableLogging` with a `LogLevel` and an optional
`LogSink` delegate `(LogLevel level, string target, string message)` (if omitted,
lines are written to `System.Diagnostics.Trace.WriteLine`):

```csharp
Kmip.EnableLogging(LogLevel.Debug, (level, target, message) =>
    Console.Error.WriteLine($"[{level}] {target}: {message}"));
// ... KMIP operations ...
Console.WriteLine($"active level: {Kmip.LoggingLevel}");
Kmip.DisableLogging();
```

| `KMIPKIT_LOG` | `LogLevel` | What it logs |
|---|---|---|
| `off` | `LogLevel.Off` | Nothing (default). |
| `error` | `LogLevel.Error` | Failed calls with origin, kind, message, and hint. |
| `warn` | `LogLevel.Warn` | Retries, reconnections, tolerated deviations. |
| `info` | `LogLevel.Info` | Connections opened/closed, pools, profiles, listeners. |
| `debug` | `LogLevel.Debug` | Summary of each request/response, active settings, technical details. |
| `trace` | `LogLevel.Trace` | Redacted message trees and low-level transport/TLS steps. |

- Native target names (`kmipkit::client`, `kmipkit::transport`, `kmipkit::pool`,
  `kmipkit::profiles`, `kmipkit::listener`, `kmipkit::ffi`) are mapped to
  `KmipKit.client`, `KmipKit.transport`, etc.
- Error-level hints in log lines are translated to C# names automatically.
- `AppDomain.CurrentDomain.ProcessExit` automatically disables the managed log
  sink during shutdown so no native callback fires into a torn-down runtime.
- Log lines never contain keys, passwords, plaintexts, or ciphertexts, though
  they do contain hostnames, object names, and identifiers.
- `AsyncPool.Dispose()` throws `InvalidOperationException` in a sink: the line
  may be on the thread of the pool, for which it waits.

## The raw message

```csharp
GetResponse got = client.Get(key).Send();
byte[] raw = got.RawTtlv!; // or RawJson / RawXml depending on connection encoding
Console.WriteLine($"{raw.Length} bytes of TTLV");
```

Every `Response` and `BatchResults` retains a copy of the wire bytes in the
connection's encoding (`null` in the other two). **Raw bytes contain everything
the server sent, including raw key material** — never log them
([secrets](safety.md#secrets)). You can decode them with
`Item.Decode(Encoding.Ttlv, raw)` and call `.Describe()` for a redacted view.

## An answer that cannot be read

An answer that cannot be decoded as KMIP produces no `Response` and no response
trace event. Enable `WithKeepUnreadAnswer(bytes)` on `ClientOptions`, `Call`, or
`Batch` while diagnosing a server:

```csharp
try
{
    client.Send(
        new QueryRequest().WithQueryFunctions([QueryFunction.QueryOperations]),
        new Call().WithKeepUnreadAnswer(4096));
}
catch (KmipException error) when (error.UnreadAnswer is not null)
{
    Console.Error.WriteLine(error.UnreadAnswer);
    Console.Error.WriteLine(error.UnreadAnswer.Text());
    error.UnreadAnswer.Erase();
}
```

The answer can hold keys and passwords: keep it only while diagnosing, and do
not write `Bytes()` or `Text()` to a log. See
[exceptions](errors.md#the-answer-that-could-not-be-read) and
[settings](settings.md#an-answer-that-cannot-be-read).

## Without a server

Useful helpers that require no connection (only `kmipkit_c` loaded):

```csharp
Console.WriteLine(Kmip.LibraryVersion);                         // e.g. "1.6.1"
Console.WriteLine(Kmip.LibraryPath);                            // from 1.3.0 on: the file it was loaded from
Console.WriteLine(Kmip.AbiVersion);                             // 2
Console.WriteLine(Kmip.OpenSslVersion);                         // from 1.1.0 on: e.g. "OpenSSL 3.5.5 27 Jan 2026"
Console.WriteLine(Kmip.HasAsync);                               // True / False
Console.WriteLine(Kmip.HasProbe);                               // True / False
Console.WriteLine(Kmip.TagName(Tag.CryptographicLength));       // "Cryptographic Length"
Console.WriteLine(Kmip.ValueName(Tag.State, State.PreActive));  // "Pre-Active"
Console.WriteLine(Kmip.TagInVersion(Tag.ObjectClass, KmipVersion.V2_1)); // False
```

## Whether the FIPS module is in use

From 1.5.0 on, `Kmip.FipsState()` asks the OpenSSL that the library runs with: for the log
of a program when it starts, or to refuse to start without the module.

```csharp
FipsState state = Kmip.FipsState();
Console.WriteLine($"FIPS module in use: {state.InUse}, {state.OpenSslVersion}");
if (state.ProviderLoaded)
{
    Console.WriteLine($"{state.ProviderName} {state.ProviderVersion}"); // OpenSSL FIPS Provider 3.5.9
}
```

It does not say that the program complies with FIPS 140. What each field means,
and which OpenSSL it is about, is in
[FIPS 140](../fips.md#asking-the-library).
