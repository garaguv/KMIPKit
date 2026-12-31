# Exceptions

Part of the [C# guide](../csharp.md). Every KMIP or transport failure thrown by
the library is a `KmipException` — always either `KmipServerException` or
`KmipLibraryException`.

## The server's or the library's

```csharp
try
{
    client.Get(new GetRequest().WithUniqueIdentifier(key));
}
catch (KmipServerException refused)
{
    // The server answered in KMIP and refused: ResultReason says why.
    Console.Error.WriteLine(refused.Message);
}
catch (KmipLibraryException failed)
{
    // No KMIP answer to act on: Kind says what failed.
    Console.Error.WriteLine(failed.Message);
}
```

- **`KmipServerException`** (`Origin == Origin.Server`): the server returned a
  valid KMIP answer that was not a success — refused/failed (`ErrorKind.Server`),
  deferred asynchronously (`ErrorKind.Pending`), or skipped in a batch
  (`ErrorKind.NotPerformed`). `Message` starts with `KMIP server: `.
- **`KmipLibraryException`** (`Origin == Origin.Library`): there is no valid
  KMIP answer to act on — configuration, connection, TLS, timeout, invalid
  request/response, pool timeout, HTTP error, listener closed, invalid argument,
  or internal error. `Message` starts with `KMIPKit: `.

`catch (KmipException error)` catches both, and `error.Origin` exposes
`Origin.Server` or `Origin.Library` directly
([where an error comes from](../diagnostics.md#where-an-error-comes-from)).

## Three questions, three properties

```csharp
try
{
    client.Get(new GetRequest().WithUniqueIdentifier(key));
}
catch (KmipException error)
{
    Console.Error.WriteLine($"error: {error.Message}");     // what happened
    if (error.Hint is not null)                             // actionable advice
    {
        Console.Error.WriteLine($"hint: {error.Hint}");
    }
    switch (error.Kind)                                     // programmatic branching
    {
        case ErrorKind.Connection:
        case ErrorKind.Timeout:
            Console.Error.WriteLine("the server may be down: try later");
            break;
        case ErrorKind.Server:
            Console.Error.WriteLine("the server said no: inspect ResultReason");
            break;
        default:
            throw;
    }
}
```

`ErrorKind` is the stable contract: every member's numeric value
(`error.Kind.Number()`, matching C `kmip_status`) never changes
([error kinds](../diagnostics.md#error-kinds)).

| Property / method | Gives |
|---|---|
| `Kind` | The `ErrorKind` enum value. |
| `Origin` | `Origin.Server` or `Origin.Library`. |
| `Message` | Human-readable summary starting with `KMIP server: ` or `KMIPKit: `. |
| `Hint` | Actionable suggestion (with C# type/member names), or `null`. |
| `Detail` | Technical detail (OpenSSL/OS error or parse location), or `null`. Never contains secrets. |
| `ResultStatus`, `ResultReason`, `ResultMessage` | KMIP refusal fields for `ErrorKind.Server` (`0`, `0`, `null` otherwise). |
| `CorrelationValue` | `byte[]` copy of *Asynchronous Correlation Value* for `ErrorKind.Pending`; empty otherwise. |
| `NothingWasSent` | `true` when it is certain the request never reached the server. False once a call that sends several requests (`Retire`, `Rewrap`, a transfer, a task of [crypto-agility](agility.md)) has sent one, whatever stops it (from 1.6.0 on). |
| `ClosedHere` | `true` when the `Connection` of a listener ended because this program closed it, and was not lost ([stopping](server-requests.md#stopping)). From 1.5.0 on. |
| `IsConnectionFailure` | `true` for transport/connection failures. |
| `IsNotInVersion` | `true` when a feature is absent from the negotiated KMIP version. |
| `Values` | What the error knows as values, an `ErrorValues`, so that a program does not look for them in the text: `RequestedIdentifier` and `AnsweredIdentifier` (an answer about another object; they are whole, and the message has the first 128 characters of each), `UnreadableAttributes` (the tags of the attributes not read), `ServerVersions` (those the server offered when none is in common, as `"1.4"`), `Waited` (for a pool whose connections were all in use; in whole milliseconds, what is less than one is left out), `ItemName` with `KmipVersion`, or with `Product` and `ProductVersion` (what that version of KMIP or of a vendor's product lacks), `ProductVersions` (those a profile knows, when it is asked for another), `Tag`, `ParentTag`, `ExpectedTag`, `ExpectedType` and `FoundType` (the item of a message that is not as KMIP defines it, the structure it is in, and what was expected), `Missing` and `Unexpected` (whether that structure lacks the item, or has it and should not, or more times than KMIP allows), `TtlvProblem` (a `TtlvProblem`; a number without a name is one of a newer kmipkit_c), `TtlvOffset` and `TtlvValue` (what is wrong with the TTLV, at which byte, and the number it is about), `ItemPath` (where a JSON or XML document is wrong), `Problem` (what is wrong with a value, a document or a profile, without where), `Step` (what a call of several requests was doing when it stopped; `Interrupted`, `During`, `MayRepeat`, `Done` and `Left` say what it had done and what it left in the server, from 2.0.0 on), and `ProfileFile`, `ProfileLine`, `ProfileColumn` and `ProfileKey` (where a profile is wrong). `Setting` is the setting of TLS that cannot be used, by [a word that is the same in every language](../tls-recipes.md#which-setting-is-wrong) (from 1.5.0 on). What is not of the failure is null, empty or 0 (`TtlvOffset` is then -1). `null` if the failure has none of them. |
| `Problems` | All that is wrong in the file of a vendor that was refused ([your own vendor](vendors.md#defining-your-own-vendor)), one by one: its line, its column, its key and what it is; of a profile, the first thing only. From 1.6.0 on. A list of `LoadProblem`. |
| `Sent` | A `Sent`: how the request that the server refused was written: its operation, the encoding, the settings in use (those of the call, then of the connection, then of its profile) and the profile. It tells whether a setting may be why. `null` if the server did not refuse it, or if the library did not write it. From 1.6.0 on. |
| `UnreadAnswer` | `UnreadAnswer?` for `ErrorKind.InvalidResponse` when `KeepUnreadAnswer` was enabled; `null` otherwise. |
| `UnreadEncoding` | `Encoding?`: the encoding that answer arrived in, kept or not; `null` for any other failure. From 1.6.0 on. |
| `KmipException.From(Exception?)` | Unwraps a single-inner `AggregateException` to extract a `KmipException?`. |
| `ToString()` | `KmipServerException[Server]: ...` or `KmipLibraryException[Tls]: ...`, with the hint, `(hint: ...)`, and the stack trace. |

## The answer that could not be read

When an answer arrives whole but cannot be decoded as KMIP, the call throws
`KmipLibraryException` (`ErrorKind.InvalidResponse`). If `KeepUnreadAnswer` was
enabled on `ClientOptions`, `Call`, `Batch`, or `Settings`
([settings](settings.md#an-answer-that-cannot-be-read)), `error.UnreadAnswer`
holds the retained prefix:

```csharp
static void ShowUnread(Client client, QueryRequest request)
{
    try
    {
        client.Send(request, new Call().WithKeepUnreadAnswer(4096));
    }
    catch (KmipException error) when (error.UnreadAnswer is not null)
    {
        Console.Error.WriteLine(error.UnreadAnswer);          // sizes & encoding only
        Console.Error.WriteLine(error.UnreadAnswer.Text());   // diagnosing only
        error.UnreadAnswer.Erase();                           // zero internal byte buffers
    }
}
```

| `UnreadAnswer` | Gives |
|---|---|
| `Encoding` | The `Encoding` in which the answer arrived. |
| `Bytes()` | A fresh `byte[]` copy of the kept bytes. |
| `TotalLength` | Full byte length of the server response (`ulong`). |
| `Truncated` | `true` when `TotalLength` exceeds the kept prefix length. |
| `Text()` | JSON/XML as UTF-8 text (invalid sequences replaced) or TTLV in uppercase hex, with a truncation notice if truncated. |
| `Erase()` | Overwrites both internal byte buffers with zeros via `CryptographicOperations.ZeroMemory`. |
| `ToString()` | Safe summary: `UnreadAnswer{Encoding=Json, Kept=93, TotalLength=93}`. |
| `UnreadAnswer.Max` | Maximum retained bytes: 1 MiB (`1048576`). |

Never log `Bytes()` or `Text()` in production: an unreadable response can
contain keys or passwords. Call `Erase()` once done, bearing in mind that any
managed `string` returned by `Text()` remains on the GC heap until collected
([secrets](safety.md#secrets)).

## Was anything sent?

After a failed mutating call (*Create*, *Destroy*), check `NothingWasSent` to
know whether retrying could duplicate work:

```csharp
static Id CreateOnce(Client client, CreateRequest request, string name)
{
    try
    {
        return client.Create(request).UniqueIdentifier!;
    }
    catch (KmipException error)
    {
        if (error.NothingWasSent)
        {
            throw; // never left the client: safe to retry without checking
        }
        if (error.IsConnectionFailure)
        {
            // Connection dropped mid-flight: check whether the key was created.
            var found = client.Locate().WithName(name).Send().UniqueIdentifiers;
            if (found is { Count: > 0 })
            {
                return found[0];
            }
        }
        throw;
    }
}
```

## What the server said

For `KmipServerException` (`ErrorKind.Server`), branch on `ResultReason`
(`KmipKit.Spec.ResultReason`) rather than parsing `ResultMessage`:

```csharp
static byte[]? FindKey(Client client, string key)
{
    try
    {
        return client.KeyBytes(client.Get(key).Send().Object!);
    }
    catch (KmipServerException error) when (error.ResultReason == ResultReason.ItemNotFound)
    {
        return null;
    }
}
```

`Kmip.ValueName(Tag.ResultReason, error.ResultReason)` converts the numeric code
to its specification name.

## Every kind

| `ErrorKind` | Number | Meaning | Sent? |
|---|---|---|---|
| `Configuration` | 1 | Invalid local setting (unreadable file, bad PEM, refused cipher list, invalid host). | No, but for a key that does not sign, a signature that cannot be checked here, or an [envelope](envelope.md) or a [transfer](transfer.md) that fails after its first request. Of a key, an envelope, a cloud or a transfer, `NothingWasSent` is true only if it came before any request (from 2.0.0 on; false before). |
| `Connection` | 2 | Connection could not be opened or dropped mid-call. | Perhaps. |
| `Timeout` | 3 | Read/write, handshake, exchange, or `Listener.Accept()` timed out. | Perhaps (`NothingWasSent` clarifies). |
| `Tls` | 4 | TLS handshake failed (untrusted cert, hostname mismatch, no common TLS version/cipher). From `Listener.Accept()`: of one server that connected; the listener is still usable, accept again. | No. |
| `InvalidRequest` | 5 | Feature absent in negotiated KMIP version, message too large, XML control char, or unsupported vendor feature. | No. |
| `InvalidResponse` | 6 | Response is not valid KMIP, has malformed attributes, or names another object than requested ([settings](settings.md#server-compatibility)). | Yes. |
| `Server` | 7 | Server understood the request and refused or failed it. | Yes. |
| `Pending` | 8 | Server deferred execution asynchronously (`CorrelationValue`). Not a failure. | Yes. |
| `NotPerformed` | 9 | Batch item skipped after an earlier batch item failed. | Yes (not performed). |
| `PoolTimeout` | 10 | All pool connections remained busy past `ClientOptions.PoolWait`. | No. |
| `NoCommonVersion` | 11 | Server supports none of the client's allowed KMIP versions. | *Discover Versions* only. |
| `Http` | 12 | HTTPS returned non-200 status or invalid HTTP. | Perhaps. |
| `ListenerClosed` | 13 | `Listener.Accept()` or `Listener.Incoming()` ended because `Listener.Dispose()` was called. Not a failure. | No. |
| `Refused` | 14 | The request hook (`ClientOptions.RequestHook`) refused the request, or gave back one that changes what the program wrote; its reason is in the message ([checking requests](request-hook.md)). | No, but for a call that sends several requests (`Retire`, `Rewrap`, a transfer, a task of [crypto-agility](agility.md)) and is refused after the first: `NothingWasSent` says (from 1.6.0 on). |
| `Integrity` | 15 | Sealed data of [envelope encryption](envelope.md) does not open: it was changed, or the context or the KMS key is not the one it was sealed with, with one message for all, which does not say which; or it is not sealed data, and the message says what is wrong. From 1.1.0 on. | *Decrypt* of the data key, perhaps, which changes nothing. |
| `PlanChanged` | 16 | What a plan says is not so any more: the object of a [purge](../shortcuts.md#destroying-an-object-and-all-trace-of-it), the server or the connection is another, and the message says how. From 2.0.0 on. Make another plan. | Only requests that read. |
| `InvalidArgument` | 100 | Missing required field, NUL byte in C string, unknown profile/version, invalid profile YAML. | No. |
| `Internal` | 101 | Library panic caught at C boundary (a bug to report) or OS thread spawn failure. | Unknown (`NothingWasSent` clarifies). |
| `Cancelled` | 102 | The request was cancelled. No exception has it: a cancelled token ends the task with an `OperationCanceledException` ([cancelling](concurrency.md)), and `Timeout` is only for a time that ran out. From 1.4.0 on. | |

## Exceptions that are not `KmipException`

| Exception | When |
|---|---|
| `ObjectDisposedException` | Using a disposed `Client`, `Pool`, `AsyncPool`, `Batch`, `Listener`, `Incoming`, `Connection`, `Envelope`, `BlindIndex`, `KmipRsa` or `KmipECDsa` (except `Listener.Accept()` and `Listener.Incoming()`, which throw `KmipLibraryException` with `ErrorKind.ListenerClosed`). |
| `InvalidOperationException` | Re-entering or disposing an object from inside its own callback, also with `Transfer.Run`, which uses two clients; calling `AsyncPool.Dispose()` in a function an `AsyncPool` calls or in a `LogSink`; calling `Batch.Send()` on an `AsyncPool` batch or `SendAsync()` on a `Client` batch; ABI mismatch when loading `kmipkit_c`; calling `Kmip.LoadLibrary(path)` after already loaded. |
| `ArgumentNullException` | Passing `null` for a required argument. |
| `ArgumentOutOfRangeException` | `TimeSpan.Zero` for timeouts, negative `KeepUnreadAnswer`, port outside `1..65535`, negative pool size, a negative delay of a `Retry`, a negative number or time in the settings of an `Envelope`, or zero `KmipRefusal` reason. |
| `ArgumentException` | Passing a `Receipt` from another batch to `BatchResults.Get` or `Batch.Ephemeral`. |
| `NotSupportedException` | Using `AsyncPool` or `Probe` when `kmipkit_c` was compiled without the `async` or `probe` feature. `ImportParameters` of `KmipRsa` and of `KmipECDsa`, and `KmipECDsa.GenerateKey`. |
| `DllNotFoundException` | `kmipkit_c` could not be found or loaded ([troubleshooting](troubleshooting.md#dllnotfoundexception-the-library-is-not-found)). |

`KmipRefusal` is thrown by your own `Handler` callbacks to refuse a server
request ([answering the server](server-requests.md#what-a-handlers-function-does)).

## Hints, and the names in them

`error.Hint` provides actionable human-readable guidance. The C# binding
translates C ABI symbols in error messages, hints, and logs into C# names
(`ClientOptions.CaFile`, `Client.Locate`, `KmipException`) using the embedded
`c-names.txt` table generated by `cargo xtask csharp`. Hints are meant for
humans and may change wording between releases: print them, do not parse them.

## What is not an exception

- Failed signature or MAC verification (`ValidityIndicator == ValidityIndicator.Invalid`).
- *Locate* matching zero objects (`UniqueIdentifiers` is empty).
- Individual failing items in a batch (`Batch.Send()` succeeds; `BatchResults.Get(receipt)` throws).
- Exceptions thrown inside a trace callback: `System.Diagnostics.Trace` gets `a trace failed; the call goes on`, with the exception, and the request proceeds.

## In a log

`Message`, `Hint`, `Detail`, and `ToString()` never include keys, plaintexts,
passwords, or `UnreadAnswer` contents; they may include server *Result Message*
text, object identifiers, hostnames, and certificate file paths
([secrets](safety.md#secrets)).
