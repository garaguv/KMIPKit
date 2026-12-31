# Batches and asynchronous operations

Part of the [C# guide](../csharp.md). Two KMIP concepts whose names differ from
common .NET terminology: a *batch* is multiple KMIP requests sent in a single
message, and an *asynchronous operation* is a request the server chooses to
execute later (polled via *Poll*). Neither is about .NET threads or `Task<T>`;
those are covered in [threads, pools and tasks](concurrency.md).

## Several requests in one message

Program: [`BatchExample.cs`](../../bindings/csharp/examples/BatchExample.cs).

```csharp
using var batch = client.Batch();
// Build requests (or grab .Request from a shortcut) and add them to the batch.
Receipt<CreateResponse> created = batch.Add(
    client.CreateAesKey(256, KeyPurpose.Encrypt).WithName("batch-demo").Request);
// Id.Placeholder() refers to the object produced by the preceding batch item.
Receipt<GetResponse> fetched = batch.Add(
    client.Get(Id.Placeholder()).Request);

BatchResults results = batch.Send();            // one message, one answer

// Each Receipt remembers its response type.
Id made = results.Get(created).UniqueIdentifier!;
byte[] bytes = client.KeyBytes(results.Get(fetched).Object!);
```

- **`client.Batch()`** creates an empty `Batch` (implementing `IDisposable`).
  It is sent once: after that `Add`, `Send` and its settings throw, and another batch
  has to be made. If the exception says that nothing was sent (`NothingWasSent`: a
  batch with no request, a request hook that refused, a server that cannot be reached),
  the batch stays as it was, and can be sent again. `ClearSettings()` (from 1.6.0 on)
  first takes back how it was to be sent; the requests stay.
- **`batch.Add(request)`** returns a `Receipt<TResponse>` typed by the
  operation's response. Pass a request directly (`new CreateRequest()...`) or
  `.Request` from a [shortcut](shortcuts.md#in-a-batch). A request that the
  connection's KMIP version does not have, or that cannot be written, is refused:
  `Add` throws, and the batch keeps the others.
- **`Id.Placeholder()`** (equivalent to
  `Id.Placeholder(UniqueIdentifier.IdPlaceholder)`) references the *ID
  Placeholder* maintained by the server across items in the same batch.
- **Data chaining.** `OperationData.OutputOf(Data.Encrypt)` references the
  output of an earlier operation in the batch (`KmipKit.Spec.Data` lists the
  others), and `OperationData.Index(n)` references the nth data item, counting from 0; a negative number counts back. The
  cryptographic shortcuts take one in place of the bytes, from 1.3.0 on:
  `batch.Add(client.Sign(key, OperationData.OutputOf(Data.Decrypt)).Request)`.
- **Single-threaded use.** Build and send a batch from one thread at a time.

### Keeping an output on the server (Ephemeral)

Program: [`ReencryptExample.cs`](../../bindings/csharp/examples/ReencryptExample.cs).

<!-- output: ReencryptExample -->
```text
the plaintext came back: no
encrypted again with the new key: 23 bytes
the new key opens it: the payroll of December
```

Each request of a batch answers with its output. A request can ask the server to
keep its *Data* instead (*Ephemeral*), and a later request names it with
`OperationData.OutputOf(...)`. So data moves to a new key, or to a new
algorithm, without the plaintext ever reaching the program:

```csharp
static EncryptResponse Reencrypt(Client client, Item gcm, Id oldKey, Id newKey, EncryptResponse stored)
{
    using var batch = client.Batch();
    Receipt<DecryptResponse> decrypted = batch.Add(new DecryptRequest
    {
        UniqueIdentifier = oldKey,
        CryptographicParameters = gcm,
        Data = stored.Data,
        IvCounterNonce = stored.IvCounterNonce,
        AuthenticatedEncryptionTag = stored.AuthenticatedEncryptionTag,
    });
    Receipt<EncryptResponse> encrypted = batch.Add(new EncryptRequest
    {
        UniqueIdentifier = newKey,
        CryptographicParameters = gcm,
        Data = OperationData.OutputOf(Data.Decrypt),
    });
    batch.Ephemeral(decrypted);              // its output stays on the server
    BatchResults results = batch.Send();
    results.Get(decrypted);                  // throws if it was refused
    return results.Get(encrypted);           // results.Get(decrypted).Data is null
}
```

The *Decrypt* takes back the IV and the tag that the first *Encrypt* returned
(AES-GCM has both), and the new ciphertext is kept with its
own: without them neither opens. `gcm` is the *Cryptographic
Parameters* of the three: the mode, its *IV Length* and *Tag Length*, which GCM needs, and *Random
IV*, for the server to make the IV.

- **`batch.Ephemeral(receipt)`** marks a request already added and returns the
  batch; a receipt of another batch, or of one already sent, is an
  `ArgumentException`. KMIP 2.0 and 2.1 write it as the Boolean true, KMIP 3.0
  as the *Ephemeral* enumeration *Data*; both mean "the Data output of the
  operation is not returned". The response of that request has a null `Data`.
- **Whether a server does it** is its own matter: one that ignores *Ephemeral*
  returns the plaintext anyway, one that does not keep outputs may refuse the
  *Encrypt*, and one may encrypt something else, as Eviden KMS (formerly Cosmian KMS) 5.30.0 does
  ([D27](../interop/cosmian-kms-5.31.0.md#d27-data-naming-an-earlier-output-is-encrypted-as-bytes)).
  Try it once against each server with a test key before relying on it. The
  [verification of a server](../interop.md) measures all three, in its table
  *Crypto-agility*.
- **Operations whose answer must have *Data*** (*RNG Retrieve*, *Encapsulate*)
  cannot be read without it: `results.Get` throws for them. Use it
  with those whose output another request takes.

### Each request has its own outcome

`batch.Send()` throws only if the message exchange itself failed or the overall
response could not be decoded. Individual operation refusals do not fail
`Send()`: instead, `results.Get(receipt)` throws that item's `KmipException`.

| `results.Get(receipt)` | Meaning |
|---|---|
| returns `TResponse` | The server performed the operation. |
| throws `KmipServerException` (`ErrorKind.Server`) | The server refused or failed this item. |
| throws `KmipServerException` (`ErrorKind.NotPerformed`) | The server skipped this item because an earlier item failed. |
| throws `KmipLibraryException` (`ErrorKind.InvalidResponse`) | The item response was invalid or named a different object than requested ([decision 0029](../decisions/0029-a-response-names-the-object-of-its-request.md)). Disable via `batch.WithIdentifierCheck(IdentifierCheck.Off)`. |
| throws `KmipServerException` (`ErrorKind.Pending`) | The server deferred this item asynchronously ([below](#asynchronous-operations)). |

**`results.Payload(receipt)`** is the payload of an answer that could not be
read, as an item with every field the server sent, and of the answer to a
request of `AddOperation` ([a payload you write
yourself](requests.md#a-payload-you-write-yourself)). The error of a request the
server refused is thrown. For a response that was read it is an
`ArgumentException`, unless the batch was told `WithKeepPayloads(true)` before
it was sent, from 1.5.0 on: then every answer has its payload, and is kept
twice.

`results.Succeeded(receipt)` checks without throwing, and
`results.Error(receipt)`, from 1.5.0 on, gives the error, or null. Control what the server
does after an item fails with `WithOnError`:

```csharp
static string Outcomes(Client client, string key)
{
    using var batch = client.Batch()
        .WithOnError(BatchErrorContinuationOption.Continue);
    Receipt<DestroyResponse> destroyed = batch.Add(client.Destroy(key).Request);
    Receipt<GetResponse> fetched = batch.Add(client.Get(key).Request);
    BatchResults results = batch.Send();
    return $"{results.Succeeded(destroyed)} {results.Succeeded(fetched)}";
}
```

`BatchErrorContinuationOption.Stop` is the default; `Continue` runs remaining
items; `Undo` asks the server to roll back earlier items where supported.

### Caveats

- **Retries.** After a dropped connection, a batch is automatically retried only
  if every request in it is read-only, or is of an operation `WithAlso` names
  ([connections.md](../connections.md#what-is-sent-again-and-what-is-not)).
- **Credentials** configured on the client are sent with the batch.
- **Per-call `Call` options do not enter `batch.Add`.** `.WithCall(...)`,
  `.WithAsynchronous(...)`, and `.WithExtensionField(...)` on a shortcut are not
  part of `.Request`; configure batch-wide options on the `Batch` itself
  (`WithAsynchronous`, `WithMaskNames`, etc.). `WithValuesAsGiven()`, from 1.5.0
  on, sends the enumeration values of every request in it as given.
- **Vendor fields** are given to one request: `batch.Extensions(receipt, [item])`
  sends them after the fields of that request, and of no other. Called again, it
  adds. From 1.4.0 on ([vendors](vendors.md#sending)).
- **Raw bytes.** `results.RawTtlv`, `results.RawJson`, `results.RawXml`, and
  `results.Raw(encoding)` return copies of the wire message even when items
  failed.
- **JSON and Eviden KMS.** Eviden KMS 5.30.0 requires hexadecimal enumerations
  for batch placeholders in JSON, which `Profile.Find("Cosmian KMS", "5.30.0")`
  sets automatically.

A batch created from an [`AsyncPool`](concurrency.md#without-blocking-the-asynchronous-pool)
(`using var batch = pool.Batch();`) is sent with `await batch.SendAsync()`
(calling `Send()` on an async pool's batch or `SendAsync()` on a `Client`'s
batch throws `InvalidOperationException`).

### The settings of a batch

Because a batch is a single KMIP message, it supports the same wire and response
overrides as a `Call`: `WithTagNames`, `WithEnumerationNames`, `WithMaskNames`,
`WithExtensionNames`, `WithJsonNumbers`, `WithJsonDateTimes`,
`WithStructureTypes`, `WithXmlNamespace`, `WithTextReading`,
`WithUnreadableAttributes`, `WithKeepUnreadAnswer`, `WithIdentifierCheck`,
`WithExchangeTimeout`, `WithClientCorrelationValue`, `WithHeaderFields`, and
`WithSettings(Settings)`. Each overrides the
connection and profile settings for that batch:

```csharp
static BatchResults CreateTwoWithNumbers(Client client, CreateRequest first, CreateRequest second)
{
    using var batch = client.Batch().WithMaskNames(MaskNames.Number);
    Receipt<CreateResponse> one = batch.Add(first);
    Receipt<CreateResponse> two = batch.Add(second);
    BatchResults results = batch.Send();
    results.Get(one);                        // throws if it was refused
    results.Get(two);
    return results;
}
```

Over TTLV only `WithUnreadableAttributes`, `WithKeepUnreadAnswer`,
`WithIdentifierCheck`, `WithExchangeTimeout`, `WithClientCorrelationValue`, and
`WithHeaderFields` have an effect.

### Requests that do not depend on one another

A server performs the requests in the order they were added in. `Batch.WithAnyOrder`
lets it choose the order (the *Batch Order Option*, false), when none names
the object of another. KMIP 2.0 and 2.1 only: 3.0 has no such field, and
sending the batch is an `ErrorKind.InvalidRequest`, with nothing sent. From 1.4.0 on.

Each answer then has to say which request it is of (the *Unique Batch Item
ID*). If one of several does not, sending the batch is an `ErrorKind.InvalidResponse`, with
`IdentifierCheck.Off` too: the order of the answers says nothing here.

## Asynchronous operations

A KMIP server may accept a request and execute it later when the request sets an
*Asynchronous Indicator* via `Call.WithAsynchronous` (or `.WithAsynchronous(...)`
on a shortcut, or `batch.WithAsynchronous(...)`):

```csharp
static CreateResponse CreateLater(Client client, CreateRequest request)
{
    var call = new Call().WithAsynchronous(AsynchronousIndicator.Optional);
    byte[] correlation;
    try
    {
        return client.Send(request, call);                   // server answered immediately
    }
    catch (KmipServerException pending) when (pending.Kind == ErrorKind.Pending)
    {
        correlation = pending.CorrelationValue;              // poll with this later
    }

    while (true)
    {
        Thread.Sleep(1000);
        try
        {
            // The answer to Poll is that of the operation polled.
            return CreateResponse.FromPoll(client.Send(new PollRequest()
                .WithAsynchronousCorrelationValue(correlation)), client.Version);
        }
        catch (KmipServerException still) when (still.Kind == ErrorKind.Pending)
        {
            // Still in progress; poll again.
        }
    }
}
```

| `AsynchronousIndicator` | Server behavior |
|---|---|
| omitted or `Prohibited` | Must complete synchronously. |
| `Optional` | May reply *Operation Pending*: throws `KmipServerException` with `Kind == ErrorKind.Pending` and `CorrelationValue` populated. |
| `Mandatory` | Must execute asynchronously. |

With the correlation value: `client.Poll(...)` retrieves the result, which
`FromPoll` of the response of the operation reads,
`client.Cancel(...)` requests cancellation, and from KMIP 2.1 onward
`client.Process(...)` prompts execution and
`client.QueryAsynchronousRequests(...)` lists pending requests.

`ErrorKind.Pending` is the one `KmipException` kind that represents a deferred
operation rather than a failure.

`client.WaitFor(value, TimeSpan.FromMinutes(1))` is that loop in one call: it asks until the server has the answer or the
time ends, with pauses that grow. Every error has the value to wait again with, and a *Poll* whose answer was lost is told as
such, and never as `Pending`: `ErrorValues.Interrupted`. `Pool.WaitFor` and `AsyncPool.WaitForAsync` do the same. From
2.0.0 on. To close the client waits for
the wait to end; to close the pool stops it.
