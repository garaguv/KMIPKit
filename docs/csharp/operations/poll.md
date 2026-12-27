# Poll (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

A request sent with an *Asynchronous Indicator* may be answered with an
*Asynchronous Correlation Value* instead of a result. *Poll* asks for
that result: it is pending, or it is the answer the request would have
had.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Poll` |
| Request | `PollRequest` |
| Response | `PollResponse` |

<!-- /generated -->

## Basic example

Creates a key asynchronously and asks for the result until it is there.
*Operation Pending* is an exception of the kind `ErrorKind.Pending`, and it is
not a failure.

```csharp
static string CreateLater(Client client)
{
    byte[] correlation;
    try
    {
        return client.CreateAesKey(256)
            .WithAsynchronous(AsynchronousIndicator.Optional)
            .Send().UniqueIdentifier!.Text!;        // the server answered at once
    }
    catch (KmipException pending) when (pending.Kind == ErrorKind.Pending)
    {
        correlation = pending.CorrelationValue;
    }
    while (true)
    {
        Thread.Sleep(1000);
        try
        {
            PollResponse done = client.Poll(new PollRequest()
                .WithAsynchronousCorrelationValue(correlation));
            // The answer is that of Create.
            return CreateResponse.FromPoll(done).UniqueIdentifier!.Text!;
        }
        catch (KmipException still) when (still.Kind == ErrorKind.Pending)
        {
            // still running; keep waiting
        }
    }
}
```

`FromPoll`, which every response has (from 1.4.0 on), reads the answer as
that of the operation polled. `done.Fields` has the same, as items.

## Advanced example

Waits for a result, but not for ever. The pause grows up to a limit, so that
the server is not asked too often. When the time is over, the program
cancels the request, and takes the result if it came in the meantime.

```csharp
static IReadOnlyList<Item>? WaitFor(Client client, byte[] correlation, TimeSpan atMost)
{
    long endAtMs = Environment.TickCount64 + (long)atMost.TotalMilliseconds;
    int pauseMs = 500;
    while (Environment.TickCount64 < endAtMs)
    {
        IReadOnlyList<Item>? done = Ask(client, correlation);
        if (done is not null)
        {
            return done;
        }
        Thread.Sleep(pauseMs);
        pauseMs = Math.Min(pauseMs * 2, 10_000);
    }
    uint result = client.Cancel(new CancelRequest()
        .WithAsynchronousCorrelationValue(correlation)).CancellationResult;
    return result == CancellationResult.Completed ? Ask(client, correlation) : null;
}

// The fields of the answer, or null if the server has not finished.
static IReadOnlyList<Item>? Ask(Client client, byte[] correlation)
{
    try
    {
        return client.Poll(new PollRequest()
            .WithAsynchronousCorrelationValue(correlation)).Fields ?? [];
    }
    catch (KmipException pending) when (pending.Kind == ErrorKind.Pending)
    {
        return null;
    }
}
```

[Cancel](cancel.md#advanced-example) shows what each result means.

The answer of *Poll* does not say in which version it was written, so it is read
in the first of KMIP 2.1, 2.0 and 3.0 that it fits. The fields of a vendor that
came with it are in the response (`Extensions`). With the version of the connection,
`CreateResponse.FromPoll(done, client.Version)`, from 1.5.0 on, reads it in
that version and no other, as an answer given at once.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `AsynchronousCorrelationValue` | `byte[]?` | **Required.** *Asynchronous Correlation Value* of the request polled. |

## The response

| Field | Type | What it is |
|---|---|---|
| `Fields` | `IReadOnlyList<Item>?` | The fields of the payload, except those with a vendor's tag. |

## What can go wrong

- **Asking without a pause**: wait between one and the next.
- **A limit looked at between requests**: one on its way can take as long as the timeout of the connection.
- **The value may be of no use twice**: once the result is given, the server may forget it.
- **The server did it at once**: one that is asked to answer later may not, and the first answer is the result.

## Related

[Cancel](cancel.md), [Process](process.md), [Query Asynchronous Requests](query-asynchronous-requests.md).

<!-- /generated -->
