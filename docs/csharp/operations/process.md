# Process (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

The next *Poll* of that request will have its result, and not be
pending. It is new in KMIP 2.1.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `client.Process` |
| Request | `ProcessRequest` |
| Response | `ProcessResponse` |

<!-- /generated -->

## Basic example

Asks the server to finish a request now, and then asks for the result. After
*Process*, the server does not answer *Operation Pending* to the next
*Poll*.

```csharp
static IReadOnlyList<Item> FinishNow(Client client, byte[] correlation)
{
    client.Send(new ProcessRequest().WithAsynchronousCorrelationValue(correlation));
    return client.Send(new PollRequest().WithAsynchronousCorrelationValue(correlation)).Fields ?? [];
}
```

The fields are those of the answer to the request that was pending.

## Advanced example

Finishes all that is pending before the program stops, so that nothing is
left without its result. The server says what is pending with [Query
Asynchronous Requests](query-asynchronous-requests.md).

```csharp
static void FinishEverything(Client client)
{
    IReadOnlyList<Item>? pending = client.Send(
        new QueryAsynchronousRequestsRequest()).AsynchronousRequests;
    if (pending is null)
    {
        return;
    }
    foreach (Item request in pending)
    {
        byte[] correlation = request.Child(Tag.AsynchronousCorrelationValue)!.BytesValue!;
        string? operation = Kmip.ValueName(Tag.Operation, request.Child(Tag.Operation)!.EnumerationValue!.Value);
        try
        {
            client.Send(new ProcessRequest().WithAsynchronousCorrelationValue(correlation));
            IReadOnlyList<Item> fields = client.Send(new PollRequest()
                .WithAsynchronousCorrelationValue(correlation)).Fields ?? [];
            Console.WriteLine($"{operation}: done");
            foreach (Item field in fields)
            {
                if (field.Tag == Tag.UniqueIdentifier)
                {
                    Console.WriteLine($"  {field.TextValue}");
                }
            }
        }
        catch (KmipServerException failed)
        {
            Console.WriteLine($"{operation}: {failed.Message}");   // and go on with the others
        }
    }
}
```

The list may have requests of other programs that use the same identity.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `AsynchronousCorrelationValue` | `byte[]?` | **Required.** *Asynchronous Correlation Value* of the request to process. |

## The response

| Field | Type | What it is |
|---|---|---|
| `AsynchronousCorrelationValue` | `byte[]?` | *Asynchronous Correlation Value* of the request. |

## What can go wrong

- **The connection is in 2.0**: the library refuses it before sending anything.
- **It does not return the result**: *Poll* does.
- **The requests before it in the same batch** may have to be done first.

## Related

[Poll](poll.md), [Cancel](cancel.md), [Query Asynchronous Requests](query-asynchronous-requests.md).

<!-- /generated -->
