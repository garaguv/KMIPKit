# Query Asynchronous Requests (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

With nothing in the request, all of this client's; with correlation
values or operations, those alone. Each comes with its state. It finds
again the requests of a program that was stopped. It is new in KMIP 2.1.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `client.QueryAsynchronousRequests` |
| Request | `QueryAsynchronousRequestsRequest` |
| Response | `QueryAsynchronousRequestsResponse` |

<!-- /generated -->

## Basic example

Lists the requests that are not finished, or whose result nobody has asked
for.

```csharp
IReadOnlyList<Item> requests = client.QueryAsynchronousRequests(
    new QueryAsynchronousRequestsRequest()).AsynchronousRequests ?? [];
foreach (Item request in requests)
{
    string? op = Kmip.ValueName(Tag.Operation, request.Child(Tag.Operation)!.EnumerationValue!.Value);
    string? stage = Kmip.ValueName(Tag.ProcessingStage, request.Child(Tag.ProcessingStage)!.EnumerationValue!.Value);
    Console.WriteLine($"{op}: {stage}");
}
```

## Advanced example

A program that starts again finds the creations it was waiting for. The
request asks for *Create* only, and the answer has for each one its
correlation value, which is what [Poll](poll.md) needs, and its stage. The
ones that are finished go to `ready`, to be polled now; the method returns
the others.

```csharp
static List<byte[]> Creations(Client client, List<byte[]> ready)
{
    IReadOnlyList<Item> requests = client.QueryAsynchronousRequests(
        new QueryAsynchronousRequestsRequest()
            .WithOperations(Item.Structure(Tag.Operations,
                Item.Enumeration(Tag.Operation, Operation.Create))))
        .AsynchronousRequests ?? [];
    var running = new List<byte[]>();
    foreach (Item request in requests)
    {
        byte[] correlation = request.Child(Tag.AsynchronousCorrelationValue)!.BytesValue!;
        if (request.Child(Tag.ProcessingStage)?.EnumerationValue == ProcessingStage.Completed)
        {
            ready.Add(correlation);                 // poll it: the key is made
        }
        else
        {
            running.Add(correlation);
        }
    }
    return running;
}

// Whether the server still knows a request whose correlation value was stored.
static bool StillKnown(Client client, byte[] correlation)
{
    IReadOnlyList<Item>? requests = client.QueryAsynchronousRequests(
        new QueryAsynchronousRequestsRequest()
            .WithAsynchronousCorrelationValues(Item.Structure(Tag.AsynchronousCorrelationValues,
                Item.Bytes(Tag.AsynchronousCorrelationValue, correlation))))
        .AsynchronousRequests;
    return requests is { Count: > 0 };
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `AsynchronousCorrelationValues` | `Item?` | *Asynchronous Correlation Values*: only these requests. An item with tag `Tag.AsynchronousCorrelationValues`. |
| `Operations` | `Item?` | *Operations*: only the requests of these operations. An item with tag `Tag.Operations`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `AsynchronousRequests` | `IReadOnlyList<Item>?` | *Asynchronous Request*, once for each request that matches. Items with tag `Tag.AsynchronousRequest`. |

## What can go wrong

- **The connection is in 2.0**: the library refuses it before sending anything.
- **An empty list**: every result was collected, or the server does not keep them.

## Related

[Poll](poll.md), [Process](process.md), [Cancel](cancel.md).

<!-- /generated -->
