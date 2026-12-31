# Cancel (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

The answer has a *Cancellation Result*: *Canceled*, *Unable to Cancel*,
*Completed* (it was already done), *Failed* or *Unavailable* (the server
knows no such request).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Cancel` |
| Request | `CancelRequest` |
| Response | `CancelResponse` |

<!-- /generated -->

## Basic example

Asks the server to stop a request it has not finished. `correlation` is the
*Asynchronous Correlation Value* the program got with the `ErrorKind.Pending`
exception.

```csharp
static bool Cancel(Client client, byte[] correlation)
{
    CancelResponse answer = client.Send(new CancelRequest()
        .WithAsynchronousCorrelationValue(correlation));
    Console.WriteLine(Kmip.ValueName(Tag.CancellationResult, answer.CancellationResult));
    return answer.CancellationResult == CancellationResult.Canceled;
}
```

## Advanced example

Cancels the creation of a key and leaves nothing behind. If the server had
already made the key, the program looks for it by the name it gave it and
destroys it.

```csharp
static void CancelCreate(Client client, byte[] correlation, string name)
{
    uint result = client.Send(new CancelRequest()
        .WithAsynchronousCorrelationValue(correlation)).CancellationResult;
    switch (result)
    {
        case CancellationResult.Canceled:
            Console.WriteLine("canceled: there is no key");
            break;
        case CancellationResult.Failed:
            Console.WriteLine("it had failed: there is no key");
            break;
        case CancellationResult.Completed:
            DestroyByName(client, name);
            break;
        case CancellationResult.UnableToCancel:
            Console.WriteLine("it goes on: poll until it ends, then destroy the key");
            break;
        default:                                  // Unavailable: the server does not know the request
            Console.WriteLine("no such request: look for the key");
            DestroyByName(client, name);
            break;
    }
}

static void DestroyByName(Client client, string name)
{
    Item reason = Structures.RevocationReason(
        RevocationReasonCode.CessationOfOperation, "its creation was canceled");
    foreach (Id id in client.Locate().WithName(name).Send().UniqueIdentifiers ?? [])
    {
        client.Retire(id.Text!, reason).Send();
        Console.WriteLine($"destroyed {id.Text}");
    }
}
```

This needs a name that no other key has.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `AsynchronousCorrelationValue` | `byte[]?` | **Required.** *Asynchronous Correlation Value* of the request to cancel. |

## The response

| Field | Type | What it is |
|---|---|---|
| `AsynchronousCorrelationValue` | `byte[]?` | *Asynchronous Correlation Value* of the request. |
| `CancellationResult` | `uint` | *Cancellation Result*: whether it was cancelled. Values of `CancellationResult`. |

## What can go wrong

- **Looking only at whether the call failed**: the answer may be that it was not canceled.
- **What was half done**: after a cancel that did not arrive in time, the object may exist. Look for it.

## Related

[Poll](poll.md), [Query Asynchronous Requests](query-asynchronous-requests.md).

<!-- /generated -->
