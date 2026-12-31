# Set Endpoint Role, sent by the server (C#)

<!-- generated: about -->

Part of the [C# guide](../../../csharp.md): [every operation](../../operations.md).

On a connection where the roles were exchanged, the server ends its turn
with this operation. The library answers it, stops serving and tells the
program, which can send requests again. From 2.0.0 on a handler can refuse,
and then the role is the one it was: if this is the only request of the
message, the library goes on serving.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Who sends it | The server; the client answers ([how](../../server-requests.md)) |
| Request | `SetEndpointRoleRequest` |
| Response | `SetEndpointRoleResponse` |

<!-- /generated -->

## Basic example

The server answers the requests of the client, then they exchange roles, and
at the end the server gives the role back. `Serve` returns then, and the
same client sends requests again.

```csharp
if (client.Serve(handler) == ServeEnd.RolesRestored)
{
    int objects = (client.Locate().Send().UniqueIdentifiers ?? []).Count;
    Console.WriteLine($"client again: {objects} objects");
}
```

## Advanced example

A program that serves all day. Giving the role back and closing the
connection are two different endings: after the first the client is still
connected, and after the second the program makes a new one.

```csharp
static void ServeAlways(ClientOptions options, Handler handler,
    Action<Client> betweenTurns, CancellationToken stopping)
{
    ClientOptions waiting = options.WithTimeout(TimeSpan.FromSeconds(-1));  // wait as long as it takes
    while (!stopping.IsCancellationRequested)
    {
        try
        {
            using var client = Client.Connect(waiting);
            while (client.Serve(handler) == ServeEnd.RolesRestored)
            {
                betweenTurns(client);               // it can send requests here
            }
            Console.WriteLine("the server closed the connection");
        }
        catch (KmipException failure) when (failure.IsConnectionFailure)
        {
            Console.WriteLine($"connection lost: {failure.Message}");
        }
        stopping.WaitHandle.WaitOne(5_000);         // and connect again
    }
}
```

<!-- generated: reference -->

## What the server sends

| Field | Type | What it is |
|---|---|---|
| `EndpointRole` | `uint` | **Required.** *Endpoint Role* the receiver should take. Values of `EndpointRole`. |

## What the client answers

| Field | Type | What it is |
|---|---|---|
| `EndpointRole` | `uint` | *Endpoint Role* the receiver took. Values of `EndpointRole`. |

## What can go wrong

- **The server closes the connection instead**: the program is told that too, and it is another ending. Connect again.
- **On a connection the server opened** there is no role to give back: the client only answers there.

## Related

[Put](../server/put.md), [Notify](../server/notify.md).

<!-- /generated -->
