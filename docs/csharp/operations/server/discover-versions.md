# Discover Versions, sent by the server (C#)

<!-- generated: about -->

Part of the [C# guide](../../../csharp.md): [every operation](../../operations.md).

The library answers by itself with 3.0, 2.1 and 2.0, or with those of
the server's list that it has. There is nothing to write in the program,
unless it wants to say fewer: from 1.7.0 on a handler can answer.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Who sends it | The server; the client answers ([how](../../server-requests.md)) |
| Request | `DiscoverVersionsRequest` |
| Response | `DiscoverVersionsResponse` |

<!-- /generated -->

## Basic example

There is nothing to write. Every handler answers, also one that sets no
callback.

```csharp
var defaults = new Handler();
ServeEnd end = client.Serve(defaults);              // a Discover Versions is answered here
Console.WriteLine($"the connection ended: {end}");
```

## Advanced example

Shows what the library answers, without a server: the program plays its
part. This is useful in a test. `Client.Over` sends each request through an
`ITransport`, and the transport passes it to the handler.

```csharp
sealed class HandlerTransport(Handler handler) : ITransport
{
    public byte[] Exchange(byte[] request) => Kmip.Respond(handler, request).Bytes;
}

static List<ProtocolVersion> Answered(Handler handler, IReadOnlyList<ProtocolVersion> asked)
{
    var items = asked.Select(v => Item.Structure(Tag.ProtocolVersion,
        Item.Integer(Tag.ProtocolVersionMajor, v.Major),
        Item.Integer(Tag.ProtocolVersionMinor, v.Minor))).ToList();
    using var server = Client.Over(new HandlerTransport(handler), KmipVersion.V2_1);
    DiscoverVersionsResponse answer = server.DiscoverVersions(
        new DiscoverVersionsRequest().WithProtocolVersions(items));
    return (answer.ProtocolVersions ?? [])
        .Select(item => item.ProtocolVersionValue())
        .Where(v => v.HasValue)
        .Select(v => v!.Value)
        .ToList();
}

static void Show()
{
    var handler = new Handler();
    Console.WriteLine(string.Join(", ", Answered(handler, [])));                          // 3.0, 2.1, 2.0
    Console.WriteLine(string.Join(", ", Answered(handler, [new ProtocolVersion(2, 1)]))); // 2.1
    Console.WriteLine(string.Join(", ", Answered(handler, [new ProtocolVersion(1, 4)]))); // none
}
```

The version the server uses in its messages is passed to `OnMessage` (for
every message) and as the second argument of `OnQuery`.

<!-- generated: reference -->

## What the server sends

| Field | Type | What it is |
|---|---|---|
| `ProtocolVersions` | `IReadOnlyList<Item>?` | *Protocol Version*: the versions the sender supports, the preferred one first. If empty, the receiver answers with all of its own. Items with tag `Tag.ProtocolVersion`. |

## What the client answers

| Field | Type | What it is |
|---|---|---|
| `ProtocolVersions` | `IReadOnlyList<Item>?` | *Protocol Version*: the versions the receiver supports among those asked for, its preferred one first. Items with tag `Tag.ProtocolVersion`. |

## What can go wrong

- **No version in common**: the answer is an empty list, and the server has nothing to go on with.
- **A handler that answers another version**, which the library does not speak or the server did not list: the server is told *General Failure*.

## Related

[Query](../query.md), [Put](../server/put.md).

<!-- /generated -->
