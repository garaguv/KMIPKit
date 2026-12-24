# Notify, sent by the server (C#)

<!-- generated: about -->

Part of the [C# guide](../../../csharp.md): [every operation](../../operations.md).

For a client that keeps a copy of what the server has: the notification
has the identifier of the object, the attributes that changed, with
their new values, and those that were deleted.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Who sends it | The server; the client answers ([how](../../server-requests.md)) |
| Request | `NotifyRequest` |
| Response | `NotifyResponse` |

<!-- /generated -->

## Basic example

A handler that prints what changed in an object, and what was deleted.

```csharp
Handler printing = new Handler().OnNotify(notification =>
{
    Console.WriteLine($"changes in {notification.UniqueIdentifier?.Text}");
    if (notification.Attributes is not null)
    {
        foreach (Item attribute in notification.Attributes)
        {
            Console.WriteLine($"  now {attribute}");
        }
    }
    if (notification.DeletedAttributes is not null)
    {
        foreach (Item deleted in notification.DeletedAttributes)
        {
            Console.WriteLine($"  deleted {deleted}");
        }
    }
});
```

`printing` goes to a [listener](../../server-requests.md#running-a-listener)
or to [`client.Serve`](set-endpoint-role.md).

## Advanced example

A program that keeps copies of its keys. When the server says that a key
changed, the handler only forgets the copy. The next time the key is needed,
the program reads it again.

```csharp
sealed class KeyCache
{
    private readonly ConcurrentDictionary<string, byte[]> _copies = new();

    // For the listener: it runs on the thread that serves.
    public Handler Handler() => new Handler().OnNotify(notification =>
    {
        if (notification.UniqueIdentifier?.Text is not string id)
        {
            throw new KmipRefusal(ResultReason.InvalidField, "which object?");
        }
        _copies.TryRemove(id, out _);
    });

    // For the rest of the program, with a client of its own.
    public byte[] Key(Client client, string id)
    {
        if (_copies.TryGetValue(id, out byte[]? copy))
        {
            return copy;
        }
        copy = client.KeyBytes(client.Get(id).Send().Object!);
        _copies[id] = copy;
        return copy;
    }
}
```

The handler does not call the server: the connection it runs on is busy with
the notification. A notification may be lost while nobody listens, so a copy
should also have an end ([Obtain Lease](../obtain-lease.md#advanced-example)).

<!-- generated: reference -->

## What the server sends

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | **Required.** *Unique Identifier* of the object. |
| `Attributes` | `Attributes?` | *Attributes* that changed, with their new values; the *Last Change Date* is among them. |
| `DeletedAttributes` | `IReadOnlyList<Item>?` | *Attribute Reference*, once for each attribute that was deleted. Items with tag `Tag.AttributeReference`. |

## What the client answers

No fields.

## What can go wrong

- **It does not bring the object**: if the key changed, read it with *Get*.
- **One may be lost** while the client is not listening: do not count on having seen them all.

## Related

[Put](../server/put.md), [Get Attributes](../get-attributes.md), [Set Endpoint Role](../set-endpoint-role.md).

<!-- /generated -->
