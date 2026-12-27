# Obliterate (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

Where *Destroy* leaves the attributes as a record, this removes them
too: the server then answers *Object Not Found* to that identifier, and
another object may use it. It is new in KMIP 3.0.

> [!WARNING]
> **It cannot be undone, and leaves no record** of the object: what only that
> key could decrypt is lost.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.Obliterate` |
| Request | `ObliterateRequest` |
| Response | `ObliterateResponse` |

<!-- /generated -->

## Basic example

Removes an object and all its attributes from the server.

```csharp
client.Obliterate(new ObliterateRequest().WithUniqueIdentifier(key));
Console.WriteLine($"{key} is gone");
```

The answer has no fields: if there is no exception, it is done.

## Advanced example

Destroys a key, removes what was left of it, and checks that the server does
not know it any more. For data that must leave no trace, the attributes
included.

```csharp
static void RemoveCompletely(Client client, string key)
{
    client.Retire(key, Structures.RevocationReason(
        RevocationReasonCode.CessationOfOperation, "the customer asked for it")).Send();
    client.Obliterate(new ObliterateRequest().WithUniqueIdentifier(key));

    try
    {
        client.GetAttributes(key).WithAttribute(Tag.State).Send();
    }
    catch (KmipServerException refused)
        when (refused.ResultReason is ResultReason.ObjectNotFound or ResultReason.ItemNotFound)
    {
        Console.WriteLine($"the server does not know {key}");
        return;
    }
    throw new InvalidOperationException($"the server still has {key}");
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | **Required.** *Unique Identifier* of the object to obliterate. |

## The response

No fields.

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything.
- **The server refuses**: KMIP asks for a special permission, and Utimaco ESKM 8.54.9 denies the operation.

## Related

[Destroy](destroy.md), [Deactivate](deactivate.md).

<!-- /generated -->
