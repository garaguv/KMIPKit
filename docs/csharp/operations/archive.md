# Archive (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

The client says that, for its part, the object need not be at hand. When
it is moved, and where, is the server's decision. An archived object
is brought back with *Recover* before it is used.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Archive` |
| Request | `ArchiveRequest` |
| Response | `ArchiveResponse` |

<!-- /generated -->

## Basic example

Tells the server that a key will not be used for a long time, so it may move
it to slower storage.

```csharp
ArchiveResponse archived = client.Archive(new ArchiveRequest().WithUniqueIdentifier(key));
Console.WriteLine($"archived {archived.UniqueIdentifier!.Text}");
```

To use it again, [recover](recover.md) it first.

## Advanced example

Finds what is in the archive. *Locate* does not return archived objects
unless the *Storage Status Mask* asks for them.

```csharp
static void ListArchive(Client client)
{
    IReadOnlyList<Id> archived = client.Locate()
        .WithAttribute(Item.Enumeration(Tag.ObjectType, ObjectType.SymmetricKey))
        .With(request => request.WithStorageStatusMask(StorageStatusMask.ArchivalStorage))
        .Send().UniqueIdentifiers ?? [];
    foreach (Id id in archived)
    {
        // The attributes can be read without recovering the object.
        Attributes attributes = client.GetAttributes(id)
            .WithAttribute(Tag.Name)
            .WithAttribute(Tag.ArchiveDate)
            .Send().Attributes!;
        Item? since = attributes.First(Tag.ArchiveDate);
        string date = since is null
            ? ""
            : DateTimeOffset.FromUnixTimeSeconds(since.DateTimeValue!.Value).ToString("O");
        Console.WriteLine($"{id.Text} {attributes.Name()} {date}");
    }
}
```

To look in both places, give `StorageStatusMask.OnLineStorage |
StorageStatusMask.ArchivalStorage`.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the object to archive. Absent, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the object. |

## What can go wrong

- **Nothing seems to change**: the server may archive it later, or never.
- **Later operations fail**: an archived object is not found by *Locate*, unless asked for, nor returned by *Get*.
- **Not every server has it**: Cosmian KMS 5.30.0 does not. *Query* lists the operations of a server.

## Related

[Recover](recover.md), [Locate](locate.md), [Destroy](destroy.md).

<!-- /generated -->
