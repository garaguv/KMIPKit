# Locate (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

The server answers with the identifiers of the objects that have every
attribute given, the newest first. With no attributes, it answers with
every object this client may see.

Two values of the same date attribute are a range. A *Cryptographic
Usage Mask* matches the objects that have at least those uses.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Locate` |
| Request | `LocateRequest` |
| Response | `LocateResponse` |

<!-- /generated -->

## Basic example

Finds the objects with a name. The answer has their identifiers, not the
objects.

```csharp
LocateResponse found = client.Locate().WithName("backups-2026").Send();
IReadOnlyList<Id> ids = found.UniqueIdentifiers ?? [];
if (ids.Count == 0)
{
    Console.WriteLine("no key has that name");
}
foreach (Id id in ids)
{
    Console.WriteLine(id.Text);
}
```

## Advanced example

Every active AES key created between two dates, fifty at a time, for example
to list the keys of last year that are still in use. An object matches only
if it has all the attributes given. The same date attribute given twice is a
range.

```csharp
static List<Id> ActiveAesKeys(Client client, DateTimeOffset from, DateTimeOffset to)
{
    const int page = 50;
    var all = new List<Id>();
    while (true)
    {
        IReadOnlyList<Id> ids = client.Locate()
            .WithAttribute(Item.Enumeration(Tag.ObjectType, ObjectType.SymmetricKey))
            .WithAttribute(Item.Enumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.Aes))
            .WithAttribute(Item.Enumeration(Tag.State, State.Active))
            .WithAttribute(Item.DateTime(Tag.InitialDate, from))
            .WithAttribute(Item.DateTime(Tag.InitialDate, to))
            .WithMaximumItems(page)
            .WithOffsetItems(all.Count)
            .Send().UniqueIdentifiers ?? [];
        all.AddRange(ids);
        if (ids.Count == 0)
        {
            return all;
        }
    }
}
```

The loop ends with an empty page, not with a short one, because a server may
return fewer than it was asked for. If keys change state while the loop
runs, the pages move and it may miss one.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `MaximumItems` | `int?` | *Maximum Items*: return at most this many identifiers. |
| `OffsetItems` | `int?` | *Offset Items*: skip this many matches first. |
| `StorageStatusMask` | `uint?` | *Storage Status Mask*: search online objects, archived ones, destroyed ones or any combination (online only, if absent). |
| `ObjectGroupMember` | `uint` | *Object Group Member*: which members of an object group to return. KMIP 2.x. Values of `ObjectGroupMember`; 0 if absent. |
| `ObjectClassMask` | `uint?` | *Object Class Mask*: which classes of object to search (user objects only, if absent). KMIP 3.0. |
| `Attributes` | `Attributes?` | *Attributes* an object must have to match; all objects match if empty. |

## The response

| Field | Type | What it is |
|---|---|---|
| `LocatedItems` | `int?` | *Located Items*: how many objects match in total, which may be more than those returned. |
| `UniqueIdentifiers` | `IReadOnlyList<Id>?` | *Unique Identifier* of each object found. |

## What can go wrong

- **Nothing found is not an error**: the answer is an empty list.
- **Not all of them**: the server may limit how many it returns. Ask for pages, with *Maximum Items* and *Offset Items*.
- **Destroyed and archived objects do not appear** unless the *Storage Status Mask* asks for them.
- **An attribute the server ignores** finds more objects than it should: check what is found before destroying it.

## Related

[Get Attributes](get-attributes.md), [Get](get.md), [Destroy](destroy.md).

<!-- /generated -->
