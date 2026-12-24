# Delete Attribute (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

An attribute is named by its value, which removes that value alone, or
by its reference, which removes it whole.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.DeleteAttribute` |
| Request | `DeleteAttributeRequest` |
| Response | `DeleteAttributeResponse` |

<!-- /generated -->

## Basic example

Removes the contact of a key. The tag says which attribute; if it had
several values, all of them go.

```csharp
client.DeleteAttribute(key, Tag.ContactInformation).Send();

bool gone = client.GetAttributes(key)
    .WithAttribute(Tag.ContactInformation)
    .Send().Attributes!.IsEmpty;
Console.WriteLine(gone ? "removed" : "still there");
```

## Advanced example

Removes one name of a key and leaves the others. The request gives the value
that goes as the *Current Attribute*.

```csharp
static int RemoveName(Client client, string key, string name)
{
    client.DeleteAttribute(new DeleteAttributeRequest()
        .WithUniqueIdentifier(key)
        .WithCurrentAttribute(Structures.Name(name)));

    Attributes left = client.GetAttributes(key).WithAttribute(Tag.Name).Send().Attributes!;
    foreach (Item other in left.All(Tag.Name))
    {
        Console.WriteLine($"still has {other}");
    }
    return left.All(Tag.Name).Count;
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the object to delete the attribute from. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `CurrentAttribute` | `Item?` | *Current Attribute*: the attribute and value to delete. The item of one attribute. |
| `AttributeReference` | `Item?` | *Attribute Reference*: the attribute to delete, with all its values. An item with tag `Tag.AttributeReference`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the object. |

## What can go wrong

- **The object does not have it**: it is an error, not a success.
- **Every object needs it**: what KMIP requires of an object (its *State*, its *Object Type*...) is not removed.

## Related

[Add Attribute](add-attribute.md), [Modify Attribute](modify-attribute.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
