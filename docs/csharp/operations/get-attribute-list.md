# Get Attribute List (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

The names alone. To know the values too, *Get Attributes* without a list
does both in one request.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.GetAttributeList` |
| Request | `GetAttributeListRequest` |
| Response | `GetAttributeListResponse` |

<!-- /generated -->

## Basic example

Prints which attributes an object has, without their values.

```csharp
IReadOnlyList<Item> has = client.GetAttributeList(new GetAttributeListRequest()
    .WithUniqueIdentifier(key)).AttributeReferences ?? [];
foreach (Item reference in has)
{
    if (reference.IsStructure)                    // an attribute of a vendor
    {
        Console.WriteLine($"{reference.Child(Tag.VendorIdentification)!.TextValue}/"
            + reference.Child(Tag.AttributeName)!.TextValue);
    }
    else
    {
        Console.WriteLine(Kmip.TagName(reference.EnumerationValue!.Value));
    }
}
```

## Advanced example

Gives a key somebody to call, only if it has nobody. Reading the list first
avoids replacing a contact that another person wrote.

```csharp
static bool AddContactIfMissing(Client client, string key, string contact)
{
    IReadOnlyList<Item> refs = client.GetAttributeList(
        new GetAttributeListRequest().WithUniqueIdentifier(key)).AttributeReferences ?? [];
    bool has = refs.Any(reference =>
        !reference.IsStructure && reference.EnumerationValue == Tag.ContactInformation);
    if (has)
    {
        return false;
    }
    // Add, not Set: if somebody wrote one in between, the server refuses this.
    client.AddAttribute(key, Item.Text(Tag.ContactInformation, contact)).Send();
    return true;
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the object whose attributes are listed. Absent, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the object. |
| `AttributeReferences` | `IReadOnlyList<Item>?` | *Attribute Reference*: the attributes the object has. Items with tag `Tag.AttributeReference`. |

## What can go wrong

- **An attribute of a vendor** comes as a reference with the vendor's name, not as one of KMIP's.

## Related

[Get Attributes](get-attributes.md).

<!-- /generated -->
