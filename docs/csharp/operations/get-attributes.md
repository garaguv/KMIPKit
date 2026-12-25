# Get Attributes (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

With a list of attributes, it returns those the object has; without it,
all of them. An attribute the object does not have is missing from the
answer, and that is not an error.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.GetAttributes` |
| Request | `GetAttributesRequest` |
| Response | `GetAttributesResponse` |

<!-- /generated -->

## Basic example

Some attributes, by their tags. An attribute the object does not have is not
in the answer.

```csharp
Attributes read = client.GetAttributes(key)
    .WithAttribute(Tag.Name)
    .WithAttribute(Tag.State)
    .WithAttribute(Tag.CryptographicLength)
    .Send().Attributes!;
Console.WriteLine($"name: {read.Name()}");        // null if it has none
Console.WriteLine($"state: {Kmip.ValueName(Tag.State, read.First(Tag.State)!.EnumerationValue!.Value)}");
Console.WriteLine($"length: {read.First(Tag.CryptographicLength)!.IntegerValue}");
```

## Advanced example

All the attributes, to see what the server knows of an object, and then one
that is not of KMIP but of a product or of the program. That one has no tag:
it is asked for with its *Vendor Identification* and its name.

```csharp
// Without any attribute in the request, the server returns all of them.
foreach (Item attribute in client.GetAttributes(key).Send().Attributes!)
{
    Console.Write(attribute.Describe());
}

Attributes own = client.GetAttributes(key)
    .WithAttribute(Item.Structure(Tag.AttributeReference,
        Item.Text(Tag.VendorIdentification, "x"),
        Item.Text(Tag.AttributeName, "cost-center")))
    .Send().Attributes!;
// Each one is a structure: the vendor, the name and the value.
foreach (Item attribute in own.All(Tag.Attribute))
{
    Console.WriteLine($"{attribute.Child(Tag.AttributeName)!.TextValue} = "
        + attribute.Child(Tag.AttributeValue)!.TextValue);
}
```

`Describe()` gives the name of the attribute and its value, with the dates and
the enumerations as text.
[Add Attribute](add-attribute.md#advanced-example) shows how to give an
object such an attribute.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the object whose attributes are wanted. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `AttributeReferences` | `IReadOnlyList<Item>?` | *Attribute Reference*: the attributes wanted; all of them if empty. Items with tag `Tag.AttributeReference`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the object. |
| `Attributes` | `Attributes?` | *Attributes*: those of the requested attributes that the object has. |

## What can go wrong

- **An attribute is missing**: the object does not have it, or the server does not support it. The answer is the same.
- **The server sends one that cannot be read**: Cosmian KMS 5.30.0 and Utimaco ESKM 8.54.9 write some attributes otherwise than KMIP defines them. The library can keep them apart instead of failing (the setting *unreadable attributes*).

## Related

[Get Attribute List](get-attribute-list.md), [Locate](locate.md), [Set Attribute](set-attribute.md), [Get](get.md).

<!-- /generated -->
