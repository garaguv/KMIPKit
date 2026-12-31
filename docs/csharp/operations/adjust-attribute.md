# Adjust Attribute (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

The server does the sum, so two programs that count on the same object
do not overwrite each other, as they would reading and then setting.
Numbers, intervals and dates are incremented and decremented; a number
or a Boolean is negated. One the object does not have counts as zero, or
false.

The amount is of the type of the attribute: *Integer*, *Long Integer*, *Big
Integer*, *Interval*, *Date Time* or *Date Time Extended*. A Date Time is
moved by seconds, and a Date Time Extended by microseconds; a server may
want an Interval to move a date.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.AdjustAttribute` |
| Request | `AdjustAttributeRequest` |
| Response | `AdjustAttributeResponse` |

<!-- /generated -->

## Basic example

Adds one day to the *Protection Period* of a key, without reading it first.

```csharp
uint day = (uint)TimeSpan.FromDays(1).TotalSeconds;
client.AdjustAttribute(new AdjustAttributeRequest()
    .WithUniqueIdentifier(key)
    .WithAttributeReference(Item.Enumeration(Tag.AttributeReference, Tag.ProtectionPeriod))
    .WithAdjustmentType(AdjustmentType.Increment)
    .WithAdjustmentValue(Item.Interval(Tag.AdjustmentValue, day)));

Item period = client.GetAttributes(key)
    .WithAttribute(Tag.ProtectionPeriod)
    .Send().Attributes!.First(Tag.ProtectionPeriod)!;
Console.WriteLine($"{period.IntervalValue} seconds");
```

The *Adjustment Value* has the type of the attribute, here an interval.

## Advanced example

Closes a key that could be read: *Negate* changes *Extractable* from true to
false. The answer has no value, so the program reads what it is now.

```csharp
static void ForbidReading(Client client, string key)
{
    if (!Extractable(client, key))
    {
        return;                                   // a second Negate would open it
    }
    client.AdjustAttribute(new AdjustAttributeRequest()
        .WithUniqueIdentifier(key)
        .WithAttributeReference(Item.Enumeration(Tag.AttributeReference, Tag.Extractable))
        .WithAdjustmentType(AdjustmentType.Negate));
    if (Extractable(client, key))
    {
        throw new InvalidOperationException("somebody else changed it at the same time");
    }
}

static bool Extractable(Client client, string key) =>
    client.GetAttributes(key)
        .WithAttribute(Tag.Extractable)
        .Send().Attributes!.First(Tag.Extractable)!.BooleanValue!.Value;
```

When the value wanted is known, as here, [Set
Attribute](set-attribute.md) does it without the risk of changing it twice.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the object to adjust. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `AttributeReference` | `Item?` | **Required.** *Attribute Reference*: the attribute to adjust. An item with tag `Tag.AttributeReference`. |
| `AdjustmentType` | `uint` | **Required.** *Adjustment Type*: what to do to the value. Values of `AdjustmentType`. |
| `AdjustmentValue` | `Item?` | *Adjustment Value*: by how much (one, if absent). An item with tag `Tag.AdjustmentValue`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the object. |

## What can go wrong

- **The attribute has several values**: the server refuses.
- **The attribute is not a number, an interval, a date or a Boolean**, or is read-only.
- **None of the servers tested carried it out**: Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9, PQCToday KMIP 0.17.0 and keytend-kmip-server 0.10.0-rc.1 refused it, and PyKMIP 0.11.0 cannot read it.

## Related

[Set Attribute](set-attribute.md), [Modify Attribute](modify-attribute.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
