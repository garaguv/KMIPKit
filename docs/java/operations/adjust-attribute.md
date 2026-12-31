# Adjust Attribute (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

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
| Call | `client.adjustAttribute` |
| Request | `AdjustAttributeRequest` |
| Response | `AdjustAttributeResponse` |

<!-- /generated -->

## Basic example

Adds one day to the *Protection Period* of a key, without reading it first.

```java
int day = (int) Duration.ofDays(1).toSeconds();
client.adjustAttribute(new AdjustAttributeRequest()
    .uniqueIdentifier(key)
    .attributeReference(Structures.attributeReference(Tag.PROTECTION_PERIOD))
    .adjustmentType(AdjustmentType.INCREMENT)
    .adjustmentValue(Item.interval(Tag.ADJUSTMENT_VALUE, day)));

Item period = client.getAttributes(key)
    .attribute(Tag.PROTECTION_PERIOD)
    .send().attributes().first(Tag.PROTECTION_PERIOD);
System.out.println(period.intervalValue() + " seconds");
```

The *Adjustment Value* has the type of the attribute, here an interval.

## Advanced example

Closes a key that could be read: *Negate* changes *Extractable* from true to
false. The answer has no value, so the program reads what it is now.

```java
static void forbidReading(Client client, String key) {
    if (!extractable(client, key)) {
        return;                                   // a second Negate would open it
    }
    client.adjustAttribute(new AdjustAttributeRequest()
        .uniqueIdentifier(key)
        .attributeReference(Structures.attributeReference(Tag.EXTRACTABLE))
        .adjustmentType(AdjustmentType.NEGATE));
    if (extractable(client, key)) {
        throw new IllegalStateException("somebody else changed it at the same time");
    }
}

static boolean extractable(Client client, String key) {
    return client.getAttributes(key)
        .attribute(Tag.EXTRACTABLE)
        .send().attributes().first(Tag.EXTRACTABLE).booleanValue();
}
```

When the value wanted is known, as here, [Set
Attribute](set-attribute.md) does it without the risk of changing it twice.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the object to adjust. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `attributeReference` | `Item` | **Required.** *Attribute Reference*: the attribute to adjust. An item with tag `Tag.ATTRIBUTE_REFERENCE`. |
| `adjustmentType` | `int` | **Required.** *Adjustment Type*: what to do to the value. Values of `AdjustmentType`. |
| `adjustmentValue` | `Item` | *Adjustment Value*: by how much (one, if absent). An item with tag `Tag.ADJUSTMENT_VALUE`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the object. |

## What can go wrong

- **The attribute has several values**: the server refuses.
- **The attribute is not a number, an interval, a date or a Boolean**, or is read-only.
- **None of the servers tested carried it out**: Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9, PQCToday KMIP 0.17.0 and keytend-kmip-server 0.10.0-rc.1 refused it, and PyKMIP 0.11.0 cannot read it.

## Related

[Set Attribute](set-attribute.md), [Modify Attribute](modify-attribute.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
