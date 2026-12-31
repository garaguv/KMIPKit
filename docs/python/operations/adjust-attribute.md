# Adjust Attribute (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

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
| Call | `client.adjust_attribute` |
| Request | `AdjustAttributeRequest` |
| Response | `AdjustAttributeResponse` |

<!-- /generated -->

## Basic example

Adds one day to the *Protection Period* of a key, without reading it first.

```python
from kmipkit import Item
from kmipkit.constants import AdjustmentType, Tag

client.adjust_attribute(
    unique_identifier=key,
    attribute_reference=Item.attribute_reference(Tag.PROTECTION_PERIOD),
    adjustment_type=AdjustmentType.INCREMENT,
    adjustment_value=Item.interval(Tag.ADJUSTMENT_VALUE, 24 * 60 * 60),
)
print("one more day")
```

The server does the sum, so two programs that do this at the same time do
not undo each other's change. Without `adjustment_value` it adds one.

## Advanced example

Changes a *Boolean* to its opposite: the key could leave the server, and now
it cannot. The answer does not have the new value, so it is read after.

```python
from kmipkit import Item
from kmipkit.constants import AdjustmentType, Tag


def extractable() -> bool:
    read = client.get_attributes(key, attribute_references=[Tag.EXTRACTABLE])
    attribute = read.attributes.get(Tag.EXTRACTABLE)
    value = attribute.get_boolean() if attribute is not None else None
    return True if value is None else value  # True is what KMIP says by default


if extractable():
    client.adjust_attribute(
        unique_identifier=key,
        attribute_reference=Item.attribute_reference(Tag.EXTRACTABLE),
        adjustment_type=AdjustmentType.NEGATE,
    )
print("the key can leave the server:", extractable())
```

When the program knows the value it wants,
[*Set Attribute*](set-attribute.md) says it better: doing it twice gives the
same result.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id \| None` | *Unique Identifier* of the object to adjust. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `attribute_reference` | `Item \| None` | **Required.** *Attribute Reference*: the attribute to adjust. An item with tag `Tag.ATTRIBUTE_REFERENCE`. |
| `adjustment_type` | `int` | **Required.** *Adjustment Type*: what to do to the value. Values of `AdjustmentType`. |
| `adjustment_value` | `Item \| None` | *Adjustment Value*: by how much (one, if absent). An item with tag `Tag.ADJUSTMENT_VALUE`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id` | *Unique Identifier* of the object. |

## What can go wrong

- **The attribute has several values**: the server refuses.
- **The attribute is not a number, an interval, a date or a Boolean**, or is read-only.
- **None of the servers tested carried it out**: Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9, PQCToday KMIP 0.17.0 and keytend-kmip-server 0.10.0-rc.1 refused it, and PyKMIP 0.11.0 cannot read it.

## Related

[Set Attribute](set-attribute.md), [Modify Attribute](modify-attribute.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
