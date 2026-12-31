# Adjust Attribute (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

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

```ts
import { AdjustmentType, Item, Tag } from 'kmipkit';

await client.adjustAttribute({
  uniqueIdentifier: key,
  attributeReference: Item.attributeReference(Tag.PROTECTION_PERIOD),
  adjustmentType: AdjustmentType.INCREMENT,
  adjustmentValue: Item.interval(Tag.ADJUSTMENT_VALUE, 24 * 60 * 60),
});
console.log('one more day');
```

The server does the sum, so two programs that do this at the same time do
not undo each other's change. Without `adjustmentValue` it adds one.

## Advanced example

Changes a *Boolean* to its opposite: the key could leave the server, and now
it cannot. The answer does not have the new value, so it is read after.

```ts
import { AdjustmentType, Item, Tag } from 'kmipkit';

async function extractable(): Promise<boolean> {
  const read = await client.getAttributes(key, {
    attributeReferences: [Tag.EXTRACTABLE],
  });
  const attribute = read.attributes.get(Tag.EXTRACTABLE);
  const value = attribute !== null ? attribute.getBoolean() : null;
  return value === null ? true : value; // true is what KMIP says by default
}

if (await extractable()) {
  await client.adjustAttribute({
    uniqueIdentifier: key,
    attributeReference: Item.attributeReference(Tag.EXTRACTABLE),
    adjustmentType: AdjustmentType.NEGATE,
  });
}
console.log('the key can leave the server:', await extractable());
```

When the program knows the value it wants,
[*Set Attribute*](set-attribute.md) says it better: doing it twice gives the
same result.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the object to adjust. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `attributeReference` | `Item` | **Required.** *Attribute Reference*: the attribute to adjust. An item with tag `Tag.ATTRIBUTE_REFERENCE`. |
| `adjustmentType` | `AdjustmentType` | **Required.** *Adjustment Type*: what to do to the value. Values of `AdjustmentType`. |
| `adjustmentValue` | `Item` | *Adjustment Value*: by how much (one, if absent). An item with tag `Tag.ADJUSTMENT_VALUE`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the object. |

## What can go wrong

- **The attribute has several values**: the server refuses.
- **The attribute is not a number, an interval, a date or a Boolean**, or is read-only.
- **None of the servers tested carried it out**: Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9, PQCToday KMIP 0.17.0 and keytend-kmip-server 0.10.0-rc.1 refused it, and PyKMIP 0.11.0 cannot read it.

## Related

[Set Attribute](set-attribute.md), [Modify Attribute](modify-attribute.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
