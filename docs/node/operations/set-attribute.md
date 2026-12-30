# Set Attribute (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

If the object does not have the attribute, it is added; if it has it, it
is replaced. It is the simplest way for an attribute with a single value.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.setAttribute` |
| Request | `SetAttributeRequest` |
| Response | `SetAttributeResponse` |

<!-- /generated -->

## Basic example

Writes who to ask about a key. It does not matter whether the attribute had
a value before.

```ts
import { Item, Tag } from 'kmipkit';

await client.setAttribute(
  key,
  Item.text(Tag.CONTACT_INFORMATION, 'security@example.com'),
);

const read = await client.getAttributes(key, {
  attributeReferences: [Tag.CONTACT_INFORMATION],
});
const contact = read.attributes.get(Tag.CONTACT_INFORMATION);
console.log(contact !== null ? contact.getText() : 'no contact');
```

## Advanced example

Makes an Active key expire in a year: it stops encrypting a month before
(*Protect Stop Date*), and is Deactivated on the last day. The server
changes the state by itself when the date comes.

```ts
import { Item, Tag } from 'kmipkit';

const DAY = 24 * 60 * 60;

/** Nothing new is protected with the key in the last `notice` seconds. */
async function expire(identifier: string, when: number, notice: number): Promise<void> {
  // The order counts: Protect Stop Date cannot be later than Deactivation Date.
  await client.setAttribute(identifier, Item.dateTime(Tag.DEACTIVATION_DATE, when));
  await client.setAttribute(
    identifier,
    Item.dateTime(Tag.PROTECT_STOP_DATE, when - notice),
  );
}

await expire(key, Math.floor(Date.now() / 1000) + 365 * DAY, 30 * DAY);
const { attributes } = await client.getAttributes(key, {
  attributeReferences: [Tag.DEACTIVATION_DATE],
});
const date = attributes.get(Tag.DEACTIVATION_DATE)?.getDateTime();
if (date != null) console.log('until', new Date(Number(date) * 1000));
```

Make the new key before that day: [Re-key](re-key.md).

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the object to set the attribute of. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `newAttribute` | `Item \| Attributes \| { toItem(): Item }` | **Required.** *New Attribute*: the attribute and its new value. The item of one attribute. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the object. |

## What can go wrong

- **The attribute has several values**: the server cannot know which to replace. Use *Modify Attribute* with the current one.
- **The attribute is read-only**: the server sets it.

## Related

[Add Attribute](add-attribute.md), [Modify Attribute](modify-attribute.md), [Adjust Attribute](adjust-attribute.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
