# Delete Attribute (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

An attribute is named by its value, which removes that value alone, or
by its reference, which removes it whole.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.deleteAttribute` |
| Request | `DeleteAttributeRequest` |
| Response | `DeleteAttributeResponse` |

<!-- /generated -->

## Basic example

Removes the contact of a key. The attribute is named by its tag.

```ts
import { Tag } from 'kmipkit';

await client.deleteAttribute(key, Tag.CONTACT_INFORMATION);
console.log('no contact any more');
```

For an attribute with several values, this removes all of them.
`client.deleteAttribute` takes a tag or an item; a `DeleteAttributeRequest`
made by the program takes an item only (*Attribute Reference*).

## Advanced example

Removes one of the names of a key and keeps the others. `null` is in the
place of the tag, because the value already says which attribute it is.

```ts
import { name, Tag } from 'kmipkit';

async function names(identifier: string): Promise<string[]> {
  const read = await client.getAttributes(identifier, {
    attributeReferences: [Tag.NAME],
  });
  // In KMIP 3.0 there is nothing inside a Name: it is the text itself.
  return read.attributes
    .getAll(Tag.NAME)
    .map((each) => (each.child(Tag.NAME_VALUE) ?? each).getText() ?? '');
}

const old = 'invoices-archive';
const current = await names(key);
if (current.includes(old) && current.length > 1) {
  await client.deleteAttribute(key, null, { currentAttribute: name(old) });
}
console.log('names:', (await names(key)).join(', '));
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the object to delete the attribute from. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `currentAttribute` | `Item \| Attributes \| { toItem(): Item }` | *Current Attribute*: the attribute and value to delete. The item of one attribute. |
| `attributeReference` | `Item \| { toItem(): Item }` | *Attribute Reference*: the attribute to delete, with all its values. An item with tag `Tag.ATTRIBUTE_REFERENCE`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the object. |

## What can go wrong

- **The object does not have it**: it is an error, not a success.
- **Every object needs it**: what KMIP requires of an object (its *State*, its *Object Type*...) is not removed.

## Related

[Add Attribute](add-attribute.md), [Modify Attribute](modify-attribute.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
