# Get Attributes (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

With a list of attributes, it returns those the object has; without it,
all of them. An attribute the object does not have is missing from the
answer, and that is not an error.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.getAttributes` |
| Request | `GetAttributesRequest` |
| Response | `GetAttributesResponse` |

<!-- /generated -->

## Basic example

Reads some attributes of a key, each by its tag.

```ts
import { Tag, valueName } from 'kmipkit';

const wanted = [Tag.NAME, Tag.STATE, Tag.CRYPTOGRAPHIC_LENGTH];
const attributes = (await client.getAttributes(key, { attributeReferences: wanted }))
  .attributes;

console.log('name:', attributes.name);
const state = attributes.get(Tag.STATE);
if (state !== null) {
  console.log('state:', valueName(Tag.STATE, state.getEnumeration() ?? 0));
}
const length = attributes.get(Tag.CRYPTOGRAPHIC_LENGTH);
if (length !== null) {
  console.log('length:', length.getInteger());
}
```

An attribute that the object does not have is absent from the answer: `get`
returns `null`. `client.getAttributes` takes tags and items; a
`GetAttributesRequest` made by the program takes items only (*Attribute
Reference*, as in the advanced example).

## Advanced example

Reads all of them, for an inventory, and then one attribute of your own (a
vendor attribute), which is asked for by its vendor and its name.

```ts
import { Item, Tag } from 'kmipkit';

// Without references, the answer has every attribute.
const everything = (await client.getAttributes(key)).attributes;
console.log(everything.length, 'attributes');
for (const attribute of everything) {
  console.log(attribute.describe());
}

const costCenter = Item.structure(
  Tag.ATTRIBUTE_REFERENCE,
  Item.text(Tag.VENDOR_IDENTIFICATION, 'example'),
  Item.text(Tag.ATTRIBUTE_NAME, 'Cost Center'),
);
const answer = await client.getAttributes(key, { attributeReferences: [costCenter] });
const own = answer.attributes.get(Tag.ATTRIBUTE);
const value = own !== null ? own.child(Tag.ATTRIBUTE_VALUE) : null;
console.log('cost center:', value !== null ? value.value : 'not given');
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the object whose attributes are wanted. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `attributeReferences` | `readonly Item[]` | *Attribute Reference*: the attributes wanted; all of them if empty. Items with tag `Tag.ATTRIBUTE_REFERENCE`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the object. |
| `attributes` | `Attributes` | *Attributes*: those of the requested attributes that the object has. |

## What can go wrong

- **An attribute is missing**: the object does not have it, or the server does not support it. The answer is the same.
- **The server sends one that cannot be read**: Cosmian KMS 5.30.0 and Utimaco ESKM 8.54.9 write some attributes otherwise than KMIP defines them. The library can keep them apart instead of failing (the setting *unreadable attributes*).

## Related

[Get Attribute List](get-attribute-list.md), [Locate](locate.md), [Set Attribute](set-attribute.md), [Get](get.md).

<!-- /generated -->
