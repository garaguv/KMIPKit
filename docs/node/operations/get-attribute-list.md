# Get Attribute List (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

The names alone. To know the values too, *Get Attributes* without a list
does both in one request.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.getAttributeList` |
| Request | `GetAttributeListRequest` |
| Response | `GetAttributeListResponse` |

<!-- /generated -->

## Basic example

Prints which attributes a key has, without their values.

```ts
import { tagName } from 'kmipkit';

const listed = await client.getAttributeList({ uniqueIdentifier: key });
for (const reference of listed.attributeReferences ?? []) {
  const tag = reference.getEnumeration();
  // A vendor attribute is named by a structure, not by a tag.
  console.log(tag === null ? reference.describe() : (tagName(tag) ?? tag.toString(16)));
}
```

## Advanced example

Gives a contact to the keys that have none, and does not touch those that
have one. The list is enough to decide: the values are not read.

```ts
import { Attributes, type Identifier, Item, ObjectType, Tag } from 'kmipkit';

async function attributeTags(identifier: Identifier): Promise<Set<number | null>> {
  const listed = await client.getAttributeList({ uniqueIdentifier: identifier });
  return new Set(listed.attributeReferences?.map((each) => each.getEnumeration()));
}

const keys = new Attributes().addEnumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY);
const { uniqueIdentifiers } = await client.locate({ attributes: keys });
for (const identifier of uniqueIdentifiers ?? []) {
  if (!(await attributeTags(identifier)).has(Tag.CONTACT_INFORMATION)) {
    const contact = Item.text(Tag.CONTACT_INFORMATION, 'security@example.com');
    await client.addAttribute(identifier, contact);
    console.log('contact added to', identifier);
  }
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the object whose attributes are listed. Absent, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the object. |
| `attributeReferences` | `readonly Item[] \| null` | *Attribute Reference*: the attributes the object has. Items with tag `Tag.ATTRIBUTE_REFERENCE`. |

## What can go wrong

- **An attribute of a vendor** comes as a reference with the vendor's name, not as one of KMIP's.

## Related

[Get Attributes](get-attributes.md).

<!-- /generated -->
