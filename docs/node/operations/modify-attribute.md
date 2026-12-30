# Modify Attribute (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

The request has the new value and, if the attribute has several, the
current one, which says which of them is changed.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.modifyAttribute` |
| Request | `ModifyAttributeRequest` |
| Response | `ModifyAttributeResponse` |

<!-- /generated -->

## Basic example

Changes the contact of a key, which has one value.

```ts
import { Item, Tag } from 'kmipkit';

await client.modifyAttribute(
  key,
  Item.text(Tag.CONTACT_INFORMATION, 'keys@example.com'),
);
console.log('contact changed');
```

The attribute has to exist. To write it whether it exists or not, use
[*Set Attribute*](set-attribute.md).

## Advanced example

Renames a key that has several names. The request says which of the names is
replaced, and the others stay.

```ts
import { name, ResultReason, ServerError } from 'kmipkit';

/** false if the key did not have the old name. */
async function rename(identifier: string, from: string, to: string): Promise<boolean> {
  try {
    await client.modifyAttribute(identifier, name(to), {
      currentAttribute: name(from),
    });
    return true;
  } catch (error) {
    if (!(error instanceof ServerError)) throw error;
    if (error.resultReason !== ResultReason.ATTRIBUTE_INSTANCE_NOT_FOUND) throw error;
    return false;
  }
}

const renamed = await rename(key, 'invoices-2026', 'invoices-2026-old');
console.log(renamed ? 'renamed' : 'it had another name');
```

If another program renamed the key first, nothing is changed and the
function returns `false`.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the object to modify. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `currentAttribute` | `Item \| Attributes \| { toItem(): Item }` | *Current Attribute*: the value to replace, needed when the attribute has several. The item of one attribute. |
| `newAttribute` | `Item \| Attributes \| { toItem(): Item }` | **Required.** *New Attribute*: the new value. The item of one attribute. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the object. |

## What can go wrong

- **The object does not have the attribute**: use *Add Attribute* or *Set Attribute*.
- **It has several values and none was named**: give the current one.
- **The current value does not match**: it has to be written exactly as the server has it. Read it first.

## Related

[Set Attribute](set-attribute.md), [Add Attribute](add-attribute.md), [Delete Attribute](delete-attribute.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
