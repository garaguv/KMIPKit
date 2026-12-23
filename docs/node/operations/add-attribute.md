# Add Attribute (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

For an attribute that may have several values (a *Name*, a *Link*), it
adds another and leaves the others. For one that has a single value, it
sets it, if the object has none. It never changes an existing value.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.addAttribute` |
| Request | `AddAttributeRequest` |
| Response | `AddAttributeResponse` |

<!-- /generated -->

## Basic example

Gives a key a second name. The first one stays.

```ts
import { name } from 'kmipkit';

await client.addAttribute(key, name('invoices-archive'));

const found =
  (await client.locate({ name: 'invoices-archive' })).uniqueIdentifiers ?? [];
console.log('found by its new name:', found.map(String).includes(key));
```

## Advanced example

Adds an attribute of your own, that KMIP does not define: to which cost
center the key belongs. It has a vendor (your organization), a name and a
value, and *Locate* can find keys by it.

```ts
import { Attributes, Item, ResultReason, ServerError, Tag } from 'kmipkit';

function costCenter(code: string): Item {
  return Item.structure(
    Tag.ATTRIBUTE,
    Item.text(Tag.VENDOR_IDENTIFICATION, 'example'),
    Item.text(Tag.ATTRIBUTE_NAME, 'Cost Center'),
    Item.text(Tag.ATTRIBUTE_VALUE, code),
  );
}

try {
  await client.addAttribute(key, costCenter('ES-204'));
  const found = await client.locate({
    attributes: new Attributes(costCenter('ES-204')),
  });
  console.log((found.uniqueIdentifiers ?? []).length, 'keys of ES-204');
} catch (error) {
  if (!(error instanceof ServerError)) throw error;
  if (error.resultReason !== ResultReason.UNSUPPORTED_ATTRIBUTE) {
    throw error;
  }
  console.log('this server does not store attributes of others');
}
```

Use the same vendor and the same spelling in every program: they are what
tells one attribute from another.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the object to add the attribute to. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `newAttribute` | `Item` | **Required.** *New Attribute*: the attribute to add. The item of one attribute. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the object. |

## What can go wrong

- **The object already has it**: use *Set Attribute* or *Modify Attribute*.
- **The attribute is read-only**: the server sets it (dates, *State*, *Digest*...).

## Related

[Set Attribute](set-attribute.md), [Modify Attribute](modify-attribute.md), [Delete Attribute](delete-attribute.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
