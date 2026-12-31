# Set Defaults (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

For example, a length of 256 for every AES key that is made without one.
The request has all of them, by object type; without any, there are no
defaults. *Query* reads them (*Query Defaults Information*). It is new
in KMIP 2.1.

> [!WARNING]
> **It is for the whole server**, not for this client, and it replaces them all:
> those not in the request are gone. Read the current ones first with *Query*.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `client.setDefaults` |
| Request | `SetDefaultsRequest` |
| Response | `SetDefaultsResponse` |

<!-- /generated -->

## Basic example

From now on, a symmetric key that is asked for without a length has 256 bits.
This is for an administrator: it is for all the clients of the server.

```ts
import { Item, ObjectType, Tag } from 'kmipkit';

const defaults = Item.structure(
  Tag.OBJECT_DEFAULTS,
  Item.enumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY),
  Item.structure(Tag.ATTRIBUTES, Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)),
);
await client.setDefaults({
  defaultsInformation: Item.structure(Tag.DEFAULTS_INFORMATION, defaults),
});
```

It replaces all the defaults there were. Without `defaultsInformation`, it
removes them.

## Advanced example

Adds the defaults of one type of object and keeps those of the others.
*Query* reads the current ones; there is no other operation that does.

```ts
import { CryptographicAlgorithm, Item, ObjectType, QueryFunction, Tag } from 'kmipkit';

async function setDefaultsOf(objectType: ObjectType, attributes: Item): Promise<void> {
  const { defaultsInformation } = await client.query({
    queryFunctions: [QueryFunction.QUERY_DEFAULTS_INFORMATION],
  });
  const kept = (defaultsInformation?.children(Tag.OBJECT_DEFAULTS) ?? []).filter(
    (defaults) => defaults.child(Tag.OBJECT_TYPE)?.getEnumeration() !== objectType,
  );
  const added = Item.structure(
    Tag.OBJECT_DEFAULTS,
    Item.enumeration(Tag.OBJECT_TYPE, objectType),
    attributes,
  );
  await client.setDefaults({
    defaultsInformation: Item.structure(Tag.DEFAULTS_INFORMATION, ...kept, added),
  });
}

await setDefaultsOf(
  ObjectType.SYMMETRIC_KEY,
  Item.structure(
    Tag.ATTRIBUTES,
    Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES),
    Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256),
  ),
);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `defaultsInformation` | `Item \| Given<types.DefaultsInformation>` | *Defaults Information*: the new defaults. If absent, the server removes every default it had. An item with tag `Tag.DEFAULTS_INFORMATION`. |

## The response

No fields.

## What can go wrong

- **The server refuses**: expect to need an administrator's permission.
- **The connection is in 2.0**: the library refuses it before sending anything.

## Related

[Set Constraints](set-constraints.md), [Query](query.md).

<!-- /generated -->
