# Set Constraints (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

From then on the server refuses what does not keep to them: a key of a
length that is not allowed, for example. The request has all of them,
not only the ones that change; without any, there are no constraints.
It is new in KMIP 2.1.

> [!WARNING]
> **It is for the whole server**, not for this client, and it replaces them all:
> those not in the request are gone. Read the current ones first with
> *Get Constraints*.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `client.setConstraints` |
| Request | `SetConstraintsRequest` |
| Response | `SetConstraintsResponse` |

<!-- /generated -->

## Basic example

Asks for 256 bits in every new symmetric key. This is for an administrator:
the rules are for all the clients of the server.

```ts
import { Item, ObjectType, Tag } from 'kmipkit';

const rule = Item.structure(
  Tag.CONSTRAINT,
  Item.structure(
    Tag.OBJECT_TYPES,
    Item.enumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY),
  ),
  Item.structure(Tag.ATTRIBUTES, Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)),
);
await client.setConstraints({ constraints: Item.structure(Tag.CONSTRAINTS, rule) });
```

The rules in the request replace all the ones the server had. KMIP does not
say if the length is the minimum or the only one allowed: see what your
server does.

## Advanced example

Changes one rule and keeps the rest: it reads them all, replaces the one
for symmetric keys and writes them back. The second function removes them.

```ts
import { Item, ObjectType, Tag } from 'kmipkit';

/** Whether the rule is for this type of object and for no other. */
function isFor(rule: Item, objectType: ObjectType): boolean {
  const types = [...(rule.child(Tag.OBJECT_TYPES) ?? [])];
  return types.length === 1 && types[0].getEnumeration() === objectType;
}

async function setSymmetricRule(attributes: Item): Promise<void> {
  const { constraints } = await client.getConstraints();
  const others = (constraints?.children(Tag.CONSTRAINT) ?? []).filter(
    (rule) => !isFor(rule, ObjectType.SYMMETRIC_KEY),
  );
  const types = Item.structure(
    Tag.OBJECT_TYPES,
    Item.enumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY),
  );
  const added = Item.structure(Tag.CONSTRAINT, types, attributes);
  await client.setConstraints({
    constraints: Item.structure(Tag.CONSTRAINTS, ...others, added),
  });
}

async function removeAllRules(): Promise<void> {
  await client.setConstraints({ constraints: Item.structure(Tag.CONSTRAINTS) });
}

await setSymmetricRule(
  Item.structure(Tag.ATTRIBUTES, Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)),
);
```

Nobody else should change the rules between the reading and the writing: what
they wrote would be lost, because KMIP has no way to lock them.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `constraints` | `Item \| Given<types.Constraints>` | *Constraints* to apply from now on. An item with tag `Tag.CONSTRAINTS`. |

## The response

No fields.

## What can go wrong

- **The server refuses**: expect to need an administrator's permission.
- **The connection is in 2.0**: the library refuses it before sending anything.

## Related

[Get Constraints](get-constraints.md), [Set Defaults](set-defaults.md).

<!-- /generated -->
