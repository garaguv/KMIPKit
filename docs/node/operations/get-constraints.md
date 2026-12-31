# Get Constraints (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

The answer has the *Constraints*: for some object types or groups, the
attributes a new object has to have, such as a length. KMIP does not say
if a length is the minimum or the only one allowed: ask the maker of the
server. It is new in KMIP 2.1.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `client.getConstraints` |
| Request | `GetConstraintsRequest` |
| Response | `GetConstraintsResponse` |

<!-- /generated -->

## Basic example

Prints the rules that the server applies to new objects.

```ts
const { constraints } = await client.getConstraints();
if (constraints === null || constraints.length === 0) {
  console.log('there are no rules');
} else {
  for (const rule of constraints) console.log(rule.describe());
}
```

## Advanced example

Looks at the rules before creating a key, to say what is wrong instead of
waiting for the refusal.

```ts
import { Item, KeyPurpose, ObjectType, Tag } from 'kmipkit';

function appliesTo(rule: Item, objectType: ObjectType): boolean {
  const types = rule.child(Tag.OBJECT_TYPES);
  // A rule without object types is for all of them.
  return (
    types === null || [...types].some((item) => item.getEnumeration() === objectType)
  );
}

/** The key lengths that the rules name for this type of object. */
async function lengthRules(objectType: ObjectType): Promise<number[]> {
  const { constraints } = await client.getConstraints();
  return (constraints?.children(Tag.CONSTRAINT) ?? [])
    .filter((rule) => appliesTo(rule, objectType))
    .map((rule) => rule.child(Tag.ATTRIBUTES)?.child(Tag.CRYPTOGRAPHIC_LENGTH))
    .map((length) => length?.getInteger())
    .filter((bits) => bits != null);
}

const planned = 128;
const shortest = Math.max(0, ...(await lengthRules(ObjectType.SYMMETRIC_KEY)));
if (planned < shortest) {
  console.log(
    `a key of ${planned} bits will be refused: the server asks for ${shortest}`,
  );
} else {
  console.log((await client.createAesKey(planned, KeyPurpose.ENCRYPT)).uniqueIdentifier);
}
```

This takes the length of a rule as the minimum. KMIP does not say if it is
the minimum or the only length allowed: see what your server does.

<!-- generated: reference -->

## The request

No fields.

## The response

| Field | Type | What it is |
|---|---|---|
| `constraints` | `Item \| null` | *Constraints* the server applies. An item with tag `Tag.CONSTRAINTS`. |

## What can go wrong

- **The connection is in 2.0**: the library refuses it before sending anything.
- **An empty answer**: there are none.

## Related

[Set Constraints](set-constraints.md), [Set Defaults](set-defaults.md).

<!-- /generated -->
