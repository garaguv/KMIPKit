# Create Group (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

An object that others join with a *Group Link*. It is new in KMIP 3.0,
where it takes the place of the *Object Group* attribute of 2.0 and 2.1.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.createGroup` |
| Request | `CreateGroupRequest` |
| Response | `CreateGroupResponse` |

<!-- /generated -->

## Basic example

Creates a group with a name.

```ts
import { Attributes } from 'kmipkit';

const created = await client.createGroup({
  attributes: new Attributes().addName('payments'),
});
console.log('group:', created.uniqueIdentifier);
```

## Advanced example

Puts the keys of an application in a group and lists its members. A key is
in a group when it has a *Group Link* to it.

```ts
import type { Identifier } from 'kmipkit';
import { Attributes, Item, ObjectType, Tag } from 'kmipkit';

async function groupKeys(groupName: string, keys: Identifier[]): Promise<string> {
  const created = await client.createGroup({
    attributes: new Attributes().addName(groupName),
  });
  const group = String(created.uniqueIdentifier);
  for (const identifier of keys) {
    await client.addAttribute(identifier, Item.reference(Tag.GROUP_LINK, group));
  }
  return group;
}

async function members(group: string): Promise<readonly Identifier[]> {
  const wanted = new Attributes()
    .addEnumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY)
    .addItem(Item.reference(Tag.GROUP_LINK, group));
  return (await client.locate({ attributes: wanted })).uniqueIdentifiers ?? [];
}

const payments = await groupKeys('payments', [key, wrappingKey]);
for (const identifier of await members(payments)) {
  console.log(String(identifier));
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `attributes` | `Attributes` | *Attributes* of the new object. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the new object. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything. There, give the objects an *Object Group*.
- **The server refuses**: making groups may be for administrators.

## Related

[Create User](create-user.md), [Create Credential](create-credential.md), [Add Attribute](add-attribute.md).

<!-- /generated -->
