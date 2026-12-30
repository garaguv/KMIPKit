# Archive (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

The client says that, for its part, the object need not be at hand. When
it is moved, and where, is the server's decision. An archived object
is brought back with *Recover* before it is used.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.archive` |
| Request | `ArchiveRequest` |
| Response | `ArchiveResponse` |

<!-- /generated -->

## Basic example

Moves to the archive a key that is seldom needed.

```ts
const archived = await client.archive({ uniqueIdentifier: key });
console.log(archived.uniqueIdentifier, 'is in the archive');
```

## Advanced example

Lists what is in the archive. *Locate* looks only at the objects that are on
line unless the request says otherwise, with *Storage Status Mask*.

```ts
import { Attributes, ObjectType, StorageStatusMask, Tag } from 'kmipkit';

await client.archive({ uniqueIdentifier: key });

const keys = new Attributes().addEnumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY);
const archived = await client.locate({
  attributes: keys,
  storageStatusMask: StorageStatusMask.ARCHIVAL_STORAGE,
});
for (const identifier of archived.uniqueIdentifiers ?? []) {
  console.log('archived:', identifier);
}

// Both places at once, when it does not matter where the key is.
const everywhere = await client.locate({
  name: 'invoices-2019',
  storageStatusMask:
    StorageStatusMask.ON_LINE_STORAGE | StorageStatusMask.ARCHIVAL_STORAGE,
});
console.log((everywhere.uniqueIdentifiers ?? []).length, 'with that name');
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the object to archive. Absent, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the object. |

## What can go wrong

- **Nothing seems to change**: the server may archive it later, or never.
- **Later operations fail**: an archived object is not found by *Locate*, unless asked for, nor returned by *Get*.
- **Not every server has it**: Eviden KMS (formerly Cosmian KMS) 5.30.0 does not. *Query* lists the operations of a server.

## Related

[Recover](recover.md), [Locate](locate.md), [Destroy](destroy.md).

<!-- /generated -->
