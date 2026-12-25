# Locate (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

The server answers with the identifiers of the objects that have every
attribute given, the newest first. With no attributes, it answers with
every object this client may see.

Two values of the same date attribute are a range. A *Cryptographic
Usage Mask* matches the objects that have at least those uses.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.locate` |
| Request | `LocateRequest` |
| Response | `LocateResponse` |

<!-- /generated -->

## Basic example

Finds the objects that have a name.

```ts
const found = (await client.locate({ name: 'invoices-2026' })).uniqueIdentifiers ?? [];
if (found.length === 0) {
  console.log('there is none');
}
for (const identifier of found) {
  console.log(identifier);
}
```

## Advanced example

Lists the Active AES keys that were created between two dates, for example
to know which ones are due for a change. There may be thousands, so they are
read in pages.

```ts
import { Attributes, CryptographicAlgorithm, ObjectType, State, Tag } from 'kmipkit';

/** The identifiers, page by page: the next page is asked for when it is needed. */
async function* activeAesKeys(
  start: Date,
  end: Date,
  page = 100,
): AsyncGenerator<string> {
  const seconds = (date: Date) => Math.floor(date.getTime() / 1000);
  const wanted = new Attributes()
    .addEnumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY)
    .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
    .addEnumeration(Tag.STATE, State.ACTIVE)
    .addDateTime(Tag.INITIAL_DATE, seconds(start))
    .addDateTime(Tag.INITIAL_DATE, seconds(end));
  for (let offsetItems = 0; ;) {
    const { uniqueIdentifiers } = await client.locate({
      attributes: wanted,
      maximumItems: page,
      offsetItems,
    });
    if (!uniqueIdentifiers?.length) return;
    yield* uniqueIdentifiers.map(String);
    offsetItems += uniqueIdentifiers.length;
  }
}

const year = [
  new Date('2025-01-01T00:00:00Z'),
  new Date('2026-01-01T00:00:00Z'),
] as const;
for await (const identifier of activeAesKeys(...year)) console.log(identifier);
```

It goes on until a page is empty, because a server may return fewer than it
was asked for. Do not change the objects while you read the pages (revoke
them, for example): those that are left move to other pages. Make a list
first.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `maximumItems` | `number` | *Maximum Items*: return at most this many identifiers. |
| `offsetItems` | `number` | *Offset Items*: skip this many matches first. |
| `storageStatusMask` | `number` | *Storage Status Mask*: search online objects, archived ones, destroyed ones or any combination (online only, if absent). |
| `objectGroupMember` | `ObjectGroupMember` | *Object Group Member*: which members of an object group to return. KMIP 2.x. Values of `ObjectGroupMember`; 0 if absent. |
| `objectClassMask` | `number` | *Object Class Mask*: which classes of object to search (user objects only, if absent). KMIP 3.0. |
| `attributes` | `Attributes` | *Attributes* an object must have to match; all objects match if empty. |

## The response

| Field | Type | What it is |
|---|---|---|
| `locatedItems` | `number \| null` | *Located Items*: how many objects match in total, which may be more than those returned. |
| `uniqueIdentifiers` | `readonly Identifier[] \| null` | *Unique Identifier* of each object found. |

## What can go wrong

- **Nothing found is not an error**: the answer is an empty list.
- **Not all of them**: the server may limit how many it returns. Ask for pages, with *Maximum Items* and *Offset Items*.
- **Destroyed and archived objects do not appear** unless the *Storage Status Mask* asks for them.
- **An attribute the server ignores** finds more objects than it should: check what is found before destroying it.

## Related

[Get Attributes](get-attributes.md), [Get](get.md), [Destroy](destroy.md).

<!-- /generated -->
