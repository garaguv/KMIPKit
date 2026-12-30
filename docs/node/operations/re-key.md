# Re-key (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

The server makes a new key with the attributes of the old one, its
*Name* included, and links each to the other. What looks the key up by
name finds the new one from then on.

The old key is not destroyed: it is what decrypts the data it encrypted.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.reKey` |
| Request | `ReKeyRequest` |
| Response | `ReKeyResponse` |

<!-- /generated -->

## Basic example

Replaces a key with a new one that has the same attributes.

```ts
const replaced = await client.reKey(key);
console.log('old key:', key);
console.log('new key:', replaced.uniqueIdentifier);
```

The *Name* moves to the new key, so a program that finds the key by its name
gets the new one. Keep the old key to decrypt what it encrypted.

## Advanced example

Prepares the change of a key one week before. With *Offset*, the new key
becomes Active by itself after that time, and the program follows the
*Link* of the old key to find its replacement.

```ts
import { Item, LinkType } from 'kmipkit';

/** The key that replaces this one, if there is one. */
async function replacementOf(identifier: string): Promise<string | undefined> {
  const wanted = Item.linkTag(LinkType.REPLACEMENT_OBJECT_LINK, client.version);
  const { attributes } = await client.getAttributes(identifier, {
    attributeReferences: [wanted],
  });
  // In 2.x, a Link may be of another type.
  return [...attributes]
    .map((attribute) => attribute.asLink())
    .find((link) => link?.linkType === LinkType.REPLACEMENT_OBJECT_LINK)?.linkedObject;
}

await client.reKey(key, { offset: 7 * 24 * 60 * 60 }); // seconds
console.log(key, 'will be replaced by', await replacementOf(key));
```

*Offset* counts from the moment the new key is made (its *Initial Date*).
Until the week passes the new key is Pre-Active, and the old one is the one
to encrypt with.
Some servers leave the old key Deactivated after the Re-key, also with an
*Offset* (Eviden KMS 5.30.0, formerly Cosmian KMS, does): with them no key is Active until the
*Offset* passes.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the key to replace. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `offset` | `number` | *Offset*: seconds between the *Initial Date* and the *Activation Date* of the new key. |
| `attributes` | `Attributes` | *Attributes* for the new key that differ from the old one. |
| `protectionStorageMasks` | `readonly number[]` | *Protection Storage Masks*: the acceptable ways of protecting the new object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the new key. |

## What can go wrong

- **Old data is still under the old key**: keep it until that data is encrypted again. *Re-key* does not do it.
- **The new key may not be Active**: its dates are those of the old key moved by the *Offset*. Look at its *State* before using it.
- **Only once for each key**: the next time, the one to replace is the new key.

## Related

[Re-key Key Pair](re-key-key-pair.md), [Activate](activate.md), [Revoke](revoke.md), [Locate](locate.md).

<!-- /generated -->
