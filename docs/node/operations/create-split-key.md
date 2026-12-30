# Create Split Key (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

The server makes a key and splits it into parts, each an object of its
own, of which a number (the *Split Key Threshold*) rebuilds it. If the
request names a key, that key is split instead.

It is for keys nobody should be able to use alone: each part is given to
a different person or server.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.createSplitKey` |
| Request | `CreateSplitKeyRequest` |
| Response | `CreateSplitKeyResponse` |

<!-- /generated -->

## Basic example

Makes a new AES key in three parts. With XOR, all three are needed to
rebuild it.

```ts
import {
  Attributes,
  CryptographicAlgorithm,
  ObjectType,
  SplitKeyMethod,
  Tag,
} from 'kmipkit';

const created = await client.createSplitKey({
  objectType: ObjectType.SPLIT_KEY,
  splitKeyParts: 3,
  splitKeyThreshold: 3,
  splitKeyMethod: SplitKeyMethod.XOR,
  attributes: new Attributes()
    .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
    .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256),
});
for (const part of created.uniqueIdentifiers ?? []) {
  console.log('part:', part);
}
```

The answer has the parts only. The whole key is not an object of the server
until the parts are joined ([Join Split Key](join-split-key.md)).

## Advanced example

Splits a key the server already has, so that any two of three people can
recover it. One of them can be away, and none of them can do it alone.

```ts
import {
  Attributes,
  CryptographicAlgorithm,
  ObjectType,
  SplitKeyMethod,
  Tag,
} from 'kmipkit';

/** The person who keeps each part, and its identifier. */
async function splitFor(
  keyId: string,
  people: string[],
  threshold: number,
): Promise<[person: string, part: string][]> {
  const created = await client.createSplitKey({
    objectType: ObjectType.SPLIT_KEY,
    uniqueIdentifier: keyId,
    splitKeyParts: people.length,
    splitKeyThreshold: threshold,
    splitKeyMethod: SplitKeyMethod.POLYNOMIAL_SHARING_GF_2_8,
    attributes: new Attributes()
      .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
      .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256),
  });
  const parts = created.uniqueIdentifiers ?? [];
  if (parts.length !== people.length)
    throw new Error(`${parts.length} parts came back`);
  return people.map((person, index) => [person, String(parts[index])]);
}

for (const [person, part] of await splitFor(key, ['ana', 'luis', 'marta'], 2)) {
  console.log(`${person} keeps ${part}`);
}
```

The algorithm and the length are those of the key that is split. The server
still has that key: take it out of use when the parts have been handed out,
if nobody should have it whole.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `objectType` | `ObjectType` | **Required.** *Object Type* to create: a split key. Values of `ObjectType`. |
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the key to split; a new key is generated if absent. |
| `splitKeyParts` | `number` | **Required.** *Split Key Parts*: how many parts. |
| `splitKeyThreshold` | `number` | **Required.** *Split Key Threshold*: how many parts rebuild the key. |
| `splitKeyMethod` | `SplitKeyMethod` | **Required.** *Split Key Method*. Values of `SplitKeyMethod`. |
| `primeFieldSize` | `Uint8Array` | *Prime Field Size*, a big integer, for the methods that use one. |
| `attributes` | `Attributes` | *Attributes* of the parts. |
| `protectionStorageMasks` | `readonly number[]` | *Protection Storage Masks*: the acceptable ways of protecting the new object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifiers` | `readonly Identifier[] \| null` | *Unique Identifier* of each part created. |

## What can go wrong

- **The threshold and the method do not agree**: with XOR every part is needed, so the threshold is the number of parts.
- **The method is not supported**: Eviden KMS (formerly Cosmian KMS) 5.30.0 has XOR alone.
- **The original key is still there**: splitting a key does not destroy it.

## Related

[Join Split Key](join-split-key.md), [Create](create.md), [Get](get.md).

<!-- /generated -->
