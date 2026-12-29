# Join Split Key (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

The request has the identifiers of the parts, at least as many as the
*Split Key Threshold*, and the type of the object they make. The server
rebuilds it, stores it as a new object and answers with its identifier.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.joinSplitKey` |
| Request | `JoinSplitKeyRequest` |
| Response | `JoinSplitKeyResponse` |

<!-- /generated -->

## Basic example

Rebuilds an AES key from its parts. `parts` are the identifiers that
*Create Split Key* returned.

```ts
import type { Identifier } from 'kmipkit';
import { Attributes, CryptographicAlgorithm, ObjectType, Tag } from 'kmipkit';

async function joinAesKey(parts: Identifier[]): Promise<Identifier> {
  const joined = await client.joinSplitKey({
    objectType: ObjectType.SYMMETRIC_KEY,
    uniqueIdentifiers: parts,
    attributes: new Attributes()
      .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
      .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256),
  });
  return joined.uniqueIdentifier;
}
```

The result is a new object, with an identifier of its own. The parts stay on
the server.

## Advanced example

Recovers a seed that was split, stores it as a *Secret Data* with a name,
and then destroys the parts. The order matters: the parts are destroyed only
when the new object is on the server and can be found.

```ts
import type { Identifier } from 'kmipkit';
import {
  Attributes,
  CryptographicUsageMask,
  ObjectType,
  revocationReason,
  RevocationReasonCode,
  SecretDataType,
} from 'kmipkit';

async function recoverSeed(
  allParts: Identifier[],
  threshold: number,
  name: string,
): Promise<Identifier> {
  const joined = await client.joinSplitKey({
    objectType: ObjectType.SECRET_DATA,
    uniqueIdentifiers: allParts.slice(0, threshold), // any of them, as many as the threshold
    secretDataType: SecretDataType.SEED,
    attributes: new Attributes()
      .addName(name)
      .addUsage(CryptographicUsageMask.DERIVE_KEY),
  });
  const seed = joined.uniqueIdentifier;

  const found = (await client.locate({ name })).uniqueIdentifiers ?? [];
  if (!found.map(String).includes(String(seed))) {
    throw new Error(`${String(seed)} was not found: the parts are kept`);
  }
  const reason = revocationReason(RevocationReasonCode.SUPERSEDED, `joined in ${String(seed)}`);
  for (const part of allParts) {
    await client.retire(part, reason); // revokes it if it is Active, then destroys it
  }
  return seed;
}
```

Keep the parts instead if the seed will be taken out of the server again
after its use.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `objectType` | `ObjectType` | **Required.** *Object Type* to create from the parts. Values of `ObjectType`. |
| `uniqueIdentifiers` | `readonly Identifier[]` | *Unique Identifier* of each part to join; at least the threshold. |
| `secretDataType` | `SecretDataType` | *Secret Data Type*, when the parts form secret data. Values of `SecretDataType`; 0 if absent. |
| `attributes` | `Attributes` | *Attributes* of the new object. |
| `protectionStorageMasks` | `readonly number[]` | *Protection Storage Masks*: the acceptable ways of protecting the new object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the new object. |

## What can go wrong

- **Not enough parts**: fewer than the threshold.
- **Parts of different keys**: they are combined only with those made together.
- **The parts have to be on the server**: one that is kept elsewhere is stored first with *Register*.

## Related

[Create Split Key](create-split-key.md), [Register](register.md), [Get](get.md).

<!-- /generated -->
