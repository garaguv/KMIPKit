# Derive Key (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

The server computes a new key from one or more objects it holds, with a
*Derivation Method* (PBKDF2, HKDF, HMAC, a hash, encryption...), stores
it and answers with its identifier. Neither the base nor the result
leaves the server.

The same base and the same parameters give the same key, so the
parameters (salt, iterations, derivation data) are what to keep if it
has to be derived again.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.deriveKey` |
| Request | `DeriveKeyRequest` |
| Response | `DeriveKeyResponse` |

<!-- /generated -->

## Basic example

Makes an AES key from a password with PBKDF2. The password is a *Secret
Data* that the server already has ([*Register*](register.md)), Active and
with the usage *Derive Key*.

```ts
import type { Identifier } from 'kmipkit';
import {
  Attributes,
  CryptographicAlgorithm,
  cryptographicParameters,
  DerivationMethod,
  HashingAlgorithm,
  Item,
  ObjectType,
  Tag,
} from 'kmipkit';

async function keyFromPassword(passwordId: Identifier, salt: Buffer): Promise<Identifier> {
  const parameters = Item.structure(
    Tag.DERIVATION_PARAMETERS,
    cryptographicParameters({ hashingAlgorithm: HashingAlgorithm.SHA_256 }),
    Item.bytes(Tag.SALT, salt),
    Item.integer(Tag.ITERATION_COUNT, 600_000),
  );
  const derived = await client.deriveKey({
    objectType: ObjectType.SYMMETRIC_KEY,
    uniqueIdentifiers: [passwordId],
    derivationMethod: DerivationMethod.PBKDF2,
    derivationParameters: parameters,
    attributes: new Attributes()
      .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
      .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256),
  });
  return derived.uniqueIdentifier;
}
```

Make the salt once, with `randomBytes(16)` of `node:crypto`, and keep it. It is not a secret,
but without it the same key cannot be derived again.

## Advanced example

One key for each customer, all from one master key, with HKDF. The server
keeps the keys, and the program has nothing to store: the name of the
customer is enough to find the key or to make it.

```ts
import type { Identifier } from 'kmipkit';
import {
  Attributes,
  CryptographicAlgorithm,
  cryptographicParameters,
  CryptographicUsageMask,
  DerivationMethod,
  HashingAlgorithm,
  Item,
  ObjectType,
  Tag,
} from 'kmipkit';

async function customerKey(masterId: Identifier, customer: string): Promise<Identifier> {
  const name = `customer-${customer}`;
  const found = (await client.locate({ name })).uniqueIdentifiers ?? [];
  if (found[0] !== undefined) {
    return found[0];
  }
  const parameters = Item.structure(
    Tag.DERIVATION_PARAMETERS,
    cryptographicParameters({ hashingAlgorithm: HashingAlgorithm.SHA_256 }),
    // What makes the key of each customer different.
    Item.bytes(Tag.DERIVATION_DATA, Buffer.from(name)),
  );
  const derived = await client.deriveKey({
    objectType: ObjectType.SYMMETRIC_KEY,
    uniqueIdentifiers: [masterId],
    derivationMethod: DerivationMethod.HKDF,
    derivationParameters: parameters,
    attributes: new Attributes()
      .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
      .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
      .addName(name)
      .addUsage(CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT),
  });
  await client.activate(derived.uniqueIdentifier);
  return derived.uniqueIdentifier;
}
```

The master key needs the usage *Derive Key* and has to be Active. If the key
of a customer is lost, the same call makes it again, with the same bytes.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `objectType` | `ObjectType` | **Required.** *Object Type* to create: a symmetric key or secret data. Values of `ObjectType`. |
| `uniqueIdentifiers` | `readonly Identifier[]` | *Unique Identifier* of each object to derive from; at least one. |
| `derivationMethod` | `DerivationMethod` | **Required.** *Derivation Method*. Values of `DerivationMethod`. |
| `derivationParameters` | `Item \| Given<types.DerivationParameters>` | **Required.** *Derivation Parameters*. An item with tag `Tag.DERIVATION_PARAMETERS`. |
| `attributes` | `Attributes` | *Attributes* of the new object; its length must be among them. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the new object. |

## What can go wrong

- **The base object is refused**: its *Cryptographic Usage Mask* does not have *Derive Key*.
- **The length is missing**: the attributes of the new object have to give its *Cryptographic Length*, and its algorithm if it is a symmetric key.
- **The method is not supported**: Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9 and PQCToday KMIP 0.17.0 all have PBKDF2, HASH and HMAC; of the three, only Eviden KMS has HKDF.

## Related

[Create](create.md), [Encrypt](encrypt.md), [Hash](hash.md), [MAC](mac.md).

<!-- /generated -->
