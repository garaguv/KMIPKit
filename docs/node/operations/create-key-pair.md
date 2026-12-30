# Create Key Pair (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

The server generates a key pair, stores both keys as two objects and
answers with both identifiers. Each key has a *Link* to the other.

Attributes are given for both at once (*Common Attributes*) or for each
one: the *Cryptographic Usage Mask* is usually different (*Sign* for the
private key, *Verify* for the public one), and what is given for one key
wins over what is common.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.createKeyPair` |
| Request | `CreateKeyPairRequest` |
| Response | `CreateKeyPairResponse` |

<!-- /generated -->

## Basic example

Makes an RSA pair of 3072 bits: the private key signs and the public key
verifies.

```ts
import { CryptographicAlgorithm, CryptographicUsageMask } from 'kmipkit';

const pair = await client.createKeyPair(CryptographicAlgorithm.RSA, 3072, {
  usage: [CryptographicUsageMask.SIGN, CryptographicUsageMask.VERIFY],
});
console.log('private key:', pair.privateKeyUniqueIdentifier);
console.log('public key:', pair.publicKeyUniqueIdentifier);
```

`usage` has two masks: the one of the private key, then the one of the
public key.

`createEcKeyPair` and others like it say the usage by what the key is for, and
`active: true` makes it *Active* in the same request: [keys made for one
thing](../keys.md#keys-made-for-one-thing).

## Advanced example

A pair on the elliptic curve P-256, with a name for each key, so that
*Locate* finds one or the other. The curve goes in the *Cryptographic Domain
Parameters*, which are common to both keys.

```ts
import {
  Attributes,
  CryptographicAlgorithm,
  cryptographicDomainParameters,
  CryptographicUsageMask,
  RecommendedCurve,
} from 'kmipkit';

const curve = cryptographicDomainParameters({
  recommendedCurve: RecommendedCurve.P_256,
});
const pair = await client.createKeyPair(CryptographicAlgorithm.EC, 256, {
  commonAttributes: new Attributes(curve),
  name: ['orders-signing-private', 'orders-signing-public'],
  usage: [CryptographicUsageMask.SIGN, CryptographicUsageMask.VERIFY],
});

// Two objects: each one is activated on its own.
for (const identifier of [
  pair.privateKeyUniqueIdentifier,
  pair.publicKeyUniqueIdentifier,
]) {
  await client.activate(identifier);
}

const found =
  (await client.locate({ name: 'orders-signing-public' })).uniqueIdentifiers ?? [];
console.log('public key:', ...found);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `commonAttributes` | `Attributes` | *Common Attributes*: for both keys. |
| `privateKeyAttributes` | `Attributes` | *Private Key Attributes*. |
| `publicKeyAttributes` | `Attributes` | *Public Key Attributes*. |
| `commonProtectionStorageMasks` | `readonly number[]` | *Common Protection Storage Masks*: acceptable storage protections for both keys. |
| `privateProtectionStorageMasks` | `readonly number[]` | *Private Protection Storage Masks*. |
| `publicProtectionStorageMasks` | `readonly number[]` | *Public Protection Storage Masks*. |
| `seed` | `Uint8Array` | *Seed* to generate the keys from, for algorithms that allow it. KMIP 3.0. |

## The response

| Field | Type | What it is |
|---|---|---|
| `privateKeyUniqueIdentifier` | `Identifier` | *Private Key Unique Identifier* of the new private key. |
| `publicKeyUniqueIdentifier` | `Identifier` | *Public Key Unique Identifier* of the new public key. |

## What can go wrong

- **A mask that asks too much**: a private key that signs and a public key that verifies each have their own *Cryptographic Usage Mask*: one mask for both asks each key for what the other does.
- **An elliptic curve is missing**: with EC keys, give the *Recommended Curve* in the *Cryptographic Domain Parameters*. Eviden KMS (formerly Cosmian KMS) 5.30.0 gives an X25519 key for EC with the length 256 and no curve.
- **Neither key can be used yet**: both are made Pre-Active, and each is activated on its own.

## Related

[Activate](activate.md), [Sign](sign.md), [Signature Verify](signature-verify.md), [Certify](certify.md), [Re-key Key Pair](re-key-key-pair.md).

<!-- /generated -->
