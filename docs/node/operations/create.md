# Create (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

The server generates a symmetric key or a *Secret Data*, stores it and
answers with its *Unique Identifier*. The key never has to leave the
server: what is used afterwards is the identifier.

The attributes say what is made (*Cryptographic Algorithm*,
*Cryptographic Length*) and what it may be used for (*Cryptographic
Usage Mask*). A key is made in the state Pre-Active, unless the request
gives an *Activation Date* that has come; it has to be Active to be used.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.create` |
| Request | `CreateRequest` |
| Response | `CreateResponse` |

<!-- /generated -->

## Basic example

Makes an AES key of 256 bits that encrypts and decrypts. `createAesKey`
is a [shortcut](../shortcuts.md) of *Create*.

```ts
import { CryptographicUsageMask } from 'kmipkit';

const created = await client.createAesKey(256, {
  name: 'invoices-2026',
  usage: CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
});
console.log('new key:', created.uniqueIdentifier);
```

Keep the identifier, or the name: *Locate* finds the key by it. For another
algorithm there is `client.createSymmetricKey(algorithm, length)`.

`createAesKeyFor` and others like it say the usage by what the key is for, and
`active: true` makes it *Active* in the same request: [keys made for one
thing](../keys.md#keys-made-for-one-thing).

## Advanced example

A key that can be used at once and that never leaves the server. It is the
full request, with every attribute by hand: *Activation Date* (now),
*Sensitive* and *Extractable*.

```ts
import {
  Attributes,
  createRequest,
  CryptographicAlgorithm,
  CryptographicUsageMask,
  ObjectType,
  State,
  Tag,
} from 'kmipkit';

const request = createRequest(ObjectType.SYMMETRIC_KEY, {
  attributes: new Attributes()
    .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
    .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
    .addName('payments-2026')
    .addUsage(CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT)
    .addDateTime(Tag.ACTIVATION_DATE, Math.floor(Date.now() / 1000))
    .addBoolean(Tag.SENSITIVE, true) // never given in the clear
    .addBoolean(Tag.EXTRACTABLE, false), // never given at all, not even wrapped
});
const { uniqueIdentifier } = await client.send(request);

const read = await client.getAttributes(uniqueIdentifier, {
  attributeReferences: [Tag.STATE],
});
if (read.attributes.get(Tag.STATE)?.getEnumeration() === State.ACTIVE) {
  console.log(uniqueIdentifier, 'is ready to encrypt');
}
```

For a key that can leave the server, but only wrapped by another key, give
*Sensitive* alone. If the clock of the server is behind yours, the key is
Pre-Active until its clock reaches the date.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `objectType` | `ObjectType` | **Required.** *Object Type*: what to create. Values of `ObjectType`. |
| `attributes` | `Attributes` | *Attributes* of the new object (algorithm, length, usage, name...). |
| `protectionStorageMasks` | `readonly number[]` | *Protection Storage Masks*: the acceptable ways of protecting the object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `objectType` | `ObjectType` | *Object Type* of the object created. Values of `ObjectType`. |
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the object created. |

## What can go wrong

- **The key cannot be used**: it is still Pre-Active. Send *Activate*, or give an *Activation Date* when making it.
- **An operation with the key is refused**: its *Cryptographic Usage Mask* does not allow it. The mask is given when the key is made: KMIP does not let a client change it.
- **The server refuses the algorithm or the length.** Ask it what it supports with *Query*.
- **The name is taken**: KMIP wants each *Name* to be of one object in a server.

## Related

[Activate](activate.md), [Get](get.md), [Encrypt](encrypt.md), [Create Key Pair](create-key-pair.md), [Register](register.md).

<!-- /generated -->
