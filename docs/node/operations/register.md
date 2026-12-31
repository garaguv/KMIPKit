# Register (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

For a key, a certificate, a secret or any other object made elsewhere:
the request has the object itself and its attributes, and the answer its
*Unique Identifier*. From then on it is an object of the server like one
made by *Create*.

The server gives the identifier. To keep the one the object had in
another server, with every attribute as it was, use *Import*.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.register` |
| Request | `RegisterRequest` |
| Response | `RegisterResponse` |

<!-- /generated -->

## Basic example

Stores an AES key that the program already has. `material` is the key: 16,
24 or 32 bytes.

```ts
import type { Identifier } from 'kmipkit';
import {
  CryptographicAlgorithm,
  CryptographicUsageMask,
  KeyFormatType,
  symmetricKey,
} from 'kmipkit';

async function storeKey(material: Buffer, name: string): Promise<Identifier> {
  const bits = material.length * 8;
  const block = {
    keyFormatType: KeyFormatType.RAW,
    keyMaterial: material,
    cryptographicAlgorithm: CryptographicAlgorithm.AES,
    cryptographicLength: bits,
  };
  const registered = await client.register(symmetricKey(block), {
    name,
    usage: CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
  });
  return registered.uniqueIdentifier;
}
```

`register` reads the *Object Type* from the object. Like a key made by
*Create*, the new one is Pre-Active until it is activated.

## Advanced example

Stores a private key and its certificate, made by another tool and saved in
two DER files: the key in PKCS#8 without a password, and the certificate in
X.509.

```ts
import { readFile } from 'node:fs/promises';
import {
  certificate,
  CertificateType,
  CryptographicAlgorithm,
  CryptographicUsageMask,
  KeyFormatType,
  privateKey,
} from 'kmipkit';

const keyDer = await readFile('web-key.der');
const block = {
  keyFormatType: KeyFormatType.PKCS_8,
  keyMaterial: keyDer,
  cryptographicAlgorithm: CryptographicAlgorithm.RSA,
  cryptographicLength: 3072,
};
const registeredKey = await client.register(privateKey(block), {
  name: 'web-key',
  usage: CryptographicUsageMask.SIGN,
});

const certificateDer = await readFile('web-certificate.der');
const registeredCertificate = await client.register(
  certificate(CertificateType.X_509, certificateDer),
  { name: 'web-certificate' },
);

console.log('private key:', registeredKey.uniqueIdentifier);
console.log('certificate:', registeredCertificate.uniqueIdentifier);
```

The length (3072) is the one of the key in the file. The other objects are
built in the same way: the [table of the guide](../keys.md#importing-and-exporting-keys)
says with which function.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `objectType` | `ObjectType` | **Required.** *Object Type* of the object. Values of `ObjectType`. |
| `attributes` | `Attributes` | *Attributes* to give the object. |
| `object` | `Item \| ManagedObject` | **Required.** The object. An item whose tag is the type of the object. |
| `protectionStorageMasks` | `readonly number[]` | *Protection Storage Masks*: the acceptable ways of protecting the object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the object registered. |

## What can go wrong

- **The object and its attributes disagree**: the algorithm and the length are in the object and in the attributes, and they have to be the same.
- **The key crosses the network**, protected by TLS alone. To protect it further, register it wrapped by a key both ends have.
- **The type is refused**: not every server stores every object type, or every *Key Format Type* (Eviden KMS 5.30.0, formerly Cosmian KMS, stores no *Certificate Request*). *Query* says which types it has.

## Related

[Import](import.md), [Get](get.md), [Create](create.md), [Activate](activate.md).

<!-- /generated -->
