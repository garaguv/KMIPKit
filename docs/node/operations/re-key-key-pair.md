# Re-key Key Pair (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

As *Re-key*, for a pair: the request names the private key, and the
answer has the identifiers of the two new keys. Names pass to the new
pair, and links join each key with the one that replaces it.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.reKeyKeyPair` |
| Request | `ReKeyKeyPairRequest` |
| Response | `ReKeyKeyPairResponse` |

<!-- /generated -->

## Basic example

Replaces a pair with a new one that has the same attributes. The request
names the private key only.

```ts
const replaced = await client.reKeyKeyPair(privateKey);
console.log('new private key:', replaced.privateKeyUniqueIdentifier);
console.log('new public key:', replaced.publicKeyUniqueIdentifier);
```

## Advanced example

Replaces a pair with a longer one and asks for the certificate of the new
public key, because the old certificate is for the old key.

```ts
import { Attributes, CertificateType, Tag } from 'kmipkit';

const replaced = await client.reKeyKeyPair(privateKey, {
  commonAttributes: new Attributes().addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 4096),
});
for (const identifier of [
  replaced.privateKeyUniqueIdentifier,
  replaced.publicKeyUniqueIdentifier,
]) {
  await client.activate(identifier);
}

const certified = await client.certify(replaced.publicKeyUniqueIdentifier, {
  attributes: new Attributes()
    .addEnumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509)
    .addText(Tag.CERTIFICATE_SUBJECT_CN, 'orders.example.com')
    .addText(Tag.CERTIFICATE_SUBJECT_O, 'Example'),
});
console.log('sign with', replaced.privateKeyUniqueIdentifier);
console.log('and send the certificate', certified.uniqueIdentifier);
```

If the old pair was Active and its dates were copied, the new one may be
Active already; a server can then refuse `activate`. Read the *State* first
if you do not know which one it is.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `privateKeyUniqueIdentifier` | `Identifier` | The identifier of the private key of the pair to replace. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `offset` | `number` | *Offset*: seconds between the *Initial Date* and the *Activation Date* of the new key pair. |
| `commonAttributes` | `Attributes` | *Common Attributes*: for both keys. |
| `privateKeyAttributes` | `Attributes` | *Private Key Attributes*. |
| `publicKeyAttributes` | `Attributes` | *Public Key Attributes*. |
| `commonProtectionStorageMasks` | `readonly number[]` | *Common Protection Storage Masks*: acceptable storage protections for both keys. |
| `privateProtectionStorageMasks` | `readonly number[]` | *Private Protection Storage Masks*. |
| `publicProtectionStorageMasks` | `readonly number[]` | *Public Protection Storage Masks*. |

## The response

| Field | Type | What it is |
|---|---|---|
| `privateKeyUniqueIdentifier` | `Identifier` | *Private Key Unique Identifier* of the new private key. |
| `publicKeyUniqueIdentifier` | `Identifier` | *Public Key Unique Identifier* of the new public key. |

## What can go wrong

- **The certificate is of the old public key**: the new pair needs one of its own (*Certify*).
- **The old public key is still needed** to verify what the old private key signed.
- **The request names the private key**, not the public one.

## Related

[Create Key Pair](create-key-pair.md), [Certify](certify.md), [Re-key](re-key.md), [Re-certify](re-certify.md).

<!-- /generated -->
