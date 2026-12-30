# Encrypt (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

The program sends the data and gets the ciphertext. How it is encrypted
(the mode, the padding, whether the server makes the IV) is in the
*Cryptographic Parameters* of the request or, if it has none, in those
of the key.

What has to be kept with the ciphertext is what *Decrypt* will need: the
IV and, with GCM or another authenticated mode, the tag.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.encrypt` |
| Request | `EncryptRequest` |
| Response | `EncryptResponse` |

<!-- /generated -->

## Basic example

Encrypts with AES-GCM. The server makes the IV, and the answer has the three
things to keep.

```ts
import {
  BlockCipherMode,
  CryptographicAlgorithm,
  cryptographicParameters,
} from 'kmipkit';

const gcm = cryptographicParameters({
  blockCipherMode: BlockCipherMode.GCM,
  cryptographicAlgorithm: CryptographicAlgorithm.AES,
  randomIv: true, // the server makes a new IV for each call
  ivLength: 96,
  tagLength: 16,
});
const encrypted = await client.encrypt(key, Buffer.from('order 1234'), {
  cryptographicParameters: gcm,
});

// All three are needed to decrypt. None of them is a secret.
console.log('ciphertext:', encrypted.data?.toString('hex'));
console.log('iv:', encrypted.ivCounterNonce?.toString('hex'));
console.log('tag:', encrypted.authenticatedEncryptionTag?.toString('hex'));
```

## Advanced example

Encrypts a large file in parts, so that it is never whole in memory. The
first request says how to encrypt, each answer gives the *Correlation Value*
for the next, and the last one gives the tag.

```ts
import { open } from 'node:fs/promises';
import {
  BlockCipherMode,
  CryptographicAlgorithm,
  cryptographicParameters,
  EncryptResponse,
} from 'kmipkit';

const PART = 1024 * 1024; // a multiple of 16, the block of AES

/** The IV and the tag, to keep next to the file. */
async function encryptFile(source: string, target: string): Promise<[Buffer, Buffer]> {
  const gcm = cryptographicParameters({
    blockCipherMode: BlockCipherMode.GCM,
    cryptographicAlgorithm: CryptographicAlgorithm.AES,
    randomIv: true,
    ivLength: 96,
    tagLength: 16,
  });
  const plain = await open(source);
  const encrypted = await open(target, 'w');
  try {
    const { size } = await plain.stat();
    let iv: Buffer | null = null;
    let correlationValue: Buffer | null = null;
    for (let position = 0; ; position += PART) {
      const part = Buffer.alloc(Math.max(0, Math.min(PART, size - position)));
      const { bytesRead } = await plain.read(part, 0, part.length, position);
      if (bytesRead !== part.length)
        throw new Error('the file changed while it was read');
      const last = position + PART >= size;
      const answer: EncryptResponse = await client.encrypt(key, part, {
        cryptographicParameters: position === 0 ? gcm : null,
        initIndicator: position === 0 ? true : null,
        finalIndicator: last ? true : null,
        correlationValue,
      });
      if (answer.data !== null) await encrypted.write(answer.data);
      iv ??= answer.ivCounterNonce;
      const tag = answer.authenticatedEncryptionTag;
      if (last) {
        if (iv === null || tag === null) {
          throw new Error('the server did not return the IV and the tag');
        }
        return [iv, tag];
      }
      correlationValue = answer.correlationValue;
      if (correlationValue === null)
        throw new Error('the server does not work in parts');
    }
  } finally {
    await plain.close();
    await encrypted.close();
  }
}
```

A server may keep some bytes until the next part or the last one, so a
ciphertext can be shorter than its part: write what arrives, in order.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `cryptographicParameters` | `Item \| { toItem(): Item }` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `Tag.CRYPTOGRAPHIC_PARAMETERS`. |
| `data` | `Uint8Array \| DataSource` | *Data* to encrypt. |
| `ivCounterNonce` | `Uint8Array` | *IV/Counter/Nonce*, if the mode needs one and the server is not asked to generate it. |
| `correlationValue` | `Uint8Array` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `initIndicator` | `boolean` | *Init Indicator*: this is the first request of a multi-part operation. |
| `finalIndicator` | `boolean` | *Final Indicator*: this is the last request of a multi-part operation. |
| `authenticatedEncryptionAdditionalData` | `Uint8Array` | *Authenticated Encryption Additional Data*: authenticated but not encrypted (AEAD modes). |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier \| null` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `data` | `Buffer \| null` | *Data*: the ciphertext. |
| `ivCounterNonce` | `Buffer \| null` | *IV/Counter/Nonce* the server generated, if it was asked to. |
| `correlationValue` | `Buffer \| null` | *Correlation Value*: to give in the next request of a multi-part operation. |
| `authenticatedEncryptionTag` | `Buffer \| null` | *Authenticated Encryption Tag*, needed to decrypt (AEAD modes). |

## What can go wrong

- **The key is not Active**, or its *Cryptographic Usage Mask* does not have *Encrypt*.
- **The IV or the tag was not kept**: without them the data cannot be decrypted.
- **An IV used twice** with the same key breaks GCM and CTR. Let the server make it (*Random IV*).
- **The data is too large for one message**: send it in parts, or encrypt it with a key of its own and only that key here.
- **The *Usage Limits* of the key are spent**: the server refuses.

## Related

[Decrypt](decrypt.md), [Create](create.md), [Activate](activate.md), [MAC](mac.md).

<!-- /generated -->
