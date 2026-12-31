# Decrypt (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

It takes the ciphertext and what *Encrypt* gave with it: the same
*Cryptographic Parameters*, the IV and, with an authenticated mode, the
tag and the additional data.

> [!WARNING]
> **Plaintext that comes before the end is not verified.** With the data in
> several requests, a server may give plaintext before it looks at the tag.
> Keep it apart: do not show it, run it or act on it until the last answer
> ends well, and delete all of it if that one is refused. Without a tag (CBC,
> CTR) nothing ever says that the plaintext is right: have the data
> authenticated in another way.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.decrypt` |
| Request | `DecryptRequest` |
| Response | `DecryptResponse` |

<!-- /generated -->

## Basic example

Decrypts what *Encrypt* returned ([its basic example](encrypt.md)), with the
same parameters.

```ts
import {
  BlockCipherMode,
  CryptographicAlgorithm,
  cryptographicParameters,
} from 'kmipkit';

async function decrypt(ciphertext: Buffer, iv: Buffer, tag: Buffer): Promise<Buffer> {
  const gcm = cryptographicParameters({
    blockCipherMode: BlockCipherMode.GCM,
    cryptographicAlgorithm: CryptographicAlgorithm.AES,
    ivLength: iv.length * 8, // in bits
    tagLength: tag.length, // in bytes: GCM needs both
  });
  const decrypted = await client.decrypt(key, ciphertext, {
    cryptographicParameters: gcm,
    ivCounterNonce: iv,
    authenticatedEncryptionTag: tag,
  });
  return decrypted.data ?? Buffer.from('');
}
```

## Advanced example

Ties a ciphertext to its row of a database. The number of the row is given
as additional data, which is checked but not encrypted: if someone copies
the ciphertext to another row, it does not decrypt.

```ts
import {
  BlockCipherMode,
  CryptographicAlgorithm,
  cryptographicParameters,
  EncryptResponse,
  Item,
  ResultReason,
  ServerError,
} from 'kmipkit';

function gcm(randomIv?: boolean): Item {
  return cryptographicParameters({
    blockCipherMode: BlockCipherMode.GCM,
    cryptographicAlgorithm: CryptographicAlgorithm.AES,
    ivLength: 96,
    tagLength: 16,
    randomIv,
  });
}

async function encryptRow(row: number, text: string): Promise<EncryptResponse> {
  return await client.encrypt(key, Buffer.from(text), {
    cryptographicParameters: gcm(true),
    authenticatedEncryptionAdditionalData: Buffer.from(`row ${row}`),
  });
}

/** undefined if the data was changed, or is not of this row. */
async function decryptRow(
  row: number,
  stored: EncryptResponse,
): Promise<string | undefined> {
  let decrypted;
  try {
    decrypted = await client.decrypt(key, stored.data, {
      cryptographicParameters: gcm(),
      ivCounterNonce: stored.ivCounterNonce,
      authenticatedEncryptionAdditionalData: Buffer.from(`row ${row}`),
      authenticatedEncryptionTag: stored.authenticatedEncryptionTag,
    });
  } catch (error) {
    if (!(error instanceof ServerError)) throw error;
    if (error.resultReason !== ResultReason.CRYPTOGRAPHIC_FAILURE) {
      throw error; // the key is not Active, there is no permission...
    }
    return undefined;
  }
  return decrypted.data?.toString();
}

const stored = await encryptRow(7, 'ES91 0000');
console.log(await decryptRow(7, stored)); // ES91 0000
console.log(await decryptRow(8, stored)); // undefined
```

KMIP does not say which *Result Reason* a wrong tag gets, of those it gives
*Decrypt* (*Cryptographic Failure* is one, and the one Eviden KMS 5.30.0, formerly Cosmian KMS,
gives for other additional data). See which one your server gives before
relying on it: with another, `decryptRow` throws. Whatever the reason, an
error means that there is no data: never use a part of it.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `cryptographicParameters` | `Item \| Given<types.CryptographicParameters>` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `Tag.CRYPTOGRAPHIC_PARAMETERS`. |
| `data` | `Uint8Array \| DataSource` | *Data* to decrypt. |
| `ivCounterNonce` | `Uint8Array` | *IV/Counter/Nonce* used to encrypt. |
| `correlationValue` | `Uint8Array` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `initIndicator` | `boolean` | *Init Indicator*: this is the first request of a multi-part operation. |
| `finalIndicator` | `boolean` | *Final Indicator*: this is the last request of a multi-part operation. |
| `authenticatedEncryptionAdditionalData` | `Uint8Array` | *Authenticated Encryption Additional Data* given when encrypting (AEAD modes). |
| `authenticatedEncryptionTag` | `Uint8Array` | *Authenticated Encryption Tag* returned when encrypting (AEAD modes). |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier \| null` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `data` | `Buffer \| null` | *Data*: the plaintext. |
| `correlationValue` | `Buffer \| null` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **The parameters are not those it was encrypted with**: with an authenticated mode the server refuses; with another, the result may be nonsense without an error.
- **The *Cryptographic Usage Mask* does not have *Decrypt***.
- **The key was replaced by *Re-key***: the data is still under the old one.

## Related

[Encrypt](encrypt.md), [Get](get.md), [Re-key](re-key.md).

<!-- /generated -->
