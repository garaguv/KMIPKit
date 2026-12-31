# Sign (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

The program sends the data, or its digest, and gets the signature. The
algorithm is in the *Cryptographic Parameters*: the *Digital Signature
Algorithm*, or the padding and the hash.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.sign` |
| Request | `SignRequest` |
| Response | `SignResponse` |

<!-- /generated -->

## Basic example

Signs some data with an RSA private key and SHA-256. The server computes the
digest.

```ts
import { cryptographicParameters, DigitalSignatureAlgorithm } from 'kmipkit';

const rsa = cryptographicParameters({
  digitalSignatureAlgorithm: DigitalSignatureAlgorithm.SHA_256_WITH_RSA_ENCRYPTION,
});
const signed = await client.sign(privateKey, Buffer.from('order 1234'), {
  cryptographicParameters: rsa,
});
const signature = signed.signatureData ?? Buffer.from('');
console.log(signature.length, 'bytes:', signature.toString('hex'));
```

For an elliptic curve key, the algorithm is `ECDSA_WITH_SHA256`.

## Advanced example

Signs a large file with RSA-PSS. Only its digest goes to the server, 32
bytes, and not the file.

```ts
import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { writeFile } from 'node:fs/promises';
import { pipeline } from 'node:stream/promises';
import {
  CryptographicAlgorithm,
  cryptographicParameters,
  DigitalSignatureAlgorithm,
  HashingAlgorithm,
  MaskGenerator,
} from 'kmipkit';

async function signFile(path: string): Promise<Buffer> {
  const digest = createHash('sha256');
  await pipeline(createReadStream(path), digest);
  const pss = cryptographicParameters({
    cryptographicAlgorithm: CryptographicAlgorithm.RSA,
    digitalSignatureAlgorithm: DigitalSignatureAlgorithm.RSASSA_PSS,
    hashingAlgorithm: HashingAlgorithm.SHA_256,
    maskGenerator: MaskGenerator.MGF1,
    maskGeneratorHashingAlgorithm: HashingAlgorithm.SHA_256,
    saltLength: 32,
  });
  // null: no data, its digest is given instead.
  const { signatureData } = await client.sign(privateKey, null, {
    digestedData: digest.digest(),
    cryptographicParameters: pss,
  });
  if (signatureData === null) throw new Error('the answer has no signature');
  return signatureData;
}

const release = 'release-1.4.tar.gz';
await writeFile(`${release}.sig`, await signFile(release));
```

Who verifies needs the same parameters. Without them, KMIP takes SHA-1 for
the mask generator and the length of its block for the salt.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `cryptographicParameters` | `Item \| Given<types.CryptographicParameters>` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `Tag.CRYPTOGRAPHIC_PARAMETERS`. |
| `data` | `Uint8Array \| DataSource` | *Data* to sign. |
| `digestedData` | `Uint8Array` | *Digested Data*: the digest of the data, instead of the data. |
| `correlationValue` | `Uint8Array` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `initIndicator` | `boolean` | *Init Indicator*: this is the first request of a multi-part operation. |
| `finalIndicator` | `boolean` | *Final Indicator*: this is the last request of a multi-part operation. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier \| null` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `signatureData` | `Buffer \| null` | *Signature Data*: the signature. |
| `correlationValue` | `Buffer \| null` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **The key is not Active**, or its *Cryptographic Usage Mask* does not have *Sign*.
- **Data and digest are different fields**: a digest given as data is hashed again, and the signature is valid for something else.
- **PSS with only its padding and its hash**: KMIP then has SHA-1 for the mask and a salt of 64 bytes, and most programs expect the hash of the data and a salt as long as its digest. Say the *Mask Generator*, the *Mask Generator Hashing Algorithm* and the *Salt Length* too.
- **The verifier uses other parameters**: PSS and PKCS#1 v1.5 do not verify each other. Say which one in the request.

## Related

[Signature Verify](signature-verify.md), [Create Key Pair](create-key-pair.md), [Hash](hash.md), [Certify](certify.md).

<!-- /generated -->
