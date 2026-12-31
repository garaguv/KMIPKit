# Signature Verify (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

The answer has a *Validity Indicator*: valid, invalid or unknown. That
is the result. The operation succeeds also when the signature is not
valid.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.signatureVerify` |
| Request | `SignatureVerifyRequest` |
| Response | `SignatureVerifyResponse` |

<!-- /generated -->

## Basic example

Checks a signature made with the basic example of [*Sign*](sign.md). The
answer to read is the *Validity Indicator*: a wrong signature is not an
error.

```ts
import {
  cryptographicParameters,
  DigitalSignatureAlgorithm,
  ValidityIndicator,
} from 'kmipkit';

const rsa = cryptographicParameters({
  digitalSignatureAlgorithm: DigitalSignatureAlgorithm.SHA_256_WITH_RSA_ENCRYPTION,
});
const verified = await client.signatureVerify(
  publicKey,
  Buffer.from('order 1234'),
  signature,
  { cryptographicParameters: rsa },
);
if (verified.validityIndicator === ValidityIndicator.VALID) {
  console.log('the signature is good');
} else {
  console.log('do not trust this data');
}
```

## Advanced example

Checks the RSA-PSS signature of a file from its digest, before installing
it. Four things can happen, and only one of them lets the file through.

```ts
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import {
  CryptographicAlgorithm,
  cryptographicParameters,
  DigitalSignatureAlgorithm,
  HashingAlgorithm,
  KmipError,
  MaskGenerator,
  ValidityIndicator,
} from 'kmipkit';

async function mayInstall(path: string, signature: Buffer): Promise<boolean> {
  const pss = cryptographicParameters({
    cryptographicAlgorithm: CryptographicAlgorithm.RSA,
    digitalSignatureAlgorithm: DigitalSignatureAlgorithm.RSASSA_PSS,
    hashingAlgorithm: HashingAlgorithm.SHA_256,
    maskGenerator: MaskGenerator.MGF1,
    maskGeneratorHashingAlgorithm: HashingAlgorithm.SHA_256,
    saltLength: 32,
  });
  let verified;
  try {
    verified = await client.signatureVerify(publicKey, null, signature, {
      digestedData: createHash('sha256')
        .update(await readFile(path))
        .digest(),
      cryptographicParameters: pss,
    });
  } catch (error) {
    if (!(error instanceof KmipError)) throw error;
    console.log('not checked, try again later:', error.message);
    return false;
  }
  if (verified.validityIndicator === ValidityIndicator.VALID) {
    return true;
  }
  if (verified.validityIndicator === ValidityIndicator.INVALID) {
    console.log('the file or the signature was changed');
  } else {
    console.log('the server could not tell');
  }
  return false;
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `cryptographicParameters` | `Item \| Given<types.CryptographicParameters>` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `Tag.CRYPTOGRAPHIC_PARAMETERS`. |
| `data` | `Uint8Array \| DataSource` | *Data* that was signed. |
| `digestedData` | `Uint8Array` | *Digested Data*: the digest of the data, instead of the data. |
| `signatureData` | `Uint8Array` | *Signature Data*: the signature to verify. |
| `correlationValue` | `Uint8Array` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `initIndicator` | `boolean` | *Init Indicator*: this is the first request of a multi-part operation. |
| `finalIndicator` | `boolean` | *Final Indicator*: this is the last request of a multi-part operation. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier \| null` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `validityIndicator` | `ValidityIndicator` | *Validity Indicator*: valid, invalid or unknown. Values of `ValidityIndicator`; 0 if absent. |
| `data` | `Buffer \| null` | *Data* recovered from the signature, for signature schemes with recovery. |
| `correlationValue` | `Buffer \| null` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **Looking only at whether the call failed**: an invalid signature is a successful answer that says *Invalid*.
- **The parameters are not those it was signed with**: the answer is *Invalid*, with nothing that says why.
- **The key given is the private one**: it is verified with the public key.

## Related

[Sign](sign.md), [Create Key Pair](create-key-pair.md), [Validate](validate.md).

<!-- /generated -->
