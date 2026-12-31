# MAC (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

It proves that who made the code had the key, and that the data has not
changed. The algorithm (HMAC-SHA256...) is in the *Cryptographic
Parameters* or is that of the key.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.mac` |
| Request | `MacRequest` |
| Response | `MacResponse` |

<!-- /generated -->

## Basic example

Computes an HMAC with SHA-256.

```ts
import { CryptographicAlgorithm, cryptographicParameters } from 'kmipkit';

const hmac = cryptographicParameters({
  cryptographicAlgorithm: CryptographicAlgorithm.HMAC_SHA256,
});
const answer = await client.mac(key, Buffer.from('order 1234'), {
  cryptographicParameters: hmac,
});
console.log('code:', answer.macData?.toString('hex'));
```

The key needs the usage *MAC Generate* and has to be Active.

## Advanced example

Authenticates data that arrives little by little (a log, an export), without
keeping it in memory. The first request has the parameters, and each answer
gives the *Correlation Value* for the next.

```ts
import { createReadStream } from 'node:fs';
import { CryptographicAlgorithm, cryptographicParameters, MacResponse } from 'kmipkit';

async function macStream(parts: AsyncIterable<Buffer>): Promise<Buffer> {
  const hmac = cryptographicParameters({
    cryptographicAlgorithm: CryptographicAlgorithm.HMAC_SHA256,
  });
  let correlationValue: Buffer | null = null;
  for await (const part of parts) {
    const answer: MacResponse = await client.mac(key, part, {
      cryptographicParameters: correlationValue === null ? hmac : null,
      initIndicator: correlationValue === null ? true : null,
      correlationValue,
    });
    correlationValue = answer.correlationValue;
    if (correlationValue === null) throw new Error('the server does not work in parts');
  }
  if (correlationValue === null) throw new Error('there is no data');

  // The end, when it is known that nothing more comes: a request without data.
  const last = await client.mac(key, null, { correlationValue, finalIndicator: true });
  if (last.macData === null) throw new Error('the answer has no code');
  return last.macData;
}

console.log((await macStream(createReadStream('audit.log'))).toString('hex'));
```

The result is the same as with all the data in one request.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `cryptographicParameters` | `Item \| Given<types.CryptographicParameters>` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `Tag.CRYPTOGRAPHIC_PARAMETERS`. |
| `data` | `Uint8Array \| DataSource` | *Data* to authenticate. |
| `correlationValue` | `Uint8Array` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `initIndicator` | `boolean` | *Init Indicator*: this is the first request of a multi-part operation. |
| `finalIndicator` | `boolean` | *Final Indicator*: this is the last request of a multi-part operation. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier \| null` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `macData` | `Buffer \| null` | *MAC Data*: the code. |
| `correlationValue` | `Buffer \| null` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **The key is not Active**, or its *Cryptographic Usage Mask* does not have *MAC Generate*.
- **No algorithm**: neither the request nor the key says which one.

## Related

[MAC Verify](mac-verify.md), [Hash](hash.md), [Sign](sign.md).

<!-- /generated -->
