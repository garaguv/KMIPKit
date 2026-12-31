# Hash (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

It needs no key: the request has the data and the *Hashing Algorithm*,
in the *Cryptographic Parameters*. The same digest can be computed in
the program; this is for when it has to be made by the server's
cryptographic module.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.hash` |
| Request | `HashRequest` |
| Response | `HashResponse` |

<!-- /generated -->

## Basic example

Computes a SHA-256 digest on the server.

```ts
import { cryptographicParameters, HashingAlgorithm } from 'kmipkit';

const sha256 = cryptographicParameters({ hashingAlgorithm: HashingAlgorithm.SHA_256 });
const answer = await client.hash({
  cryptographicParameters: sha256,
  data: Buffer.from('order 1234'),
});
console.log('digest:', answer.data?.toString('hex'));
```

## Advanced example

Computes the digest of a file in parts. It is for a program that has to use
the cryptography of the server (a certified module, for example); if not,
`createHash` of `node:crypto` does the same without sending the file.

```ts
import { createReadStream } from 'node:fs';
import { cryptographicParameters, HashingAlgorithm, HashResponse } from 'kmipkit';

async function hashFile(path: string): Promise<Buffer> {
  const sha256 = cryptographicParameters({
    hashingAlgorithm: HashingAlgorithm.SHA_256,
  });
  let correlationValue: Buffer | null = null;
  for await (const part of createReadStream(path, { highWaterMark: 1024 * 1024 })) {
    const answer: HashResponse = await client.hash({
      cryptographicParameters: sha256,
      data: part as Buffer,
      initIndicator: correlationValue === null ? true : null,
      correlationValue,
    });
    correlationValue = answer.correlationValue;
    if (correlationValue === null) throw new Error('the server does not work in parts');
  }
  if (correlationValue === null) throw new Error('the file is empty');

  // The end, when it is known that nothing more comes.
  const { data } = await client.hash({
    cryptographicParameters: sha256,
    finalIndicator: true,
    correlationValue,
  });
  if (data === null) throw new Error('the answer has no digest');
  return data;
}

console.log((await hashFile('release-1.4.tar.gz')).toString('hex'));
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `cryptographicParameters` | `Item \| Given<types.CryptographicParameters>` | **Required.** *Cryptographic Parameters*: the hashing algorithm. An item with tag `Tag.CRYPTOGRAPHIC_PARAMETERS`. |
| `data` | `Uint8Array \| DataSource` | *Data* to hash. |
| `correlationValue` | `Uint8Array` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `initIndicator` | `boolean` | *Init Indicator*: this is the first request of a multi-part operation. |
| `finalIndicator` | `boolean` | *Final Indicator*: this is the last request of a multi-part operation. |

## The response

| Field | Type | What it is |
|---|---|---|
| `data` | `Buffer \| null` | *Data*: the digest. |
| `correlationValue` | `Buffer \| null` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **The algorithm is missing**: here it is required.
- **The data crosses the network** to be hashed: for much data, hash it in the program.

## Related

[Sign](sign.md), [MAC](mac.md).

<!-- /generated -->
