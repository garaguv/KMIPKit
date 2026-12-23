# RNG Seed (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

The answer says how many bytes were used. A server may ignore the seed
and answer zero, which is not an error.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.rngSeed` |
| Request | `RngSeedRequest` |
| Response | `RngSeedResponse` |

<!-- /generated -->

## Basic example

Gives the server random bytes to mix into its generator, and reads how many
it used.

```ts
import { randomBytes } from 'node:crypto';

const seed = randomBytes(32);
const seeded = await client.rngSeed({ data: seed });
console.log(`the server used ${seeded.dataLength} of ${seed.length} bytes`);
```

## Advanced example

Adds randomness from a source of your own before asking for random bytes. A
server may use only a part of it, or nothing: that is a correct answer, and
its random bytes are as good as before.

```ts
import { open } from 'node:fs/promises';

async function seededRandom(seed: Buffer, count: number): Promise<Buffer> {
  const { dataLength: used } = await client.rngSeed({ data: seed });
  if (used === 0) {
    console.log('the server uses only its own source');
  } else if (used < seed.length) {
    console.log(`the server used ${used} bytes of the seed`);
  }
  return (await client.rngRetrieve({ dataLength: count })).data;
}

const device = await open('/dev/hwrng'); // a hardware generator; only root can read it
try {
  const { buffer, bytesRead } = await device.read(Buffer.alloc(64), 0, 64);
  const token = await seededRandom(buffer.subarray(0, bytesRead), 32);
  console.log(token.length, 'random bytes');
} finally {
  await device.close();
}
```

The same seed does not give the same bytes again, and it is not meant to: for
that, [derive a key](derive-key.md).

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `data` | `Uint8Array` | **Required.** *Data*: the seed material. |

## The response

| Field | Type | What it is |
|---|---|---|
| `dataLength` | `number` | *Data Length*: how many bytes of it the server used. |

## What can go wrong

- **Zero bytes used**: the server does not take seeds from clients.
- **Few servers allow it.**

## Related

[RNG Retrieve](rng-retrieve.md).

<!-- /generated -->
