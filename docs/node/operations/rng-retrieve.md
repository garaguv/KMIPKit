# RNG Retrieve (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

Random data from the server's generator, usually that of its
cryptographic module. To make a key, use *Create*: it does not leave
the server.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.rngRetrieve` |
| Request | `RngRetrieveRequest` |
| Response | `RngRetrieveResponse` |

<!-- /generated -->

## Basic example

Asks for 32 random bytes.

```ts
const random = (await client.rngRetrieve({ dataLength: 32 })).data;
console.log(random.length, 'random bytes');
```

## Advanced example

Asks for many bytes, in blocks, because a server has a limit for one answer.
A server may also return fewer than it was asked for.

```ts
async function randomFromServer(count: number, block = 1024): Promise<Buffer> {
  const collected: Buffer[] = [];
  for (let left = count; left > 0;) {
    const { data } = await client.rngRetrieve({ dataLength: Math.min(block, left) });
    if (data.length === 0) throw new Error('the server returned no random bytes');
    collected.push(data);
    left -= data.length;
  }
  return Buffer.concat(collected, count);
}

console.log((await randomFromServer(10_000)).length, 'random bytes');
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `dataLength` | `number` | **Required.** *Data Length*: how many bytes. |

## The response

| Field | Type | What it is |
|---|---|---|
| `data` | `Buffer` | *Data*: the random bytes. |

## What can go wrong

- **Too many at once**: servers limit how many bytes they return. Ask several times.

## Related

[RNG Seed](rng-seed.md), [Create](create.md).

<!-- /generated -->
