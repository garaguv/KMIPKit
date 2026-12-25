# RNG Retrieve (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

Random data from the server's generator. To make a key, use *Create*:
it does not leave the server.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.rng_retrieve` |
| Request | `RngRetrieveRequest` |
| Response | `RngRetrieveResponse` |

<!-- /generated -->

## Basic example

Asks for 32 random bytes.

```python
random = client.rng_retrieve(data_length=32).data
print(len(random), "random bytes")
```

## Advanced example

Asks for many bytes, in blocks, because a server has a limit for one answer.
A server may also return fewer than it was asked for.

```python
def random_bytes(count: int, block: int = 1024) -> bytes:
    collected = bytearray()
    while len(collected) < count:
        answer = client.rng_retrieve(data_length=min(block, count - len(collected)))
        if not answer.data:
            raise RuntimeError("the server returned no random bytes")
        collected += answer.data
    return bytes(collected)


pool_of_bytes = random_bytes(10_000)
print(len(pool_of_bytes), "random bytes")
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `data_length` | `int` | **Required.** *Data Length*: how many bytes. |

## The response

| Field | Type | What it is |
|---|---|---|
| `data` | `bytes` | *Data*: the random bytes. |

## What can go wrong

- **The length is in bytes**, not in bits.

## Related

[RNG Seed](rng-seed.md), [Create](create.md).

<!-- /generated -->
