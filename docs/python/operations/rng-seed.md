# RNG Seed (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

The answer says how many bytes were used. A server may ignore the seed
and answer zero, which is not an error.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.rng_seed` |
| Request | `RngSeedRequest` |
| Response | `RngSeedResponse` |

<!-- /generated -->

## Basic example

Gives the server random bytes to mix into its generator, and reads how many
it used.

```python
import os

seed = os.urandom(32)
seeded = client.rng_seed(data=seed)
print(f"the server used {seeded.data_length} of {len(seed)} bytes")
```

## Advanced example

Adds randomness from a source of your own before asking for random bytes. A
server may use only a part of it, or nothing: that is a correct answer, and
its random bytes are as good as before.

```python
def seeded_random(seed: bytes, count: int) -> bytes:
    used = client.rng_seed(data=seed).data_length
    if used == 0:
        print("the server uses only its own source")
    elif used < len(seed):
        print(f"the server used {used} bytes of the seed")
    return client.rng_retrieve(data_length=count).data


with open("/dev/hwrng", "rb") as device:  # a hardware generator; only root can read it
    token = seeded_random(device.read(64), 32)
print(len(token), "random bytes")
```

The same seed does not give the same bytes again, and it is not meant to: for
that, [derive a key](derive-key.md).

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `data` | `Bytes \| None` | **Required.** *Data*: the seed material. |

## The response

| Field | Type | What it is |
|---|---|---|
| `data_length` | `int` | *Data Length*: how many bytes of it the server used. |

## What can go wrong

- **Zero bytes used**: the server does not take seeds from clients.

## Related

[RNG Retrieve](rng-retrieve.md).

<!-- /generated -->
