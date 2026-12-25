# RNG Retrieve (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

Random data from the server's generator. To make a key, use *Create*:
it does not leave the server.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.rng_retrieve` |
| Request | `RNGRetrieveRequest` |
| Response | `RNGRetrieveResponse` |

<!-- /generated -->

## Basic example

Request 32 cryptographically random bytes from the server's RNG:

```cpp
kmipkit::RNGRetrieveRequest req{};
req.data_length = 32;
auto res = client.rng_retrieve(req);
std::cout << "Received " << res.data.size() << " random bytes\n";
```

## Advanced example

Request random bytes asynchronously through `AsyncPool` and wipe the `Secret` buffer after use:

```cpp
auto fut = async_pool.rng_retrieve(kmipkit::RNGRetrieveRequest{.data_length = 64});
auto res = fut.get();
// Use res.data.span() ...
res.wipe();
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `data_length` | `std::int32_t` | **Required.** *Data Length*: how many bytes. |

## The response

| Field | Type | What it is |
|---|---|---|
| `data` | `Secret` | *Data*: the random bytes. |

## What can go wrong

- **The length is in bytes**, not in bits.

## Related

[RNG Seed](rng-seed.md), [Create](create.md).

<!-- /generated -->
