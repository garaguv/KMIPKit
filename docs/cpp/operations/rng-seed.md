# RNG Seed (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

The answer says how many bytes were used. A server may ignore the seed
and answer zero, which is not an error.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.rng_seed` |
| Request | `RNGSeedRequest` |
| Response | `RNGSeedResponse` |

<!-- /generated -->

## Basic example

Contribute 32 bytes of external entropy to the server's random number generator:

```cpp
kmipkit::RNGSeedRequest req{};
req.data = kmipkit::Secret(data);
auto res = client.rng_seed(req);
std::cout << "Server accepted " << res.data_length << " bytes\n";
```

## Advanced example

Wipe the local seed buffer immediately after sending *RNG Seed*:

```cpp
kmipkit::RNGSeedRequest req{};
req.data = kmipkit::Secret(data);
auto res = client.rng_seed(req);
req.wipe();
std::cout << "Seeded " << res.data_length << " bytes\n";
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `data` | `Secret` | **Required.** *Data*: the seed material. |

## The response

| Field | Type | What it is |
|---|---|---|
| `data_length` | `std::int32_t` | *Data Length*: how many bytes of it the server used. |

## What can go wrong

- **Zero bytes used**: the server does not take seeds from clients.

## Related

[RNG Retrieve](rng-retrieve.md).

<!-- /generated -->
