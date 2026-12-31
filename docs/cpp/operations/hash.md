# Hash (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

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

Compute a SHA-256 digest on the server:

```cpp
kmipkit::HashRequest req{};
req.cryptographic_parameters = kmipkit::Structures::cryptographic_parameters(
    kmipkit::CryptographicParameters{
        .hashing_algorithm = kmipkit::spec::HashingAlgorithm::SHA256,
    });
req.data = kmipkit::OperationData::of(data);
auto res = client.hash(req);
```

## Advanced example

Hash a stream in multiple chunks using `init_indicator`, `correlation_value`, and `final_indicator`:

```cpp
auto params = kmipkit::Structures::cryptographic_parameters(
    kmipkit::CryptographicParameters{
        .hashing_algorithm = kmipkit::spec::HashingAlgorithm::SHA512,
    });

kmipkit::HashRequest init_req{};
init_req.cryptographic_parameters = params;
init_req.data = kmipkit::OperationData::of(chunk1);
init_req.init_indicator = true;
auto started = client.hash(init_req);
if (!started.correlation_value) {
    // Without it, the last part would be taken for the whole.
    throw std::runtime_error("the server does not take data in parts");
}

kmipkit::HashRequest fin_req{};
fin_req.cryptographic_parameters = params;
fin_req.correlation_value = started.correlation_value;
fin_req.data = kmipkit::OperationData::of(chunk2);
fin_req.final_indicator = true;
auto final_digest = client.hash(fin_req);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `cryptographic_parameters` | `Item` | **Required.** *Cryptographic Parameters*: the hashing algorithm. An item with tag `Tag::CryptographicParameters`. |
| `data` | `std::optional<OperationData>` | *Data* to hash. |
| `correlation_value` | `std::optional<std::vector<std::uint8_t>>` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `init_indicator` | `std::optional<bool>` | *Init Indicator*: this is the first request of a multi-part operation. |
| `final_indicator` | `std::optional<bool>` | *Final Indicator*: this is the last request of a multi-part operation. |

## The response

| Field | Type | What it is |
|---|---|---|
| `data` | `std::optional<Secret>` | *Data*: the digest. |
| `correlation_value` | `std::optional<std::vector<std::uint8_t>>` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **The algorithm is missing**: here it is required.
- **The data crosses the network** to be hashed: for much data, hash it in the program.

## Related

[Sign](sign.md), [MAC](mac.md).

<!-- /generated -->
