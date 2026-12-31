# MAC (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

It proves that who made the code had the key, and that the data has not
changed. The algorithm (HMAC-SHA256...) is in the *Cryptographic
Parameters* or is that of the key.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.mac` |
| Request | `MACRequest` |
| Response | `MACResponse` |

<!-- /generated -->

## Basic example

Compute a message authentication code on the server using the shortcut:

```cpp
auto res = client.mac(key, data).send();
```

## Advanced example

Compute a multi-part MAC across two chunks using `MACRequest`:

```cpp
kmipkit::MACRequest init_req{};
init_req.unique_identifier = kmipkit::Id::of(key);
init_req.data = kmipkit::OperationData::of(chunk1);
init_req.init_indicator = true;
auto started = client.mac(init_req);
if (!started.correlation_value) {
    // Without it, the last part would be taken for the whole.
    throw std::runtime_error("the server does not take data in parts");
}

kmipkit::MACRequest fin_req{};
fin_req.unique_identifier = kmipkit::Id::of(key);
fin_req.correlation_value = started.correlation_value;
fin_req.data = kmipkit::OperationData::of(chunk2);
fin_req.final_indicator = true;
auto finished = client.mac(fin_req);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `std::optional<Id>` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `cryptographic_parameters` | `std::optional<Item>` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `Tag::CryptographicParameters`. |
| `data` | `std::optional<OperationData>` | *Data* to authenticate. |
| `correlation_value` | `std::optional<std::vector<std::uint8_t>>` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `init_indicator` | `std::optional<bool>` | *Init Indicator*: this is the first request of a multi-part operation. |
| `final_indicator` | `std::optional<bool>` | *Final Indicator*: this is the last request of a multi-part operation. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `std::optional<Id>` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `mac_data` | `std::optional<std::vector<std::uint8_t>>` | *MAC Data*: the code. |
| `correlation_value` | `std::optional<std::vector<std::uint8_t>>` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **The key is not Active**, or its *Cryptographic Usage Mask* does not have *MAC Generate*.
- **No algorithm**: neither the request nor the key says which one.

## Related

[MAC Verify](mac-verify.md), [Hash](hash.md), [Sign](sign.md).

<!-- /generated -->
