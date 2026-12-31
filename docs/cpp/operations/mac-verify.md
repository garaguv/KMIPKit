# MAC Verify (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

As *Signature Verify*, the answer has a *Validity Indicator* that says
whether the code is valid, and the operation succeeds in both cases.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.mac_verify` |
| Request | `MACVerifyRequest` |
| Response | `MACVerifyResponse` |

<!-- /generated -->

## Basic example

Verify an HMAC tag on the server using the shortcut:

```cpp
auto res = client.mac_verify(key, data, mac_tag).send();
bool ok = res.validity_indicator
    && *res.validity_indicator == kmipkit::spec::ValidityIndicator::Valid;
(void)ok;
```

## Advanced example

Verify a MAC with explicit HMAC-SHA256 cryptographic parameters using `MACVerifyRequest`:

```cpp
kmipkit::MACVerifyRequest req{};
req.unique_identifier = kmipkit::Id::of(key);
req.cryptographic_parameters = kmipkit::Structures::cryptographic_parameters(
    kmipkit::CryptographicParameters{
        .cryptographic_algorithm = kmipkit::spec::CryptographicAlgorithm::HMACSHA256,
    });
req.data = kmipkit::OperationData::of(data);
req.mac_data = mac_tag;
auto res = client.mac_verify(req);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `std::optional<Id>` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `cryptographic_parameters` | `std::optional<Item>` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `Tag::CryptographicParameters`. |
| `data` | `std::optional<OperationData>` | *Data* that was authenticated. |
| `mac_data` | `std::optional<std::vector<std::uint8_t>>` | *MAC Data*: the code to verify. |
| `correlation_value` | `std::optional<std::vector<std::uint8_t>>` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `init_indicator` | `std::optional<bool>` | *Init Indicator*: this is the first request of a multi-part operation. |
| `final_indicator` | `std::optional<bool>` | *Final Indicator*: this is the last request of a multi-part operation. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `std::optional<Id>` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `validity_indicator` | `std::optional<spec::ValidityIndicator>` | *Validity Indicator*: valid, invalid or unknown. Values of `ValidityIndicator`. |
| `correlation_value` | `std::optional<std::vector<std::uint8_t>>` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **Looking only at whether the call failed**: an invalid code is a successful answer that says *Invalid*.
- **The key's *Cryptographic Usage Mask* does not have *MAC Verify***.

## Related

[MAC](mac.md), [Signature Verify](signature-verify.md).

<!-- /generated -->
