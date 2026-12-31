# Sign (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

The program sends the data, or its digest, and gets the signature. The
algorithm is in the *Cryptographic Parameters*: the *Digital Signature
Algorithm*, or the padding and the hash.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.sign` |
| Request | `SignRequest` |
| Response | `SignResponse` |

<!-- /generated -->

## Basic example

Sign data with a private key using SHA-256 via the shortcut:

```cpp
kmipkit::CryptographicParameters params{};
params.hashing_algorithm = kmipkit::spec::HashingAlgorithm::SHA256;

auto res = client.sign(private_key, data)
    .cryptographic_parameters(params)
    .send();
```

## Advanced example

Sign a pre-computed digest with RSA-PSS parameters using `SignRequest`:

```cpp
kmipkit::SignRequest req{};
req.unique_identifier = kmipkit::Id::of(private_key);
kmipkit::CryptographicParameters pss{};
pss.padding_method = kmipkit::spec::PaddingMethod::PSS;
pss.hashing_algorithm = kmipkit::spec::HashingAlgorithm::SHA256;
pss.salt_length = 32;
pss.mask_generator = kmipkit::spec::MaskGenerator::MGF1;
pss.mask_generator_hashing_algorithm = kmipkit::spec::HashingAlgorithm::SHA256;
req.cryptographic_parameters = kmipkit::Structures::cryptographic_parameters(pss);
req.digested_data = digest;
auto res = client.sign(req);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `std::optional<Id>` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `cryptographic_parameters` | `std::optional<Item>` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `Tag::CryptographicParameters`. |
| `data` | `std::optional<OperationData>` | *Data* to sign. |
| `digested_data` | `std::optional<std::vector<std::uint8_t>>` | *Digested Data*: the digest of the data, instead of the data. |
| `correlation_value` | `std::optional<std::vector<std::uint8_t>>` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `init_indicator` | `std::optional<bool>` | *Init Indicator*: this is the first request of a multi-part operation. |
| `final_indicator` | `std::optional<bool>` | *Final Indicator*: this is the last request of a multi-part operation. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `std::optional<Id>` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `signature_data` | `std::optional<std::vector<std::uint8_t>>` | *Signature Data*: the signature. |
| `correlation_value` | `std::optional<std::vector<std::uint8_t>>` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **The key is not Active**, or its *Cryptographic Usage Mask* does not have *Sign*.
- **Data and digest are different fields**: a digest given as data is hashed again, and the signature is valid for something else.
- **PSS with only its padding and its hash**: KMIP then has SHA-1 for the mask and a salt of 64 bytes, and most programs expect the hash of the data and a salt as long as its digest. Say the *Mask Generator*, the *Mask Generator Hashing Algorithm* and the *Salt Length* too.
- **The verifier uses other parameters**: PSS and PKCS#1 v1.5 do not verify each other. Say which one in the request.

## Related

[Signature Verify](signature-verify.md), [Create Key Pair](create-key-pair.md), [Hash](hash.md), [Certify](certify.md).

<!-- /generated -->
