# Signature Verify (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

The answer has a *Validity Indicator*: valid, invalid or unknown. That
is the result. The operation succeeds also when the signature is not
valid.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.signature_verify` |
| Request | `SignatureVerifyRequest` |
| Response | `SignatureVerifyResponse` |

<!-- /generated -->

## Basic example

Verify a signature against a public key using the shortcut:

```cpp
kmipkit::CryptographicParameters params{};
params.hashing_algorithm = kmipkit::spec::HashingAlgorithm::SHA256;

auto res = client.signature_verify(public_key, data, signature)
    .cryptographic_parameters(params)
    .send();
bool valid = res.validity_indicator
    && *res.validity_indicator == kmipkit::spec::ValidityIndicator::Valid;
(void)valid;
```

## Advanced example

Verify an RSA-PSS signature over a pre-computed digest using `SignatureVerifyRequest`:

```cpp
kmipkit::SignatureVerifyRequest req{};
req.unique_identifier = kmipkit::Id::of(public_key);
kmipkit::CryptographicParameters pss{};
pss.padding_method = kmipkit::spec::PaddingMethod::PSS;
pss.hashing_algorithm = kmipkit::spec::HashingAlgorithm::SHA256;
pss.salt_length = 32; // that of the digest
pss.mask_generator = kmipkit::spec::MaskGenerator::MGF1;
pss.mask_generator_hashing_algorithm = kmipkit::spec::HashingAlgorithm::SHA256;
req.cryptographic_parameters = kmipkit::Structures::cryptographic_parameters(pss);
req.digested_data = digest;
req.signature_data = signature;
auto res = client.signature_verify(req);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `std::optional<Id>` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `cryptographic_parameters` | `std::optional<Item>` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `Tag::CryptographicParameters`. |
| `data` | `std::optional<OperationData>` | *Data* that was signed. |
| `digested_data` | `std::optional<std::vector<std::uint8_t>>` | *Digested Data*: the digest of the data, instead of the data. |
| `signature_data` | `std::optional<std::vector<std::uint8_t>>` | *Signature Data*: the signature to verify. |
| `correlation_value` | `std::optional<std::vector<std::uint8_t>>` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `init_indicator` | `std::optional<bool>` | *Init Indicator*: this is the first request of a multi-part operation. |
| `final_indicator` | `std::optional<bool>` | *Final Indicator*: this is the last request of a multi-part operation. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `std::optional<Id>` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `validity_indicator` | `std::optional<spec::ValidityIndicator>` | *Validity Indicator*: valid, invalid or unknown. Values of `ValidityIndicator`. |
| `data` | `std::optional<Secret>` | *Data* recovered from the signature, for signature schemes with recovery. |
| `correlation_value` | `std::optional<std::vector<std::uint8_t>>` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **Looking only at whether the call failed**: an invalid signature is a successful answer that says *Invalid*.
- **The parameters are not those it was signed with**: the answer is *Invalid*, with nothing that says why.
- **The key given is the private one**: it is verified with the public key.

## Related

[Sign](sign.md), [Create Key Pair](create-key-pair.md), [Validate](validate.md).

<!-- /generated -->
