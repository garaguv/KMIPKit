# Decrypt (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

It takes the ciphertext and what *Encrypt* gave with it: the same
*Cryptographic Parameters*, the IV and, with an authenticated mode, the
tag and the additional data.

> [!WARNING]
> **Plaintext that comes before the end is not verified.** With the data in
> several requests, a server may give plaintext before it looks at the tag.
> Keep it apart: do not show it, run it or act on it until the last answer
> ends well, and delete all of it if that one is refused. Without a tag (CBC,
> CTR) nothing ever says that the plaintext is right: have the data
> authenticated in another way.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.decrypt` |
| Request | `DecryptRequest` |
| Response | `DecryptResponse` |

<!-- /generated -->

## Basic example

Decrypt ciphertext with AES-GCM using the shortcut:

```cpp
kmipkit::CryptographicParameters gcm{};
gcm.block_cipher_mode = kmipkit::spec::BlockCipherMode::GCM;
gcm.iv_length = 96; // in bits
gcm.tag_length = 16; // in bytes: GCM needs both

auto res = client.decrypt(key, ciphertext)
    .cryptographic_parameters(gcm)
    .iv(iv)
    .authenticated_encryption_tag(auth_tag)
    .send();
```

## Advanced example

Decrypt multi-part data with additional authenticated data using `DecryptRequest`:

```cpp
kmipkit::DecryptRequest init_req{};
init_req.unique_identifier = kmipkit::Id::of(key);
init_req.cryptographic_parameters = kmipkit::Structures::cryptographic_parameters(
    kmipkit::CryptographicParameters{
        .block_cipher_mode = kmipkit::spec::BlockCipherMode::GCM,
        .iv_length = 96,
        .tag_length = 16,
    });
init_req.iv_counter_nonce = iv;
init_req.authenticated_encryption_additional_data = aad;
init_req.init_indicator = true;
auto started = client.decrypt(init_req);
if (!started.correlation_value) {
    throw std::runtime_error("the server does not take data in parts");
}

kmipkit::DecryptRequest fin_req{};
fin_req.unique_identifier = kmipkit::Id::of(key);
fin_req.correlation_value = started.correlation_value;
fin_req.data = kmipkit::OperationData::of(ciphertext);
fin_req.authenticated_encryption_tag = auth_tag;
fin_req.final_indicator = true;
auto finished = client.decrypt(fin_req);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `std::optional<Id>` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `cryptographic_parameters` | `std::optional<Item>` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `Tag::CryptographicParameters`. |
| `data` | `std::optional<OperationData>` | *Data* to decrypt. |
| `iv_counter_nonce` | `std::optional<std::vector<std::uint8_t>>` | *IV/Counter/Nonce* used to encrypt. |
| `correlation_value` | `std::optional<std::vector<std::uint8_t>>` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `init_indicator` | `std::optional<bool>` | *Init Indicator*: this is the first request of a multi-part operation. |
| `final_indicator` | `std::optional<bool>` | *Final Indicator*: this is the last request of a multi-part operation. |
| `authenticated_encryption_additional_data` | `std::optional<std::vector<std::uint8_t>>` | *Authenticated Encryption Additional Data* given when encrypting (AEAD modes). |
| `authenticated_encryption_tag` | `std::optional<std::vector<std::uint8_t>>` | *Authenticated Encryption Tag* returned when encrypting (AEAD modes). |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `std::optional<Id>` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `data` | `std::optional<Secret>` | *Data*: the plaintext. |
| `correlation_value` | `std::optional<std::vector<std::uint8_t>>` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **The parameters are not those it was encrypted with**: with an authenticated mode the server refuses; with another, the result may be nonsense without an error.
- **The *Cryptographic Usage Mask* does not have *Decrypt***.
- **The key was replaced by *Re-key***: the data is still under the old one.

## Related

[Encrypt](encrypt.md), [Get](get.md), [Re-key](re-key.md).

<!-- /generated -->
