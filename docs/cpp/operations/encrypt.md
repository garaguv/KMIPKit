# Encrypt (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

The program sends the data and gets the ciphertext. How it is encrypted
(the mode, the padding, whether the server makes the IV) is in the
*Cryptographic Parameters* of the request or, if it has none, in those
of the key.

What has to be kept with the ciphertext is what *Decrypt* will need: the
IV and, with GCM or another authenticated mode, the tag.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.encrypt` |
| Request | `EncryptRequest` |
| Response | `EncryptResponse` |

<!-- /generated -->

## Basic example

Encrypt plaintext with AES-GCM using the shortcut. The server makes the IV:

```cpp
kmipkit::CryptographicParameters gcm{};
gcm.block_cipher_mode = kmipkit::spec::BlockCipherMode::GCM;
gcm.iv_length = 96; // in bits
gcm.tag_length = 16; // in bytes: GCM needs both
gcm.random_iv = true;

auto res = client.encrypt(key, data)
    .cryptographic_parameters(gcm)
    .send();
```

## Advanced example

Encrypt with AES-GCM, additional authenticated data, and a random server-generated IV via `EncryptRequest`:

```cpp
kmipkit::EncryptRequest req{};
req.unique_identifier = kmipkit::Id::of(key);
req.cryptographic_parameters = kmipkit::Structures::cryptographic_parameters(
    kmipkit::CryptographicParameters{
        .block_cipher_mode = kmipkit::spec::BlockCipherMode::GCM,
        .random_iv = true,
        .iv_length = 96,
        .tag_length = 16,
    });
req.data = kmipkit::OperationData::of(data);
req.authenticated_encryption_additional_data = aad;

auto res = client.encrypt(req);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `std::optional<Id>` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `cryptographic_parameters` | `std::optional<Item>` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `Tag::CryptographicParameters`. |
| `data` | `std::optional<OperationData>` | *Data* to encrypt. |
| `iv_counter_nonce` | `std::optional<std::vector<std::uint8_t>>` | *IV/Counter/Nonce*, if the mode needs one and the server is not asked to generate it. |
| `correlation_value` | `std::optional<std::vector<std::uint8_t>>` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `init_indicator` | `std::optional<bool>` | *Init Indicator*: this is the first request of a multi-part operation. |
| `final_indicator` | `std::optional<bool>` | *Final Indicator*: this is the last request of a multi-part operation. |
| `authenticated_encryption_additional_data` | `std::optional<std::vector<std::uint8_t>>` | *Authenticated Encryption Additional Data*: authenticated but not encrypted (AEAD modes). |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `std::optional<Id>` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `data` | `std::optional<Secret>` | *Data*: the ciphertext. |
| `iv_counter_nonce` | `std::optional<std::vector<std::uint8_t>>` | *IV/Counter/Nonce* the server generated, if it was asked to. |
| `correlation_value` | `std::optional<std::vector<std::uint8_t>>` | *Correlation Value*: to give in the next request of a multi-part operation. |
| `authenticated_encryption_tag` | `std::optional<std::vector<std::uint8_t>>` | *Authenticated Encryption Tag*, needed to decrypt (AEAD modes). |

## What can go wrong

- **The key is not Active**, or its *Cryptographic Usage Mask* does not have *Encrypt*.
- **The IV or the tag was not kept**: without them the data cannot be decrypted.
- **An IV used twice** with the same key breaks GCM and CTR. Let the server make it (*Random IV*).
- **The data is too large for one message**: send it in parts, or encrypt it with a key of its own and only that key here.
- **The *Usage Limits* of the key are spent**: the server refuses.

## Related

[Decrypt](decrypt.md), [Create](create.md), [Activate](activate.md), [MAC](mac.md).

<!-- /generated -->
