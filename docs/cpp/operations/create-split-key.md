# Create Split Key (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

The server makes a key and splits it into parts, each an object of its
own, of which a number (the *Split Key Threshold*) rebuilds it. If the
request names a key, that key is split instead.

It is for keys nobody should be able to use alone: each part is given to
a different person or server.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.create_split_key` |
| Request | `CreateSplitKeyRequest` |
| Response | `CreateSplitKeyResponse` |

<!-- /generated -->

## Basic example

Generate a 256-bit AES key split into 5 shares with a threshold of 3:

```cpp
kmipkit::CreateSplitKeyRequest req{};
req.object_type = kmipkit::spec::ObjectType::SplitKey;
req.split_key_parts = 5;
req.split_key_threshold = 3;
req.split_key_method = kmipkit::spec::SplitKeyMethod::PolynomialSharingGF2_8;
req.attributes = kmipkit::Attributes{}
    .cryptographic_algorithm(kmipkit::spec::CryptographicAlgorithm::AES)
    .cryptographic_length(256);

auto res = client.create_split_key(req);
```

## Advanced example

Split an existing key into 3 shares (threshold 2) with explicit storage protection masks. With XOR, every
share is needed; a threshold below the number of shares needs polynomial sharing:

```cpp
kmipkit::CreateSplitKeyRequest req{};
req.object_type = kmipkit::spec::ObjectType::SplitKey;
req.unique_identifier = kmipkit::Id::of(key);
req.split_key_parts = 3;
req.split_key_threshold = 2;
req.split_key_method = kmipkit::spec::SplitKeyMethod::PolynomialSharingGF2_8;
req.attributes = kmipkit::Attributes{}
    .cryptographic_algorithm(kmipkit::spec::CryptographicAlgorithm::AES)
    .cryptographic_length(256);
req.protection_storage_masks = {kmipkit::spec::ProtectionStorageMask::Hardware};

auto res = client.create_split_key(req);
std::cout << "Created " << res.unique_identifiers.size() << " shares\n";
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `object_type` | `spec::ObjectType` | **Required.** *Object Type* to create: a split key. Values of `ObjectType`. |
| `unique_identifier` | `std::optional<Id>` | *Unique Identifier* of the key to split; a new key is generated if absent. |
| `split_key_parts` | `std::int32_t` | **Required.** *Split Key Parts*: how many parts. |
| `split_key_threshold` | `std::int32_t` | **Required.** *Split Key Threshold*: how many parts rebuild the key. |
| `split_key_method` | `spec::SplitKeyMethod` | **Required.** *Split Key Method*. Values of `SplitKeyMethod`. |
| `prime_field_size` | `std::optional<std::vector<std::uint8_t>>` | *Prime Field Size*, a big integer, for the methods that use one. |
| `attributes` | `Attributes` | *Attributes* of the parts. |
| `protection_storage_masks` | `std::optional<std::vector<spec::ProtectionStorageMask>>` | *Protection Storage Masks*: the acceptable ways of protecting the new object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifiers` | `std::vector<Id>` | *Unique Identifier* of each part created. |

## What can go wrong

- **The threshold and the method do not agree**: with XOR every part is needed, so the threshold is the number of parts.
- **The method is not supported**: Eviden KMS (formerly Cosmian KMS) 5.30.0 has XOR alone.
- **The original key is still there**: splitting a key does not destroy it.

## Related

[Join Split Key](join-split-key.md), [Create](create.md), [Get](get.md).

<!-- /generated -->
