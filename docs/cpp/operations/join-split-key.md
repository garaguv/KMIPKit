# Join Split Key (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

The request has the identifiers of the parts, at least as many as the
*Split Key Threshold*, and the type of the object they make. The server
rebuilds it, stores it as a new object and answers with its identifier.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.join_split_key` |
| Request | `JoinSplitKeyRequest` |
| Response | `JoinSplitKeyResponse` |

<!-- /generated -->

## Basic example

Reconstruct a symmetric key from threshold shares stored on the server:

```cpp
kmipkit::JoinSplitKeyRequest req{};
req.object_type = kmipkit::spec::ObjectType::SymmetricKey;
req.unique_identifiers = {kmipkit::Id::of(share1), kmipkit::Id::of(share2), kmipkit::Id::of(share3)};
auto res = client.join_split_key(req);
```

## Advanced example

Reconstruct a split key with new attributes and hardware protection masks:

```cpp
kmipkit::JoinSplitKeyRequest req{};
req.object_type = kmipkit::spec::ObjectType::SymmetricKey;
req.unique_identifiers = {kmipkit::Id::of(share1), kmipkit::Id::of(share2), kmipkit::Id::of(share3)};
req.attributes = kmipkit::Attributes{}
    .name("reconstructed-master")
    .usage(
        kmipkit::spec::CryptographicUsageMask::Encrypt
            | kmipkit::spec::CryptographicUsageMask::Decrypt);
req.protection_storage_masks = {kmipkit::spec::ProtectionStorageMask::Hardware};

auto res = client.join_split_key(req);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `object_type` | `spec::ObjectType` | **Required.** *Object Type* to create from the parts. Values of `ObjectType`. |
| `unique_identifiers` | `std::vector<Id>` | *Unique Identifier* of each part to join; at least the threshold. |
| `secret_data_type` | `std::optional<spec::SecretDataType>` | *Secret Data Type*, when the parts form secret data. Values of `SecretDataType`. |
| `attributes` | `std::optional<Attributes>` | *Attributes* of the new object. |
| `protection_storage_masks` | `std::optional<std::vector<spec::ProtectionStorageMask>>` | *Protection Storage Masks*: the acceptable ways of protecting the new object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Id` | *Unique Identifier* of the new object. |

## What can go wrong

- **Not enough parts**: fewer than the threshold.
- **Parts of different keys**: they are combined only with those made together.
- **The parts have to be on the server**: one that is kept elsewhere is stored first with *Register*.

## Related

[Create Split Key](create-split-key.md), [Register](register.md), [Get](get.md).

<!-- /generated -->
