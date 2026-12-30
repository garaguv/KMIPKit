# Create Split Key (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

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

This creates an AES-256 key in three parts. With the XOR method all of them are
needed to have the key again.

```rust
use kmipkit::client::WithAttributes;
use kmipkit::spec::{CryptographicAlgorithm, CryptographicUsageMask, SplitKeyMethod};

let split = client
    .create_split_key(3, 3, SplitKeyMethod::Xor)
    .cryptographic_algorithm(CryptographicAlgorithm::Aes)
    .cryptographic_length(256)
    .cryptographic_usage_mask(
        CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT,
    )
    .send()?;
for (index, part) in split.unique_identifiers.iter().enumerate() {
    println!("part {}: {part}", index + 1);
}
```

## Advanced example

This splits a key that the server already has, so that any two of three people
can rebuild it. A polynomial method allows a threshold lower than the number of
parts. Each part is read and given to one person.

```rust
use kmipkit::client::WithAttributes;
use kmipkit::protocol::objects::ManagedObject;
use kmipkit::spec::{CryptographicAlgorithm, CryptographicUsageMask, SplitKeyMethod};

let parts = client
    .create_split_key(3, 2, SplitKeyMethod::PolynomialSharingGf2_8)
    .of(&key)
    .cryptographic_algorithm(CryptographicAlgorithm::Aes)
    .cryptographic_length(256)
    .cryptographic_usage_mask(
        CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT,
    )
    .send()?
    .unique_identifiers;

for (owner, part) in ["anna", "bruno", "carla"].iter().zip(&parts) {
    let got = client.get(part).send()?;
    let ManagedObject::SplitKey(split) = &got.object else {
        return Err(format!("{part} is not a split key").into());
    };
    println!(
        "{owner}: part {} of {}, {} needed, id {part}",
        split.key_part_identifier, split.split_key_parts, split.split_key_threshold,
    );
}
```

The original key is still on the server. If only the parts must remain,
destroy it after a [Join Split Key](join-split-key.md) has shown that they
work.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `object_type` | `Enumerated<ObjectType>` | **Required.** *Object Type* to create: a split key. |
| `unique_identifier` | `Option<Identifier>` | *Unique Identifier* of the key to split; a new key is generated if absent. |
| `split_key_parts` | `i32` | **Required.** *Split Key Parts*: how many parts. |
| `split_key_threshold` | `i32` | **Required.** *Split Key Threshold*: how many parts rebuild the key. |
| `split_key_method` | `Enumerated<SplitKeyMethod>` | **Required.** *Split Key Method*. |
| `prime_field_size` | `Option<Vec<u8>>` | *Prime Field Size*, a big integer, for the methods that use one. |
| `attributes` | `Vec<Attribute>` | *Attributes* of the parts. |
| `protection_storage_masks` | `Option<Vec<ProtectionStorageMask>>` | *Protection Storage Masks*: the acceptable ways of protecting the new object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifiers` | `Vec<Identifier>` | *Unique Identifier* of each part created. |

## What can go wrong

- **The threshold and the method do not agree**: with XOR every part is needed, so the threshold is the number of parts.
- **The method is not supported**: Eviden KMS (formerly Cosmian KMS) 5.30.0 has XOR alone.
- **The original key is still there**: splitting a key does not destroy it.

## Related

[Join Split Key](join-split-key.md), [Create](create.md), [Get](get.md).

<!-- /generated -->
