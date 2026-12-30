# Create (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

The server generates a symmetric key or a *Secret Data*, stores it and
answers with its *Unique Identifier*. The key never has to leave the
server: what is used afterwards is the identifier.

The attributes say what is made (*Cryptographic Algorithm*,
*Cryptographic Length*) and what it may be used for (*Cryptographic
Usage Mask*). A key is made in the state Pre-Active, unless the request
gives an *Activation Date* that has come; it has to be Active to be used.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.create` |
| Request | `CreateRequest` |
| Response | `CreateResponse` |

<!-- /generated -->

## Basic example

This creates an AES-256 key with a name, for encrypting and decrypting.

```rust
use kmipkit::spec::CryptographicUsageMask;

let created = client
    .create_aes_key(256)
    .name("backups")
    .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
    .send()?;
println!("created {}", created.unique_identifier);
```

Keep the identifier: the other calls take it. The key has to be activated
before it can encrypt ([Activate](activate.md)).

`create_aes_key_for` and others like it say the usage by what the key is for,
and `.active()` makes it *Active* in the same request: [keys made for one
thing](../keys.md#keys-made-for-one-thing).

## Advanced example

This key can be used as soon as it exists, because its *Activation Date* is
now. It never leaves the server in clear: *Sensitive* allows only a wrapped
copy, and *Extractable* set to false allows no copy at all. Use it when all the
encryption is done by the server.

```rust
use std::time::{SystemTime, UNIX_EPOCH};

use kmipkit::protocol::attributes::{Attribute, Name};
use kmipkit::protocol::operations::CreateRequest;
use kmipkit::spec::{CryptographicAlgorithm, CryptographicUsageMask, ObjectType};

let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
let request = CreateRequest {
    object_type: ObjectType::SymmetricKey.into(),
    attributes: vec![
        Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Aes.into()),
        Attribute::CryptographicLength(256),
        Attribute::CryptographicUsageMask(
            CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT,
        ),
        Attribute::Name(Name::new("payments")),
        Attribute::ActivationDate(now),
        Attribute::Sensitive(true),
        Attribute::Extractable(false),
    ],
    protection_storage_masks: None,
};
let created = client.send(&request)?;
println!("created {}", created.unique_identifier);
```

To let the key leave the server wrapped with another key, remove
*Extractable*. If the clock of the server is behind that of the program, the
key is *Pre-Active* until the server reaches the date.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `object_type` | `Enumerated<ObjectType>` | **Required.** *Object Type*: what to create. |
| `attributes` | `Vec<Attribute>` | *Attributes* of the new object (algorithm, length, usage, name...). |
| `protection_storage_masks` | `Option<Vec<ProtectionStorageMask>>` | *Protection Storage Masks*: the acceptable ways of protecting the object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `object_type` | `Enumerated<ObjectType>` | *Object Type* of the object created. |
| `unique_identifier` | `Identifier` | *Unique Identifier* of the object created. |

## What can go wrong

- **The key cannot be used**: it is still Pre-Active. Send *Activate*, or give an *Activation Date* when making it.
- **An operation with the key is refused**: its *Cryptographic Usage Mask* does not allow it. The mask is given when the key is made: KMIP does not let a client change it.
- **The server refuses the algorithm or the length.** Ask it what it supports with *Query*.
- **The name is taken**: KMIP wants each *Name* to be of one object in a server.

## Related

[Activate](activate.md), [Get](get.md), [Encrypt](encrypt.md), [Create Key Pair](create-key-pair.md), [Register](register.md).

<!-- /generated -->
