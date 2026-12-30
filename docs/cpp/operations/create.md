# Create (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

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

Create a 256-bit AES symmetric key using the shortcut:

```cpp
auto res = client.create_aes_key(256)
    .name("backups")
    .usage(kmipkit::spec::CryptographicUsageMask::Encrypt
         | kmipkit::spec::CryptographicUsageMask::Decrypt)
    .send();
std::cout << "Created key: " << res.unique_identifier.text << '\n';
```

`create_aes_key_for` and others like it say the usage by what the key is for,
and `.active()` makes it *Active* in the same request: [keys made for one
thing](../keys.md#keys-made-for-one-thing).

## Advanced example

Create an AES-256 key via `CreateRequest` with explicit protection storage masks and non-extractable flag:

```cpp
kmipkit::CreateRequest req{};
req.object_type = kmipkit::spec::ObjectType::SymmetricKey;
req.attributes = kmipkit::Attributes{}
    .cryptographic_algorithm(kmipkit::spec::CryptographicAlgorithm::AES)
    .cryptographic_length(256)
    .usage(
        kmipkit::spec::CryptographicUsageMask::Encrypt
            | kmipkit::spec::CryptographicUsageMask::Decrypt)
    .extractable(false)
    .name("hsm-only-key");
req.protection_storage_masks = {kmipkit::spec::ProtectionStorageMask::Hardware};

auto res = client.create(req);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `object_type` | `spec::ObjectType` | **Required.** *Object Type*: what to create. Values of `ObjectType`. |
| `attributes` | `Attributes` | *Attributes* of the new object (algorithm, length, usage, name...). |
| `protection_storage_masks` | `std::optional<std::vector<spec::ProtectionStorageMask>>` | *Protection Storage Masks*: the acceptable ways of protecting the object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `object_type` | `spec::ObjectType` | *Object Type* of the object created. Values of `ObjectType`. |
| `unique_identifier` | `Id` | *Unique Identifier* of the object created. |

## What can go wrong

- **The key cannot be used**: it is still Pre-Active. Send *Activate*, or give an *Activation Date* when making it.
- **An operation with the key is refused**: its *Cryptographic Usage Mask* does not allow it. The mask is given when the key is made: KMIP does not let a client change it.
- **The server refuses the algorithm or the length.** Ask it what it supports with *Query*.
- **The name is taken**: KMIP wants each *Name* to be of one object in a server.

## Related

[Activate](activate.md), [Get](get.md), [Encrypt](encrypt.md), [Create Key Pair](create-key-pair.md), [Register](register.md).

<!-- /generated -->
