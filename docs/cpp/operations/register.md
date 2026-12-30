# Register (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

For a key, a certificate, a secret or any other object made elsewhere:
the request has the object itself and its attributes, and the answer its
*Unique Identifier*. From then on it is an object of the server like one
made by *Create*.

The server gives the identifier. To keep the one the object had in
another server, with every attribute as it was, use *Import*.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.register_object` |
| Request | `RegisterRequest` |
| Response | `RegisterResponse` |

<!-- /generated -->

## Basic example

Register an existing 256-bit AES key using the shortcut (the method is `register_object`: `register` is a keyword of C++):

```cpp
auto obj = kmipkit::Structures::symmetric_key(
    kmipkit::Structures::key_block(
        kmipkit::spec::KeyFormatType::Raw,
        raw_key.span(),
        kmipkit::spec::CryptographicAlgorithm::AES,
        256));

auto res = client.register_object(std::move(obj))
    .name("imported-aes-256")
    .usage(kmipkit::spec::CryptographicUsageMask::Encrypt
         | kmipkit::spec::CryptographicUsageMask::Decrypt)
    .send();
```

## Advanced example

Register an X.509 certificate with `RegisterRequest` and explicit protection storage masks:

```cpp
kmipkit::RegisterRequest req{};
req.object_type = kmipkit::spec::ObjectType::Certificate;
req.object = kmipkit::Structures::certificate(
    kmipkit::spec::CertificateType::X509, cert_der);
req.attributes = kmipkit::Attributes{}
    .name("partner-ca")
    .add_text(kmipkit::spec::Tag::Comment, "Pinned root certificate");
req.protection_storage_masks = {kmipkit::spec::ProtectionStorageMask::Software};

auto res = client.register_object(req);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `object_type` | `spec::ObjectType` | **Required.** *Object Type* of the object. Values of `ObjectType`. |
| `attributes` | `Attributes` | *Attributes* to give the object. |
| `object` | `Item` | **Required.** The object. An item whose tag is the type of the object. |
| `protection_storage_masks` | `std::optional<std::vector<spec::ProtectionStorageMask>>` | *Protection Storage Masks*: the acceptable ways of protecting the object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Id` | *Unique Identifier* of the object registered. |

## What can go wrong

- **The object and its attributes disagree**: the algorithm and the length are in the object and in the attributes, and they have to be the same.
- **The key crosses the network**, protected by TLS alone. To protect it further, register it wrapped by a key both ends have.
- **The type is refused**: not every server stores every object type, or every *Key Format Type* (Eviden KMS 5.30.0, formerly Cosmian KMS, stores no *Certificate Request*). *Query* says which types it has.

## Related

[Import](import.md), [Get](get.md), [Create](create.md), [Activate](activate.md).

<!-- /generated -->
