# Export (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

As *Get*, plus every attribute of the object. What it returns is what
*Import* needs to store the object in another server as it was, with the
same identifier.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.export_object` |
| Request | `ExportRequest` |
| Response | `ExportResponse` |

<!-- /generated -->

## Basic example

Export an object together with all of its attributes (note the C++ keyword escape `export_object`):

```cpp
kmipkit::ExportRequest req{};
req.unique_identifier = kmipkit::Id::of(key);
auto res = client.export_object(req);
```

## Advanced example

Export a key wrapped under a Key Encryption Key (KEK) so key material never travels in the clear:

```cpp
kmipkit::ExportRequest req{};
req.unique_identifier = kmipkit::Id::of(key);
req.key_wrap_type = kmipkit::spec::KeyWrapType::AsRegistered;
req.key_wrapping_specification = kmipkit::Structures::key_wrapping_specification(
    kmipkit::spec::WrappingMethod::Encrypt,
    wrapping_key,
    kmipkit::CryptographicParameters{
        .block_cipher_mode = kmipkit::spec::BlockCipherMode::NISTKeyWrap,
    },
    std::nullopt,
    client.version());

auto res = client.export_object(req);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `std::optional<Id>` | *Unique Identifier* of the object to export. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `key_format_type` | `std::optional<spec::KeyFormatType>` | *Key Format Type*: the format to return the key in. Values of `KeyFormatType`; 0 if absent. |
| `key_wrap_type` | `std::optional<spec::KeyWrapType>` | *Key Wrap Type*: whether to return a wrapped key as it was registered or unwrapped. Values of `KeyWrapType`; 0 if absent. |
| `key_compression_type` | `std::optional<spec::KeyCompressionType>` | *Key Compression Type*, for elliptic curve public keys. Values of `KeyCompressionType`; 0 if absent. |
| `key_wrapping_specification` | `std::optional<Item>` | *Key Wrapping Specification*: wrap the key before returning it. An item with tag `Tag::KeyWrappingSpecification`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `object_type` | `spec::ObjectType` | *Object Type* of the object. Values of `ObjectType`. |
| `unique_identifier` | `Id` | *Unique Identifier* of the object. |
| `attributes` | `Attributes` | *Attributes*: all those of the object. |
| `object` | `Item` | The object. An item whose tag is the type of the object. |

## What can go wrong

- **The server refuses**: exporting is often a permission of its own, and a key that is not *Extractable* is never given.
- **The object is destroyed**: its attributes come back, its key does not.
- **Some attributes mean nothing elsewhere**: a *Link* names an object of the first server.

## Related

[Import](import.md), [Get](get.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
