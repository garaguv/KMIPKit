# Get (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

The server returns the object itself: for a key, its bytes. The request
can ask for another *Key Format Type* (PKCS#8, X.509...), and for the key
to be wrapped with another key of the server.

A program that uses the server's *Encrypt* or *Sign* does not need it.
Each *Get* is a copy of the key outside the server.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.get` |
| Request | `GetRequest` |
| Response | `GetResponse` |

<!-- /generated -->

## Basic example

Retrieve an object from the server using the shortcut:

```cpp
auto res = client.get(key).send();
std::cout << "Fetched " << res.unique_identifier.text << '\n';
```

## Advanced example

Retrieve a key wrapped under a Key Encryption Key in PKCS#8 format using `GetRequest`:

```cpp
kmipkit::GetRequest req{};
req.unique_identifier = kmipkit::Id::of(key);
req.key_format_type = kmipkit::spec::KeyFormatType::PKCS8;
req.key_wrapping_specification = kmipkit::Structures::key_wrapping_specification(
    kmipkit::spec::WrappingMethod::Encrypt, wrapping_key, std::nullopt, std::nullopt,
    client.version());

auto res = client.get(req);
res.wipe();
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `std::optional<Id>` | *Unique Identifier* of the object to return. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `key_format_type` | `std::optional<spec::KeyFormatType>` | *Key Format Type*: the format to return the key in. Values of `KeyFormatType`; 0 if absent. |
| `key_wrap_type` | `std::optional<spec::KeyWrapType>` | *Key Wrap Type*: whether to return a wrapped key as it was registered or unwrapped. Values of `KeyWrapType`; 0 if absent. |
| `key_compression_type` | `std::optional<spec::KeyCompressionType>` | *Key Compression Type*, for elliptic curve public keys. Values of `KeyCompressionType`; 0 if absent. |
| `key_wrapping_specification` | `std::optional<Item>` | *Key Wrapping Specification*: wrap the key before returning it. An item with tag `Tag::KeyWrappingSpecification`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `object_type` | `spec::ObjectType` | *Object Type* of the object. Values of `ObjectType`. |
| `unique_identifier` | `Id` | *Unique Identifier* of the object. |
| `object` | `Item` | The object. An item whose tag is the type of the object. |

## What can go wrong

- **The server refuses**: the key is *Sensitive* or not *Extractable*, and is only given wrapped, or never.
- **The format is not supported**: a server has to return the format the key was registered in; any other conversion is optional.
- **The object is archived**: send *Recover* first. If it is destroyed, its key is gone.
- **The key is now in the program's memory.** What the library erases, and what it cannot, is in the guide of secrets.

## Related

[Export](export.md), [Get Attributes](get-attributes.md), [Locate](locate.md), [Create](create.md), [Encrypt](encrypt.md).

<!-- /generated -->
