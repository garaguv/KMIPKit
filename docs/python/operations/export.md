# Export (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

As *Get*, plus every attribute of the object. What it returns is what
*Import* needs to store the object in another server as it was, with the
same identifier.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.export` |
| Request | `ExportRequest` |
| Response | `ExportResponse` |

<!-- /generated -->

## Basic example

Reads an object with all its attributes, and prints some of them.

```python
from kmipkit.constants import Tag

exported = client.export(unique_identifier=key)
print("name:", exported.attributes.name)
for tag in (Tag.STATE, Tag.CRYPTOGRAPHIC_LENGTH, Tag.INITIAL_DATE):
    attribute = exported.attributes.get(tag)
    if attribute is not None:
        print(attribute.describe(), end="")
```

`exported.object` has the key in the clear. `key_bytes` reads it, as after
[*Get*](get.md).

## Advanced example

Moves a key to another server without showing it to the program: it travels
wrapped by a key that both servers have, with the same identifier in both.

```python
from kmipkit import Client, CryptographicParameters, Item
from kmipkit.constants import (
    BlockCipherMode,
    CryptographicAlgorithm,
    EncodingOption,
    KeyWrapType,
    Tag,
    WrappingMethod,
)


def move_wrapped(source: Client, target: Client, identifier: str, shared_key: str) -> None:
    specification = Item.structure(
        Tag.KEY_WRAPPING_SPECIFICATION,
        Item.enumeration(Tag.WRAPPING_METHOD, WrappingMethod.ENCRYPT),
        Item.structure(
            Tag.ENCRYPTION_KEY_INFORMATION,
            Item.unique_identifier(Tag.UNIQUE_IDENTIFIER, shared_key, source.version),
            CryptographicParameters(
                block_cipher_mode=BlockCipherMode.NISTKEYWRAP,
                cryptographic_algorithm=CryptographicAlgorithm.AES,
            ).to_item(),
        ),
        Item.enumeration(Tag.ENCODING_OPTION, EncodingOption.NO_ENCODING),
    )
    exported = source.export(unique_identifier=identifier, key_wrapping_specification=specification)
    target.import_(
        unique_identifier=exported.unique_identifier,
        object_type=exported.object_type,
        key_wrap_type=KeyWrapType.NOT_WRAPPED,  # unwrap it before storing it
        attributes=exported.attributes,
        object=exported.object,
    )
```

With `KeyWrapType.AS_REGISTERED`, the target stores the key as it arrives,
still wrapped.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id \| None` | *Unique Identifier* of the object to export. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `key_format_type` | `int` | *Key Format Type*: the format to return the key in. Values of `KeyFormatType`; 0 if absent. |
| `key_wrap_type` | `int` | *Key Wrap Type*: whether to return a wrapped key as it was registered or unwrapped. Values of `KeyWrapType`; 0 if absent. |
| `key_compression_type` | `int` | *Key Compression Type*, for elliptic curve public keys. Values of `KeyCompressionType`; 0 if absent. |
| `key_wrapping_specification` | `Item \| None` | *Key Wrapping Specification*: wrap the key before returning it. An item with tag `Tag.KEY_WRAPPING_SPECIFICATION`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `object_type` | `int` | *Object Type* of the object. Values of `ObjectType`. |
| `unique_identifier` | `str \| Id` | *Unique Identifier* of the object. |
| `attributes` | `Attributes` | *Attributes*: all those of the object. |
| `object` | `Item` | The object. An item whose tag is the type of the object. |

## What can go wrong

- **The server refuses**: exporting is often a permission of its own, and a key that is not *Extractable* is never given.
- **The object is destroyed**: its attributes come back, its key does not.
- **Some attributes mean nothing elsewhere**: a *Link* names an object of the first server.

## Related

[Import](import.md), [Get](get.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
