# Get (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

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

Reads a symmetric key and takes its bytes.

```python
from kmipkit.constants import KeyFormatType

got = client.get(key, key_format_type=KeyFormatType.RAW)
material = got.object.key_bytes(client.version)
print(f"{got.unique_identifier}: {len(material) * 8} bits")
```

For a certificate, the bytes are in
`got.object.child(Tag.CERTIFICATE_VALUE)`, as
[Certify](certify.md) shows.

## Advanced example

Reads the key wrapped (encrypted) by another key of the server, with AES Key
Wrap. The key never crosses the network in the clear, and whoever has the
wrapping key can open it. A *Sensitive* key is given only like this.

```python
from kmipkit import CryptographicParameters, Item
from kmipkit.constants import (
    BlockCipherMode,
    CryptographicAlgorithm,
    EncodingOption,
    Tag,
    WrappingMethod,
)

specification = Item.structure(
    Tag.KEY_WRAPPING_SPECIFICATION,
    Item.enumeration(Tag.WRAPPING_METHOD, WrappingMethod.ENCRYPT),
    Item.structure(
        Tag.ENCRYPTION_KEY_INFORMATION,
        Item.unique_identifier(Tag.UNIQUE_IDENTIFIER, wrapping_key, client.version),
        CryptographicParameters(
            block_cipher_mode=BlockCipherMode.NISTKEYWRAP,
            cryptographic_algorithm=CryptographicAlgorithm.AES,
        ).to_item(),
    ),
    Item.enumeration(Tag.ENCODING_OPTION, EncodingOption.NO_ENCODING),
)
got = client.get(key, key_wrapping_specification=specification)

# The Key Value of a wrapped key is bytes, not a structure.
value = got.object.find(Tag.KEY_VALUE)
wrapped = value.get_bytes() if value is not None else None
if wrapped is None:
    raise ValueError("the server did not wrap the key")
print(len(wrapped), "bytes")  # 40 for a key of 256 bits: RFC 3394 adds 8
```

The wrapping key needs the usage *Wrap Key* and has to be Active.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id \| None` | *Unique Identifier* of the object to return. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `key_format_type` | `int` | *Key Format Type*: the format to return the key in. Values of `KeyFormatType`; 0 if absent. |
| `key_wrap_type` | `int` | *Key Wrap Type*: whether to return a wrapped key as it was registered or unwrapped. Values of `KeyWrapType`; 0 if absent. |
| `key_compression_type` | `int` | *Key Compression Type*, for elliptic curve public keys. Values of `KeyCompressionType`; 0 if absent. |
| `key_wrapping_specification` | `Item \| None` | *Key Wrapping Specification*: wrap the key before returning it. An item with tag `Tag.KEY_WRAPPING_SPECIFICATION`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `object_type` | `int` | *Object Type* of the object. Values of `ObjectType`. |
| `unique_identifier` | `str \| Id` | *Unique Identifier* of the object. |
| `object` | `Item` | The object. An item whose tag is the type of the object. |

## What can go wrong

- **The server refuses**: the key is *Sensitive* or not *Extractable*, and is only given wrapped, or never.
- **The format is not supported**: a server has to return the format the key was registered in; any other conversion is optional.
- **The object is archived**: send *Recover* first. If it is destroyed, its key is gone.
- **The key is now in the program's memory.** What the library erases, and what it cannot, is in the guide of secrets.

## Related

[Export](export.md), [Get Attributes](get-attributes.md), [Locate](locate.md), [Create](create.md), [Encrypt](encrypt.md).

<!-- /generated -->
