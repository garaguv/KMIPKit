# Register (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

For a key, a certificate, a secret or any other object made elsewhere:
the request has the object itself and its attributes, and the answer its
*Unique Identifier*. From then on it is an object of the server like one
made by *Create*.

The server gives the identifier. To keep the one the object had in
another server, with every attribute as it was, use *Import*.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.register` |
| Request | `RegisterRequest` |
| Response | `RegisterResponse` |

<!-- /generated -->

## Basic example

Stores an AES key that the program already has. `material` is the key: 16,
24 or 32 bytes.

```python
from kmipkit import Id, KeyBlock, SymmetricKey
from kmipkit.constants import CryptographicAlgorithm, CryptographicUsageMask, KeyFormatType


def store_key(material: bytes, name: str) -> str | Id:
    bits = len(material) * 8
    block = KeyBlock(KeyFormatType.RAW, material, CryptographicAlgorithm.AES, bits)
    registered = client.register(
        SymmetricKey(block).to_item(),
        name=name,
        usage=CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
    )
    return registered.unique_identifier
```

`register` reads the *Object Type* from the object. Like a key made by
*Create*, the new one is Pre-Active until it is activated.

## Advanced example

Stores a private key and its certificate, made by another tool and saved in
two DER files: the key in PKCS#8 without a password, and the certificate in
X.509.

```python
from pathlib import Path

from kmipkit import Certificate, KeyBlock, PrivateKey
from kmipkit.constants import (
    CertificateType,
    CryptographicAlgorithm,
    CryptographicUsageMask,
    KeyFormatType,
)

key_der = Path("web-key.der").read_bytes()
block = KeyBlock(KeyFormatType.PKCS_8, key_der, CryptographicAlgorithm.RSA, 3072)
registered_key = client.register(
    PrivateKey(block).to_item(), name="web-key", usage=CryptographicUsageMask.SIGN
)

certificate_der = Path("web-certificate.der").read_bytes()
registered_certificate = client.register(
    Certificate(CertificateType.X_509, certificate_der).to_item(), name="web-certificate"
)

print("private key:", registered_key.unique_identifier)
print("certificate:", registered_certificate.unique_identifier)
```

The length (3072) is the one of the key in the file. The other objects are
built in the same way: the [table of the guide](../keys.md#importing-and-exporting-keys)
says with which class.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `object_type` | `int` | **Required.** *Object Type* of the object. Values of `ObjectType`. |
| `attributes` | `Attributes \| None` | *Attributes* to give the object. |
| `object` | `Item \| None` | **Required.** The object. An item whose tag is the type of the object. |
| `protection_storage_masks` | `Sequence[int] \| None` | *Protection Storage Masks*: the acceptable ways of protecting the object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id` | *Unique Identifier* of the object registered. |

## What can go wrong

- **The object and its attributes disagree**: the algorithm and the length are in the object and in the attributes, and they have to be the same.
- **The key crosses the network**, protected by TLS alone. To protect it further, register it wrapped by a key both ends have.
- **The type is refused**: not every server stores every object type, or every *Key Format Type* (Eviden KMS 5.30.0, formerly Cosmian KMS, stores no *Certificate Request*). *Query* says which types it has.

## Related

[Import](import.md), [Get](get.md), [Create](create.md), [Activate](activate.md).

<!-- /generated -->
