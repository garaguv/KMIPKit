# Decapsulate (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

With the private key and what *Encapsulate* gave to send, the server
recovers the shared secret and keeps it as an object, whose identifier
it answers with. It is new in KMIP 3.0.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.decapsulate` |
| Request | `DecapsulateRequest` |
| Response | `DecapsulateResponse` |

<!-- /generated -->

## Basic example

Recovers the secret that the other side made with
[*Encapsulate*](encapsulate.md). `data` is the message it sent.

```python
from kmipkit import CryptographicParameters
from kmipkit.constants import KemAlgorithm

kem = CryptographicParameters(kem_algorithm=KemAlgorithm.MLKEM)
recovered = client.decapsulate(
    unique_identifier=private_key, data=data, cryptographic_parameters=kem.to_item()
)
print("the shared secret is", recovered.unique_identifier)
```

The secret stays on the server as an object: the answer has its identifier
and not its bytes.

## Advanced example

Uses the secret to get an AES key for the messages of a session. The secret
is made with the usage *Derive Key* from the start, and it is not needed
after that.

```python
from kmipkit import Attributes, CryptographicParameters, Item, RevocationReason
from kmipkit.constants import (
    CryptographicAlgorithm,
    CryptographicUsageMask,
    DerivationMethod,
    HashingAlgorithm,
    KemAlgorithm,
    ObjectType,
    RevocationReasonCode,
    Tag,
)


def session_key(message: bytes, session: str) -> str:
    kem = CryptographicParameters(kem_algorithm=KemAlgorithm.MLKEM)
    secret = client.decapsulate(
        unique_identifier=private_key,
        data=message,
        cryptographic_parameters=kem.to_item(),
        attributes=Attributes().add_usage(CryptographicUsageMask.DERIVE_KEY),
    ).unique_identifier
    client.activate(secret)

    sha256 = CryptographicParameters(hashing_algorithm=HashingAlgorithm.SHA_256)
    derived = client.derive_key(
        object_type=ObjectType.SYMMETRIC_KEY,
        unique_identifiers=[secret],
        derivation_method=DerivationMethod.HKDF,
        derivation_parameters=Item.structure(
            Tag.DERIVATION_PARAMETERS,
            sha256.to_item(),
            Item.bytes(Tag.DERIVATION_DATA, session.encode()),  # the same on both sides
        ),
        attributes=Attributes()
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)
        .add_usage(CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT),
    ).unique_identifier
    client.activate(derived)

    used = RevocationReason(RevocationReasonCode.CESSATION_OF_OPERATION, "session key derived")
    client.retire(str(secret), used.to_item())
    return str(derived)
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id \| None` | **Required.** *Unique Identifier* of the private key. |
| `cryptographic_parameters` | `Item \| Structure \| None` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `Tag.CRYPTOGRAPHIC_PARAMETERS`. |
| `data` | `Bytes \| None` | **Required.** *Data*: the encapsulated secret received from the peer. |
| `attributes` | `Attributes \| None` | *Attributes* of the new secret. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id` | *Unique Identifier* of the new secret data. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything.
- **An encapsulation for another key may give no error**: ML-KEM answers with a secret that is not the same. Confirm it with the other end, with a *MAC* for example.

## Related

[Encapsulate](encapsulate.md), [Create Key Pair](create-key-pair.md), [Derive Key](derive-key.md).

<!-- /generated -->
