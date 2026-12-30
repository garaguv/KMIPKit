# Encapsulate (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

The key agreement of ML-KEM and other key encapsulation mechanisms. With
a public key, the server makes a shared secret and an *encapsulation* of
it. The encapsulation is sent to the holder of the private key, who
recovers the same secret with *Decapsulate*.

It is new in KMIP 3.0.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.encapsulate` |
| Request | `EncapsulateRequest` |
| Response | `EncapsulateResponse` |

<!-- /generated -->

## Basic example

Makes a secret for the owner of an ML-KEM key. `public_key` is the public key
of the other side, registered on this server.

```python
from kmipkit import CryptographicParameters
from kmipkit.constants import KemAlgorithm

kem = CryptographicParameters(kem_algorithm=KemAlgorithm.MLKEM)
made = client.encapsulate(unique_identifier=public_key, cryptographic_parameters=kem.to_item())

print("stays here, the secret:", made.unique_identifier)
print("send to the other side:", len(made.data), "bytes")
```

What is sent is not a secret: only who has the private key can open it.

## Advanced example

The whole exchange between two sides, each with its own server. At the end
both have the same secret, and they prove it with an HMAC before they use it.

```python
import hmac
import os

from kmipkit import Attributes, Client, CryptographicParameters, Id
from kmipkit.constants import CryptographicAlgorithm, CryptographicUsageMask, KemAlgorithm

KEM = CryptographicParameters(kem_algorithm=KemAlgorithm.MLKEM)
HMAC = CryptographicParameters(cryptographic_algorithm=CryptographicAlgorithm.HMAC_SHA256)


def secret_attributes() -> Attributes:
    return Attributes().add_usage(
        CryptographicUsageMask.MAC_GENERATE | CryptographicUsageMask.DERIVE_KEY
    )


def agree(
    sender: Client, receiver: Client, public_key: str | Id, private_key: str | Id
) -> tuple[str | Id, str | Id]:
    """The identifier of the secret on each side."""
    made = sender.encapsulate(
        unique_identifier=public_key,
        cryptographic_parameters=KEM.to_item(),
        attributes=secret_attributes(),
    )
    # `made.data` is the only thing that travels.
    recovered = receiver.decapsulate(
        unique_identifier=private_key,
        data=made.data,
        cryptographic_parameters=KEM.to_item(),
        attributes=secret_attributes(),
    )

    challenge = os.urandom(32)
    codes = []
    for side, secret in ((sender, made.unique_identifier), (receiver, recovered.unique_identifier)):
        side.activate(secret)
        answer = side.mac(secret, challenge, cryptographic_parameters=HMAC.to_item())
        codes.append(answer.mac_data or b"")
    if not codes[0] or not hmac.compare_digest(codes[0], codes[1]):
        raise ValueError("the two sides have different secrets")
    return made.unique_identifier, recovered.unique_identifier
```

The check is needed because a wrong message does not give an error:
ML-KEM returns another secret. In a real program each side runs its half, and
the message and the codes go from one to the other.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id \| None` | **Required.** *Unique Identifier* of the public key to encapsulate for. |
| `cryptographic_parameters` | `Item \| Structure \| None` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `Tag.CRYPTOGRAPHIC_PARAMETERS`. |
| `attributes` | `Attributes \| None` | *Attributes* of the new secret. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id` | *Unique Identifier* of the new secret data. |
| `data` | `bytes` | *Data*: the encapsulated secret, to send to the peer. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything.
- **The key is not one for encapsulation**: ML-KEM keys are. With RSA, the server has to support RSASVE.
- **The secret is not the encapsulation**: the first one is kept, the second one is sent.

## Related

[Decapsulate](decapsulate.md), [Create Key Pair](create-key-pair.md), [Derive Key](derive-key.md).

<!-- /generated -->
