# Join Split Key (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

The request has the identifiers of the parts, at least as many as the
*Split Key Threshold*, and the type of the object they make. The server
rebuilds it, stores it as a new object and answers with its identifier.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.join_split_key` |
| Request | `JoinSplitKeyRequest` |
| Response | `JoinSplitKeyResponse` |

<!-- /generated -->

## Basic example

Rebuilds an AES key from its parts. `parts` are the identifiers that
*Create Split Key* returned.

```python
from kmipkit import Attributes, Id
from kmipkit.constants import CryptographicAlgorithm, ObjectType, Tag


def join_aes_key(parts: list[str | Id]) -> str | Id:
    joined = client.join_split_key(
        object_type=ObjectType.SYMMETRIC_KEY,
        unique_identifiers=parts,
        attributes=Attributes()
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256),
    )
    return joined.unique_identifier
```

The result is a new object, with an identifier of its own. The parts stay on
the server.

## Advanced example

Recovers a seed that was split, stores it as a *Secret Data* with a name,
and then destroys the parts. The order matters: the parts are destroyed only
when the new object is on the server and can be found.

```python
from kmipkit import Attributes, Id, RevocationReason
from kmipkit.constants import (
    CryptographicUsageMask,
    ObjectType,
    RevocationReasonCode,
    SecretDataType,
)


def recover_seed(all_parts: list[str | Id], threshold: int, name: str) -> str | Id:
    joined = client.join_split_key(
        object_type=ObjectType.SECRET_DATA,
        unique_identifiers=all_parts[:threshold],  # any of them, as many as the threshold
        secret_data_type=SecretDataType.SEED,
        attributes=Attributes().add_name(name).add_usage(CryptographicUsageMask.DERIVE_KEY),
    )
    seed = joined.unique_identifier

    if seed not in (client.locate(name=name).unique_identifiers or ()):
        raise RuntimeError(f"{seed} was not found: the parts are kept")
    reason = RevocationReason(RevocationReasonCode.SUPERSEDED, f"joined in {seed}")
    for part in all_parts:
        client.retire(part, reason.to_item())  # revokes it if it is Active, then destroys it
    return seed
```

Keep the parts instead if the seed will be taken out of the server again
after its use.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `object_type` | `int` | **Required.** *Object Type* to create from the parts. Values of `ObjectType`. |
| `unique_identifiers` | `Sequence[str \| Id] \| None` | *Unique Identifier* of each part to join; at least the threshold. |
| `secret_data_type` | `int` | *Secret Data Type*, when the parts form secret data. Values of `SecretDataType`; 0 if absent. |
| `attributes` | `Attributes \| None` | *Attributes* of the new object. |
| `protection_storage_masks` | `Sequence[int] \| None` | *Protection Storage Masks*: the acceptable ways of protecting the new object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id` | *Unique Identifier* of the new object. |

## What can go wrong

- **Not enough parts**: fewer than the threshold.
- **Parts of different keys**: they are combined only with those made together.
- **The parts have to be on the server**: one that is kept elsewhere is stored first with *Register*.

## Related

[Create Split Key](create-split-key.md), [Register](register.md), [Get](get.md).

<!-- /generated -->
