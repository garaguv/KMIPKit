# Create Split Key (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

The server makes a key and splits it into parts, each an object of its
own, of which a number (the *Split Key Threshold*) rebuilds it. If the
request names a key, that key is split instead.

It is for keys nobody should be able to use alone: each part is given to
a different person or server.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.create_split_key` |
| Request | `CreateSplitKeyRequest` |
| Response | `CreateSplitKeyResponse` |

<!-- /generated -->

## Basic example

Makes a new AES key in three parts. With XOR, all three are needed to
rebuild it.

```python
from kmipkit import Attributes
from kmipkit.constants import CryptographicAlgorithm, ObjectType, SplitKeyMethod, Tag

created = client.create_split_key(
    object_type=ObjectType.SPLIT_KEY,
    split_key_parts=3,
    split_key_threshold=3,
    split_key_method=SplitKeyMethod.XOR,
    attributes=Attributes()
    .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
    .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256),
)
for part in created.unique_identifiers or ():
    print("part:", part)
```

The answer has the parts only. The whole key is not an object of the server
until the parts are joined ([Join Split Key](join-split-key.md)).

## Advanced example

Splits a key the server already has, so that any two of three people can
recover it. One of them can be away, and none of them can do it alone.

```python
from kmipkit import Attributes
from kmipkit.constants import CryptographicAlgorithm, ObjectType, SplitKeyMethod, Tag


def split_for(key_id: str, people: list[str], threshold: int) -> dict[str, str]:
    """The identifier of the part of each person."""
    created = client.create_split_key(
        object_type=ObjectType.SPLIT_KEY,
        unique_identifier=key_id,
        split_key_parts=len(people),
        split_key_threshold=threshold,
        split_key_method=SplitKeyMethod.POLYNOMIAL_SHARING_GF_2_8,
        attributes=Attributes()
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256),
    )
    parts = [str(part) for part in created.unique_identifiers or ()]
    return dict(zip(people, parts, strict=True))


for person, part in split_for(key, ["ana", "luis", "marta"], threshold=2).items():
    print(f"{person} keeps {part}")
```

The algorithm and the length are those of the key that is split. The server
still has that key: take it out of use when the parts have been handed out,
if nobody should have it whole.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `object_type` | `int` | **Required.** *Object Type* to create: a split key. Values of `ObjectType`. |
| `unique_identifier` | `str \| Id \| None` | *Unique Identifier* of the key to split; a new key is generated if absent. |
| `split_key_parts` | `int` | **Required.** *Split Key Parts*: how many parts. |
| `split_key_threshold` | `int` | **Required.** *Split Key Threshold*: how many parts rebuild the key. |
| `split_key_method` | `int` | **Required.** *Split Key Method*. Values of `SplitKeyMethod`. |
| `prime_field_size` | `Bytes \| None` | *Prime Field Size*, a big integer, for the methods that use one. |
| `attributes` | `Attributes \| None` | *Attributes* of the parts. |
| `protection_storage_masks` | `Sequence[int] \| None` | *Protection Storage Masks*: the acceptable ways of protecting the new object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifiers` | `tuple[str \| Id, ...] \| None` | *Unique Identifier* of each part created. |

## What can go wrong

- **The threshold and the method do not agree**: with XOR every part is needed, so the threshold is the number of parts.
- **The method is not supported**: Eviden KMS (formerly Cosmian KMS) 5.30.0 has XOR alone.
- **The original key is still there**: splitting a key does not destroy it.

## Related

[Join Split Key](join-split-key.md), [Create](create.md), [Get](get.md).

<!-- /generated -->
