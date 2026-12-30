# Archive (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

The client says that, for its part, the object need not be at hand. When
it is moved, and where, is the server's decision. An archived object
is brought back with *Recover* before it is used.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.archive` |
| Request | `ArchiveRequest` |
| Response | `ArchiveResponse` |

<!-- /generated -->

## Basic example

Moves to the archive a key that is seldom needed.

```python
archived = client.archive(unique_identifier=key)
print(archived.unique_identifier, "is in the archive")
```

## Advanced example

Lists what is in the archive. *Locate* looks only at the objects that are on
line unless the request says otherwise, with *Storage Status Mask*.

```python
from kmipkit import Attributes
from kmipkit.constants import ObjectType, StorageStatusMask, Tag

client.archive(unique_identifier=key)

keys = Attributes().add_enumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY)
archived = client.locate(attributes=keys, storage_status_mask=StorageStatusMask.ARCHIVAL_STORAGE)
for identifier in archived.unique_identifiers or ():
    print("archived:", identifier)

# Both places at once, when it does not matter where the key is.
everywhere = client.locate(
    name="invoices-2019",
    storage_status_mask=StorageStatusMask.ON_LINE_STORAGE | StorageStatusMask.ARCHIVAL_STORAGE,
)
print(len(everywhere.unique_identifiers or ()), "with that name")
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id \| None` | *Unique Identifier* of the object to archive. Absent, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id` | *Unique Identifier* of the object. |

## What can go wrong

- **Nothing seems to change**: the server may archive it later, or never.
- **Later operations fail**: an archived object is not found by *Locate*, unless asked for, nor returned by *Get*.
- **Not every server has it**: Eviden KMS (formerly Cosmian KMS) 5.30.0 does not. *Query* lists the operations of a server.

## Related

[Recover](recover.md), [Locate](locate.md), [Destroy](destroy.md).

<!-- /generated -->
