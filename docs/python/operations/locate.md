# Locate (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

The server answers with the identifiers of the objects that have every
attribute given, the newest first. With no attributes, it answers with
every object this client may see.

Two values of the same date attribute are a range. A *Cryptographic
Usage Mask* matches the objects that have at least those uses.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.locate` |
| Request | `LocateRequest` |
| Response | `LocateResponse` |

<!-- /generated -->

## Basic example

Finds the objects that have a name.

```python
found = client.locate(name="invoices-2026").unique_identifiers or ()
if not found:
    print("there is none")
for identifier in found:
    print(identifier)
```

## Advanced example

Lists the Active AES keys that were created between two dates, for example
to know which ones are due for a change. There may be thousands, so they are
read in pages.

```python
from collections.abc import Iterator
from datetime import datetime, timezone

from kmipkit import Attributes
from kmipkit.constants import CryptographicAlgorithm, ObjectType, State, Tag


def active_aes_keys(start: datetime, end: datetime, page: int = 100) -> Iterator[str]:
    wanted = (
        Attributes()
        .add_enumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY)
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .add_enumeration(Tag.STATE, State.ACTIVE)
        # The same date attribute twice is a range.
        .add_date_time(Tag.INITIAL_DATE, int(start.timestamp()))
        .add_date_time(Tag.INITIAL_DATE, int(end.timestamp()))
    )
    offset = 0
    while True:
        answer = client.locate(attributes=wanted, maximum_items=page, offset_items=offset)
        found = answer.unique_identifiers or ()
        if not found:
            return
        yield from (str(identifier) for identifier in found)
        offset += len(found)


year = (datetime(2025, 1, 1, tzinfo=timezone.utc), datetime(2026, 1, 1, tzinfo=timezone.utc))
for identifier in active_aes_keys(*year):
    print(identifier)
```

It goes on until a page is empty, because a server may return fewer than it
was asked for. Do not change the objects while you read the pages (revoke
them, for example): those that are left move to other pages. Make a list
first.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `maximum_items` | `int \| None` | *Maximum Items*: return at most this many identifiers. |
| `offset_items` | `int \| None` | *Offset Items*: skip this many matches first. |
| `storage_status_mask` | `int \| None` | *Storage Status Mask*: search online objects, archived ones, destroyed ones or any combination (online only, if absent). |
| `object_group_member` | `int` | *Object Group Member*: which members of an object group to return. KMIP 2.x. Values of `ObjectGroupMember`; 0 if absent. |
| `object_class_mask` | `int \| None` | *Object Class Mask*: which classes of object to search (user objects only, if absent). KMIP 3.0. |
| `attributes` | `Attributes \| None` | *Attributes* an object must have to match; all objects match if empty. |

## The response

| Field | Type | What it is |
|---|---|---|
| `located_items` | `int \| None` | *Located Items*: how many objects match in total, which may be more than those returned. |
| `unique_identifiers` | `tuple[str \| Id, ...] \| None` | *Unique Identifier* of each object found. |

## What can go wrong

- **Nothing found is not an error**: the answer is an empty list.
- **Not all of them**: the server may limit how many it returns. Ask for pages, with *Maximum Items* and *Offset Items*.
- **Destroyed and archived objects do not appear** unless the *Storage Status Mask* asks for them.
- **An attribute the server ignores** finds more objects than it should: check what is found before destroying it.

## Related

[Get Attributes](get-attributes.md), [Get](get.md), [Destroy](destroy.md).

<!-- /generated -->
