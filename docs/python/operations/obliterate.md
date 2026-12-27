# Obliterate (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

Where *Destroy* leaves the attributes as a record, this removes them
too: the server then answers *Object Not Found* to that identifier, and
another object may use it. It is new in KMIP 3.0.

> [!WARNING]
> **It cannot be undone, and leaves no record** of the object: what only that
> key could decrypt is lost.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.obliterate` |
| Request | `ObliterateRequest` |
| Response | `ObliterateResponse` |

<!-- /generated -->

## Basic example

Removes everything the server still keeps of an object that was destroyed:
its attributes too.

```python
client.obliterate(unique_identifier=key)
print(key, "has left no record")
```

## Advanced example

Removes the data of a customer for good: the key is destroyed, then
obliterated, and then the server is asked for it, to be sure that it is not
known any more.

```python
from kmipkit import ServerError
from kmipkit.constants import ResultReason

NOT_THERE = (ResultReason.OBJECT_NOT_FOUND, ResultReason.ITEM_NOT_FOUND)


def erase(identifier: str) -> None:
    client.destroy(identifier)  # the key must not be Active
    client.obliterate(unique_identifier=identifier)
    try:
        client.get_attributes(identifier)
    except ServerError as refused:
        if refused.result_reason not in NOT_THERE:
            raise  # it failed for another reason, which proves nothing
    else:
        raise RuntimeError(f"the server still knows {identifier}")


erase(key)
print(key, "is gone")
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id \| None` | **Required.** *Unique Identifier* of the object to obliterate. |

## The response

No fields.

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything.
- **The server refuses**: KMIP asks for a special permission, and Utimaco ESKM 8.54.9 denies the operation.

## Related

[Destroy](destroy.md), [Deactivate](deactivate.md).

<!-- /generated -->
