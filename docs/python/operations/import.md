# Import (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

The other half of *Export*. The object is stored under the *Unique
Identifier* the request gives, and every attribute has the value given,
also those only a server sets in any other case (dates, state).

With *Replace Existing* an object with the same identifier is replaced;
without it, the server refuses if there is one.

> [!WARNING]
> **With *Replace Existing* the object that was there is lost**, its key with it.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.import_` |
| Request | `ImportRequest` |
| Response | `ImportResponse` |

<!-- /generated -->

## Basic example

Copies an object from one server to another, with its identifier and its
attributes. `source` and `target` are two connected clients. (The method is
`import_` because `import` is a keyword of Python.)

```python
from kmipkit import Client


def copy_object(source: Client, target: Client, identifier: str) -> None:
    exported = source.export(unique_identifier=identifier)
    imported = target.import_(
        unique_identifier=exported.unique_identifier,
        object_type=exported.object_type,
        attributes=exported.attributes,
        object=exported.object,
    )
    print("stored as", imported.unique_identifier)
```

If the target refuses some attribute (a *Link* to an object it does not
have, for example), build an `Attributes` with only those you want to keep.

## Advanced example

Restores an object from a backup. If the server already has an object with
that identifier, it is replaced only when the caller says so.

```python
from kmipkit import ServerError
from kmipkit.constants import ResultReason
from kmipkit.operations import ExportResponse


def restore(backup: ExportResponse, overwrite: bool = False) -> bool:
    """Whether the object of the backup was stored."""
    try:
        client.import_(
            unique_identifier=backup.unique_identifier,
            object_type=backup.object_type,
            attributes=backup.attributes,
            object=backup.object,
            replace_existing=overwrite,
        )
    except ServerError as refused:
        if refused.result_reason != ResultReason.OBJECT_ALREADY_EXISTS:
            raise
        print(f"{backup.unique_identifier} exists: nothing was changed")
        return False
    return True
```

With `overwrite=True` the key that was there is lost. Read it with *Export*
first if something may still need it.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id \| None` | **Required.** *Unique Identifier* the object must have. |
| `object_type` | `int` | **Required.** *Object Type* of the object. Values of `ObjectType`. |
| `replace_existing` | `bool \| None` | *Replace Existing*: replace an object with the same identifier, if there is one, instead of failing. |
| `key_wrap_type` | `int` | *Key Wrap Type*: if the key is wrapped, whether the server stores it as it is or unwraps it first. Required then, and refused with any other object, before anything is sent. Values of `KeyWrapType`; 0 if absent. |
| `attributes` | `Attributes \| None` | *Attributes* of the object: all of them, as exported. |
| `object` | `Item \| None` | **Required.** The object. An item whose tag is the type of the object. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id` | *Unique Identifier* of the object imported. |

## What can go wrong

- **The object already exists**: *Replace Existing* was not given, or the server does not allow it.
- **The state comes with it**: an object exported Active is Active here at once. One exported Destroyed has no key.

## Related

[Export](export.md), [Register](register.md), [Get](get.md).

<!-- /generated -->
