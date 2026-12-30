# Modify Attribute (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

The request has the new value and, if the attribute has several, the
current one, which says which of them is changed.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.modify_attribute` |
| Request | `ModifyAttributeRequest` |
| Response | `ModifyAttributeResponse` |

<!-- /generated -->

## Basic example

Changes the contact of a key, which has one value.

```python
from kmipkit import Item
from kmipkit.constants import Tag

client.modify_attribute(key, Item.text(Tag.CONTACT_INFORMATION, "keys@example.com"))
print("contact changed")
```

The attribute has to exist. To write it whether it exists or not, use
[*Set Attribute*](set-attribute.md).

## Advanced example

Renames a key that has several names. The request says which of the names is
replaced, and the others stay.

```python
from kmipkit import Name, ServerError
from kmipkit.constants import ResultReason


def rename(identifier: str, old: str, new: str) -> bool:
    """False if the key did not have the old name."""
    try:
        client.modify_attribute(
            identifier,
            Name(new).to_item(),
            current_attribute=Name(old).to_item(),
        )
    except ServerError as refused:
        if refused.result_reason != ResultReason.ATTRIBUTE_INSTANCE_NOT_FOUND:
            raise
        return False
    return True


if rename(key, "invoices-2026", "invoices-2026-old"):
    print("renamed")
else:
    print("it had another name")
```

If another program renamed the key first, nothing is changed and the
function returns `False`.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id \| None` | *Unique Identifier* of the object to modify. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `current_attribute` | `Item \| Attributes \| Structure \| None` | *Current Attribute*: the value to replace, needed when the attribute has several. The item of one attribute. |
| `new_attribute` | `Item \| Attributes \| Structure \| None` | **Required.** *New Attribute*: the new value. The item of one attribute. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id` | *Unique Identifier* of the object. |

## What can go wrong

- **The object does not have the attribute**: use *Add Attribute* or *Set Attribute*.
- **It has several values and none was named**: give the current one.
- **The current value does not match**: it has to be written exactly as the server has it. Read it first.

## Related

[Set Attribute](set-attribute.md), [Add Attribute](add-attribute.md), [Delete Attribute](delete-attribute.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
