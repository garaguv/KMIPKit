# Delete Attribute (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

An attribute is named by its value, which removes that value alone, or
by its reference, which removes it whole.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.delete_attribute` |
| Request | `DeleteAttributeRequest` |
| Response | `DeleteAttributeResponse` |

<!-- /generated -->

## Basic example

Removes the contact of a key. The attribute is named by its tag.

```python
from kmipkit.constants import Tag

client.delete_attribute(key, Tag.CONTACT_INFORMATION)
print("no contact any more")
```

For an attribute with several values, this removes all of them.
`client.delete_attribute` takes a tag or an item; a `DeleteAttributeRequest`
made by the program takes an item only (*Attribute Reference*).

## Advanced example

Removes one of the names of a key and keeps the others. `None` is in the
place of the tag, because the value already says which attribute it is.

```python
from kmipkit import Name
from kmipkit.constants import Tag


def names(identifier: str) -> list[str]:
    read = client.get_attributes(identifier, attribute_references=[Tag.NAME])
    found = []
    for name in read.attributes.get_all(Tag.NAME):
        inside = name.child(Tag.NAME_VALUE)
        # In KMIP 3.0 there is nothing inside: the name is the text itself.
        found.append((name if inside is None else inside).get_text() or "")
    return found


old = "invoices-archive"
current = names(key)
if old in current and len(current) > 1:  # do not leave it without a name
    client.delete_attribute(key, None, current_attribute=Name(old).to_item())
print("names:", ", ".join(names(key)))
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id \| None` | *Unique Identifier* of the object to delete the attribute from. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `current_attribute` | `Item \| Attributes \| Structure \| None` | *Current Attribute*: the attribute and value to delete. The item of one attribute. |
| `attribute_reference` | `Item \| Structure \| None` | *Attribute Reference*: the attribute to delete, with all its values. An item with tag `Tag.ATTRIBUTE_REFERENCE`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id` | *Unique Identifier* of the object. |

## What can go wrong

- **The object does not have it**: it is an error, not a success.
- **Every object needs it**: what KMIP requires of an object (its *State*, its *Object Type*...) is not removed.

## Related

[Add Attribute](add-attribute.md), [Modify Attribute](modify-attribute.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
