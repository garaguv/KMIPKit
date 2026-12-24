# Get Attribute List (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

The names alone. To know the values too, *Get Attributes* without a list
does both in one request.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.get_attribute_list` |
| Request | `GetAttributeListRequest` |
| Response | `GetAttributeListResponse` |

<!-- /generated -->

## Basic example

Prints which attributes a key has, without their values.

```python
from kmipkit import tag_name

listed = client.get_attribute_list(unique_identifier=key)
for reference in listed.attribute_references or ():
    tag = reference.get_enumeration()
    if tag is not None:
        print(tag_name(tag) or hex(tag))
    else:  # an attribute of a vendor, or your own: it goes by its name
        print(reference.describe(), end="")
```

## Advanced example

Gives a contact to the keys that have none, and does not touch those that
have one. The list is enough to decide: the values are not read.

```python
from kmipkit import Attributes, Item
from kmipkit.constants import ObjectType, Tag


def attribute_tags(identifier: str) -> set[int]:
    listed = client.get_attribute_list(unique_identifier=identifier)
    tags = (reference.get_enumeration() for reference in listed.attribute_references or ())
    return {tag for tag in tags if tag is not None}


keys = Attributes().add_enumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY)
for found in client.locate(attributes=keys).unique_identifiers or ():
    identifier = str(found)
    if Tag.CONTACT_INFORMATION not in attribute_tags(identifier):
        contact = Item.text(Tag.CONTACT_INFORMATION, "security@example.com")
        client.add_attribute(identifier, contact)
        print("contact added to", identifier)
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id \| None` | *Unique Identifier* of the object whose attributes are listed. Absent, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id` | *Unique Identifier* of the object. |
| `attribute_references` | `tuple[Item, ...] \| None` | *Attribute Reference*: the attributes the object has. Items with tag `Tag.ATTRIBUTE_REFERENCE`. |

## What can go wrong

- **An attribute of a vendor** comes as a reference with the vendor's name, not as one of KMIP's.

## Related

[Get Attributes](get-attributes.md).

<!-- /generated -->
