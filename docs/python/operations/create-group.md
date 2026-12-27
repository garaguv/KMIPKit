# Create Group (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

An object that others join with a *Group Link*. It is new in KMIP 3.0,
where it takes the place of the *Object Group* attribute of 2.0 and 2.1.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.create_group` |
| Request | `CreateGroupRequest` |
| Response | `CreateGroupResponse` |

<!-- /generated -->

## Basic example

Creates a group with a name.

```python
from kmipkit import Attributes

created = client.create_group(attributes=Attributes().add_name("payments"))
print("group:", created.unique_identifier)
```

## Advanced example

Puts the keys of an application in a group and lists its members. A key is
in a group when it has a *Group Link* to it.

```python
from kmipkit import Attributes, Id, Item
from kmipkit.constants import ObjectType, Tag


def group_keys(group_name: str, keys: list[str | Id]) -> str:
    created = client.create_group(attributes=Attributes().add_name(group_name))
    group = str(created.unique_identifier)
    for identifier in keys:
        client.add_attribute(identifier, Item.reference(Tag.GROUP_LINK, group))
    return group


def members(group: str) -> list[str | Id]:
    wanted = (
        Attributes()
        .add_enumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY)
        .add_item(Item.reference(Tag.GROUP_LINK, group))
    )
    return list(client.locate(attributes=wanted).unique_identifiers or ())


payments = group_keys("payments", [key, wrapping_key])
for identifier in members(payments):
    print(identifier)
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `attributes` | `Attributes \| None` | *Attributes* of the new object. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id` | *Unique Identifier* of the new object. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything. There, give the objects an *Object Group*.
- **The server refuses**: making groups may be for administrators.

## Related

[Create User](create-user.md), [Create Credential](create-credential.md), [Add Attribute](add-attribute.md).

<!-- /generated -->
