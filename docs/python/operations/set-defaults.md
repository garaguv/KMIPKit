# Set Defaults (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

For example, a length of 256 for every AES key that is made without one.
The request has all of them, by object type; without any, there are no
defaults. *Query* reads them (*Query Defaults Information*). It is new
in KMIP 2.1.

> [!WARNING]
> **It is for the whole server**, not for this client, and it replaces them all:
> those not in the request are gone. Read the current ones first with *Query*.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `client.set_defaults` |
| Request | `SetDefaultsRequest` |
| Response | `SetDefaultsResponse` |

<!-- /generated -->

## Basic example

From now on, a symmetric key that is asked for without a length has 256 bits.
This is for an administrator: it is for all the clients of the server.

```python
from kmipkit import Item
from kmipkit.constants import ObjectType, Tag

defaults = Item.structure(
    Tag.OBJECT_DEFAULTS,
    Item.enumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY),
    Item.structure(Tag.ATTRIBUTES, Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)),
)
client.set_defaults(defaults_information=Item.structure(Tag.DEFAULTS_INFORMATION, defaults))
```

It replaces all the defaults there were. Without `defaults_information`, it
removes them.

## Advanced example

Adds the defaults of one type of object and keeps those of the others.
*Query* reads the current ones; there is no other operation that does.

```python
from kmipkit import Item
from kmipkit.constants import CryptographicAlgorithm, ObjectType, QueryFunction, Tag


def type_of(defaults: Item) -> int | None:
    kind = defaults.child(Tag.OBJECT_TYPE)
    return kind.get_enumeration() if kind is not None else None


def set_defaults_of(object_type: ObjectType, attributes: Item) -> None:
    answer = client.query(query_functions=[QueryFunction.QUERY_DEFAULTS_INFORMATION])
    current = answer.defaults_information
    kept = [
        defaults
        for defaults in (current.children(Tag.OBJECT_DEFAULTS) if current is not None else ())
        if type_of(defaults) != object_type
    ]
    added = Item.structure(
        Tag.OBJECT_DEFAULTS, Item.enumeration(Tag.OBJECT_TYPE, object_type), attributes
    )
    client.set_defaults(defaults_information=Item.structure(Tag.DEFAULTS_INFORMATION, *kept, added))


set_defaults_of(
    ObjectType.SYMMETRIC_KEY,
    Item.structure(
        Tag.ATTRIBUTES,
        Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES),
        Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256),
    ),
)
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `defaults_information` | `Item \| Structure \| None` | *Defaults Information*: the new defaults. If absent, the server removes every default it had. An item with tag `Tag.DEFAULTS_INFORMATION`. |

## The response

No fields.

## What can go wrong

- **The server refuses**: expect to need an administrator's permission.
- **The connection is in 2.0**: the library refuses it before sending anything.

## Related

[Set Constraints](set-constraints.md), [Query](query.md).

<!-- /generated -->
