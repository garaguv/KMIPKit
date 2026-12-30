# Set Constraints (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

From then on the server refuses what does not keep to them: a key of a
length that is not allowed, for example. The request has all of them,
not only the ones that change; without any, there are no constraints.
It is new in KMIP 2.1.

> [!WARNING]
> **It is for the whole server**, not for this client, and it replaces them all:
> those not in the request are gone. Read the current ones first with
> *Get Constraints*.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `client.set_constraints` |
| Request | `SetConstraintsRequest` |
| Response | `SetConstraintsResponse` |

<!-- /generated -->

## Basic example

Asks for 256 bits in every new symmetric key. This is for an administrator:
the rules are for all the clients of the server.

```python
from kmipkit import Item
from kmipkit.constants import ObjectType, Tag

rule = Item.structure(
    Tag.CONSTRAINT,
    Item.structure(Tag.OBJECT_TYPES, Item.enumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY)),
    Item.structure(Tag.ATTRIBUTES, Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)),
)
client.set_constraints(constraints=Item.structure(Tag.CONSTRAINTS, rule))
```

The rules in the request replace all the ones the server had. KMIP does not
say if the length is the minimum or the only one allowed: see what your
server does.

## Advanced example

Changes one rule and keeps the rest: it reads them all, replaces the one
for symmetric keys and writes them back. The second function removes them.

```python
from kmipkit import Item
from kmipkit.constants import ObjectType, Tag


def is_for(rule: Item, object_type: int) -> bool:
    """Whether the rule is for this type of object and for no other."""
    types = rule.child(Tag.OBJECT_TYPES)
    return types is not None and [item.get_enumeration() for item in types] == [object_type]


def set_symmetric_rule(attributes: Item) -> None:
    current = client.get_constraints().constraints
    rules = [
        rule
        for rule in (current.children(Tag.CONSTRAINT) if current is not None else ())
        if not is_for(rule, ObjectType.SYMMETRIC_KEY)
    ]
    rules.append(
        Item.structure(
            Tag.CONSTRAINT,
            Item.structure(
                Tag.OBJECT_TYPES, Item.enumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY)
            ),
            attributes,
        )
    )
    client.set_constraints(constraints=Item.structure(Tag.CONSTRAINTS, *rules))


def remove_all_rules() -> None:
    client.set_constraints(constraints=Item.structure(Tag.CONSTRAINTS))


set_symmetric_rule(Item.structure(Tag.ATTRIBUTES, Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)))
```

Nobody else should change the rules between the reading and the writing: what
they wrote would be lost, because KMIP has no way to lock them.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `constraints` | `Item \| Structure \| None` | *Constraints* to apply from now on. An item with tag `Tag.CONSTRAINTS`. |

## The response

No fields.

## What can go wrong

- **The server refuses**: expect to need an administrator's permission.
- **The connection is in 2.0**: the library refuses it before sending anything.

## Related

[Get Constraints](get-constraints.md), [Set Defaults](set-defaults.md).

<!-- /generated -->
