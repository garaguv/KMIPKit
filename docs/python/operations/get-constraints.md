# Get Constraints (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

The answer has the *Constraints*: for some object types or groups, the
attributes a new object has to have, such as a length. KMIP does not say
if a length is the minimum or the only one allowed: ask the maker of the
server. It is new in KMIP 2.1.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `client.get_constraints` |
| Request | `GetConstraintsRequest` |
| Response | `GetConstraintsResponse` |

<!-- /generated -->

## Basic example

Prints the rules that the server applies to new objects.

```python
answer = client.get_constraints()
rules = answer.constraints
if rules is None or not list(rules):
    print("there are no rules")
else:
    for rule in rules:
        print(rule.describe(), end="")
```

## Advanced example

Looks at the rules before creating a key, to say what is wrong instead of
waiting for the refusal.

```python
from kmipkit import Item
from kmipkit.constants import KeyPurpose, ObjectType, Tag


def applies_to(rule: Item, object_type: int) -> bool:
    types = rule.child(Tag.OBJECT_TYPES)
    # A rule without object types is for all of them.
    return types is None or object_type in {item.get_enumeration() for item in types}


def length_rules(object_type: int) -> list[int]:
    """The key lengths that the rules name for this type of object."""
    rules = client.get_constraints().constraints
    lengths = []
    for rule in rules.children(Tag.CONSTRAINT) if rules is not None else ():
        attributes = rule.child(Tag.ATTRIBUTES)
        if attributes is None or not applies_to(rule, object_type):
            continue
        length = attributes.child(Tag.CRYPTOGRAPHIC_LENGTH)
        bits = length.get_integer() if length is not None else None
        if bits is not None:
            lengths.append(bits)
    return lengths


planned = 128
shortest = max(length_rules(ObjectType.SYMMETRIC_KEY), default=0)
if planned < shortest:
    print(f"a key of {planned} bits will be refused: the server asks for {shortest}")
else:
    print(client.create_aes_key(planned, KeyPurpose.ENCRYPT).unique_identifier)
```

This takes the length of a rule as the minimum. KMIP does not say if it is
the minimum or the only length allowed: see what your server does.

<!-- generated: reference -->

## The request

No fields.

## The response

| Field | Type | What it is |
|---|---|---|
| `constraints` | `Item \| None` | *Constraints* the server applies. An item with tag `Tag.CONSTRAINTS`. |

## What can go wrong

- **The connection is in 2.0**: the library refuses it before sending anything.
- **An empty answer**: there are none.

## Related

[Set Constraints](set-constraints.md), [Set Defaults](set-defaults.md).

<!-- /generated -->
