# Get Attributes (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

With a list of attributes, it returns those the object has; without it,
all of them. An attribute the object does not have is missing from the
answer, and that is not an error.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.get_attributes` |
| Request | `GetAttributesRequest` |
| Response | `GetAttributesResponse` |

<!-- /generated -->

## Basic example

Reads some attributes of a key, each by its tag.

```python
from kmipkit import value_name
from kmipkit.constants import Tag

wanted = [Tag.NAME, Tag.STATE, Tag.CRYPTOGRAPHIC_LENGTH]
attributes = client.get_attributes(key, attribute_references=wanted).attributes

print("name:", attributes.name)
state = attributes.get(Tag.STATE)
if state is not None:
    print("state:", value_name(Tag.STATE, state.get_enumeration() or 0))
length = attributes.get(Tag.CRYPTOGRAPHIC_LENGTH)
if length is not None:
    print("length:", length.get_integer())
```

An attribute that the object does not have is absent from the answer: `get`
returns `None`. `client.get_attributes` takes tags and items; a
`GetAttributesRequest` made by the program takes items only (*Attribute
Reference*, as in the advanced example).

## Advanced example

Reads all of them, for an inventory, and then one attribute of your own (a
vendor attribute), which is asked for by its vendor and its name.

```python
from kmipkit import Item
from kmipkit.constants import Tag

# Without references, the answer has every attribute.
everything = client.get_attributes(key).attributes
print(len(everything), "attributes")
for attribute in everything:
    print(attribute.describe(), end="")

cost_center = Item.structure(
    Tag.ATTRIBUTE_REFERENCE,
    Item.text(Tag.VENDOR_IDENTIFICATION, "example"),
    Item.text(Tag.ATTRIBUTE_NAME, "Cost Center"),
)
answer = client.get_attributes(key, attribute_references=[cost_center])
own = answer.attributes.get(Tag.ATTRIBUTE)
value = own.child(Tag.ATTRIBUTE_VALUE) if own is not None else None
print("cost center:", value.value if value is not None else "not given")
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id \| None` | *Unique Identifier* of the object whose attributes are wanted. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `attribute_references` | `Sequence[Item] \| None` | *Attribute Reference*: the attributes wanted; all of them if empty. Items with tag `Tag.ATTRIBUTE_REFERENCE`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id` | *Unique Identifier* of the object. |
| `attributes` | `Attributes` | *Attributes*: those of the requested attributes that the object has. |

## What can go wrong

- **An attribute is missing**: the object does not have it, or the server does not support it. The answer is the same.
- **The server sends one that cannot be read**: Cosmian KMS 5.30.0 and Utimaco ESKM 8.54.9 write some attributes otherwise than KMIP defines them. The library can keep them apart instead of failing (the setting *unreadable attributes*).

## Related

[Get Attribute List](get-attribute-list.md), [Locate](locate.md), [Set Attribute](set-attribute.md), [Get](get.md).

<!-- /generated -->
